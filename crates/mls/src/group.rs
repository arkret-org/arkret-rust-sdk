use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, KeyInit};
use arkret_canonical::{base64url_decode, base64url_encode};
use arkret_models_crypto::{
    EncryptedPayload, EventContentPreEncryptionHeader, MLS_GOVERNANCE_BINDING_EXTENSION_TYPE,
    MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE,
    MLS_REQUIRED_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE, MlsCommitEnvelope, MlsCommitPayload,
    MlsEndpointIdentity, MlsGovernanceBindingPayload, MlsGroupStateRecord, MlsGroupStateSink,
    MlsKeyPackageRecord, REQUIRED_ARKRET_GROUP_CAPABILITIES,
    decode_keypackage_capability_extension, encode_keypackage_capability_extension,
    validate_required_keypackage_capabilities,
};
use arkret_wire::{
    ActorId, Base64UrlString, CommittedEventFullView, DidCoreId, EncryptedPayloadScheme,
    EndpointId, EventId, EventKind, Hash, KeypackageClaimId, MLS_CIPHERSUITES, MlsGroupId,
    MlsGroupValue, MlsWelcomeDelivery, ReasonCode, ScopeRef, StreamRef, canonical,
};
use openmls::prelude::{
    BasicCredential, Capabilities, ContentType, CredentialWithKey, Extension, ExtensionType,
    Extensions, GroupContext, GroupId, LeafNode, LeafNodeIndex, LeafNodeParameters, MlsGroup,
    MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider, ProcessedMessageContent,
    RequiredCapabilitiesExtension, StagedCommit, StagedWelcome, UnknownExtension, WireFormat,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::{Deserialize, Serialize};
use tls_codec::{Deserialize as TlsDeserializeTrait, Serialize as TlsSerializeTrait};
use zeroize::{Zeroize, Zeroizing};

use crate::identity::{
    ARKRET_MLS_CIPHERSUITE, ARKRET_MLS_CIPHERSUITE_CANONICAL_ID, ArkretMlsIdentity,
    ArkretMlsIdentityProfile, decode_key_package,
};
use crate::{
    MlsError as Error, MlsGovernanceBindingPublicState, Result, VerifiedMlsGovernanceBinding,
};

mod external_recovery;
pub use external_recovery::PreparedMlsRecoveryExternalCommit;

const ARKRET_OPENMLS_STATE_SNAPSHOT: &str = "arkret-openmls-provider-state-v1";

fn endpoint_replaces(previous: &MlsEndpointIdentity, current: &MlsEndpointIdentity) -> bool {
    previous == current
        || matches!((previous, current),
        (MlsEndpointIdentity::AgentRuntime { agent_id: old, .. },
         MlsEndpointIdentity::AgentRuntime { agent_id: new, .. }) if old == new)
}

/// Match a recipient Welcome's RFC 9420 KeyPackageRef to public local
/// inventory. This is allocation bookkeeping only: it neither admits the
/// Welcome nor authorizes opening it or issuing a durable consume receipt.
pub fn welcome_addresses_key_package(
    delivery: &MlsWelcomeDelivery,
    record: &MlsKeyPackageRecord,
) -> Result<bool> {
    delivery.validate_shape()?;
    let provider = OpenMlsRustCrypto::default();
    let package = decode_key_package(&provider, record)?;
    let reference = package.hash_ref(provider.crypto()).map_err(mls_error)?;
    let bytes = decode(delivery.ciphertext_base64url.as_str())?;
    let message = MlsMessageIn::tls_deserialize_exact(bytes.as_slice()).map_err(mls_error)?;
    let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
        return Err(Error::Protocol(
            "MLS delivery does not contain a Welcome".to_owned(),
        ));
    };
    Ok(welcome
        .secrets()
        .iter()
        .any(|secret| secret.new_member() == reference))
}

/// Realm and Sidecar groups carry RFC 9420 handshakes as PublicMessage.
/// The signed scope selects the policy independently of its hashed group id.
pub(super) fn handshake_policy(scope: &ScopeRef) -> Result<openmls::prelude::WireFormatPolicy> {
    scope.requires_public_mls_handshake()?;
    Ok(openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
}

/// AEAD parameters fixed by the MLS ciphersuite for the live Signal rail.
///
/// `encoding.md` §10.1 splits the `aead_profile` vocabulary by how the key was
/// obtained, not by which envelope carries it: application-layer HPKE encryption
/// surfaces take `hpke-suite-registry.json`, while every domain whose key comes
/// out of the MLS exporter takes the `canonical_id` of the
/// `mls-ciphersuite-registry.json` row the group at `key_ref.group_state_ref`
/// actually negotiated. Content encryption is in the second set
/// (`crypto-media/encryption-and-audit.md` §2.10.2 states it verbatim and
/// forbids an HPKE suite name *or any local alias*), so both domains resolve
/// their algorithm here rather than naming one.
///
/// `#[non_exhaustive]` and resolved through the generated registry so that
/// activating a further ciphersuite is a new variant plus a new arm here — and
/// nothing at all on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExporterAeadSuite {
    /// `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`: `AEAD.Nk` = 16,
    /// `N_AEAD` = 12; the durable u64 counter is zero-padded to that width.
    Aes128Gcm,
}

impl ExporterAeadSuite {
    /// `AEAD.Nk` — the key length `ExpandWithLabel` is asked for
    /// (`encryption-and-audit.md` §2.10.1 for content, the `ak.signal-v1`
    /// registry row for the Signal rail).
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
        }
    }

    /// `N_AEAD`, the AEAD's nonce length.
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 12,
        }
    }

    /// The `mls-ciphersuite-registry.json` `canonical_id` this suite is.
    ///
    /// The inverse of [`resolve`](Self::resolve). It exists so a producer writes
    /// the registry id onto the wire rather than a local spelling —
    /// `encoding.md` §10.1 forbids inventing a third layer of AEAD names.
    pub const fn canonical_id(self) -> &'static str {
        match self {
            Self::Aes128Gcm => ARKRET_MLS_CIPHERSUITE_CANONICAL_ID,
        }
    }

    /// Resolve an `aead_profile` against `mls-ciphersuite-registry.json`.
    ///
    /// Two separate gates, both required by `encoding.md` §10.1: the row must
    /// exist, and it must be `active`. A `reserved` row (the ChaCha20 and the
    /// two PQ hybrid rows today) MUST NOT appear on the wire before its
    /// activation requirements are met and the registry is released, so it is
    /// rejected here rather than silently accepted because the underlying
    /// library happens to implement it.
    pub fn resolve(aead_profile: &str) -> Result<Self> {
        let row = MLS_CIPHERSUITES
            .iter()
            .find(|row| row.canonical_id == aead_profile)
            .ok_or_else(|| {
                Error::Protocol(format!(
                    "{}: aead_profile {aead_profile} is not a registered MLS ciphersuite",
                    ReasonCode::UNSUPPORTED_AEAD_PROFILE
                ))
            })?;
        if row.status != "active" {
            return Err(Error::Protocol(format!(
                "{}: MLS ciphersuite {aead_profile} is {} and MUST NOT appear on the wire",
                ReasonCode::UNSUPPORTED_AEAD_PROFILE,
                row.status
            )));
        }
        if aead_profile == ARKRET_MLS_CIPHERSUITE_CANONICAL_ID {
            return Ok(Self::Aes128Gcm);
        }
        // An active registry row this build has no AEAD implementation for.
        // Fail closed rather than fall back to another suite's algorithm.
        Err(Error::Protocol(format!(
            "{}: no exporter AEAD implementation for active MLS ciphersuite {aead_profile}",
            ReasonCode::UNSUPPORTED_AEAD_PROFILE
        )))
    }

    pub(crate) fn encrypt(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::Aes128Gcm => aes128_gcm(key)?
                .encrypt(
                    &aes_gcm_nonce(nonce)?.into(),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| Error::Crypto("exporter AEAD encryption failed".to_owned())),
        }
    }

    pub(crate) fn decrypt(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::Aes128Gcm => aes128_gcm(key)?
                .decrypt(
                    &aes_gcm_nonce(nonce)?.into(),
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| Error::Crypto("exporter AEAD tag check failed".to_owned())),
        }
    }
}

fn aes128_gcm(key: &[u8]) -> Result<Aes128Gcm> {
    Aes128Gcm::new_from_slice(key)
        .map_err(|_| Error::Crypto("invalid AES-128-GCM key length".to_owned()))
}

fn aes_gcm_nonce(nonce: &[u8]) -> Result<[u8; 12]> {
    nonce
        .try_into()
        .map_err(|_| Error::Crypto("AES-GCM nonce must be 12 bytes".to_owned()))
}

pub struct ArkretMlsGroup {
    pub(super) installed_recovery: Option<InstalledMlsRecovery>,
    pub(super) content_roots: BTreeMap<String, arkret_models_crypto::ContentRootSecret>,
    pub(super) identity: ArkretMlsIdentity,
    pub(super) group: MlsGroup,
    /// The effective security scope this group serves.
    ///
    /// Held explicitly because the `group_id` is a one-way digest of it: after
    /// the 2218 ruling nothing can recover the scope from the group, so the
    /// only way to keep knowing it is to carry it. It also pins the handshake
    /// wire-format policy, which used to be re-derived from the `group_id`
    /// bytes.
    pub(super) scope: ScopeRef,
    /// The scope's derived `group_id`, in its wire spelling.
    ///
    /// Held rather than recomputed per call so the accessor stays infallible.
    /// Every constructor checks it against the raw bytes the OpenMLS group
    /// actually carries, so the two can never disagree.
    pub(super) group_id: MlsGroupId,
    /// Accepted-transition-derived member attribution. It is persisted inside
    /// the same opaque T3 snapshot as the RFC 9420 state and is never inferred
    /// from BasicCredential bytes alone.
    pub(super) leaf_bindings: BTreeMap<u32, MlsVerifiedLeafBinding>,
    /// Monotonic per-device AEAD nonce counter for the
    /// `ak.signal_exporter_aead.v1` Signal scheme. Persisted with the group
    /// snapshot so a device never repeats a nonce within one MLS epoch.
    pub(super) signal_nonce_counter: crate::signal::SignalNonceCounter,
    /// Exact wire identity of this holder's staged Commit. Own ciphertext
    /// cannot be authenticated by replaying it through OpenMLS after sending.
    pub(super) own_pending_commit_digest: Option<Hash>,
}

#[derive(Clone, Debug)]
pub struct MlsMemberAdditionArtifacts {
    pub commit: MlsCommitEnvelope,
    pub welcome: MlsWelcomeDraft,
}

#[derive(Clone, Debug)]
pub struct MlsMemberBatchAdditionArtifacts {
    pub commit: MlsCommitEnvelope,
    pub welcomes: Vec<MlsWelcomeDraft>,
}

/// Member-side bytes that the producer signs and places in the authority's
/// recipient queue as an [`MlsWelcomeDelivery`]. It is not a shared Event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsWelcomeDraft {
    pub recipient: MlsEndpointIdentity,
    pub keypackage_claim_ref: KeypackageClaimId,
    pub ciphertext_base64url: Base64UrlString,
}

/// Result of removing one or more leaves from an MLS group.
///
/// Unlike `MlsMemberAdditionArtifacts`, Remove never produces a Welcome — surviving
/// members simply apply the commit to advance the epoch. The list of
/// `removed_leaves` makes the audit trail explicit so callers can correlate
/// the result with the originating `ak.device.revoke` / `ak.member.state`
/// events.
#[derive(Clone, Debug)]
pub struct MlsMemberRemovalArtifacts {
    pub commit: MlsCommitEnvelope,
    /// Raw OpenMLS leaf indices that were removed by this commit, in the
    /// order they appeared in the original group state.
    pub removed_leaves: Vec<u32>,
    /// The complete actor identities whose leaves were removed (one per leaf, may
    /// contain duplicates if the actor had multiple leaves / devices in
    /// the same group). Includes Station identity for downstream membership authorization.
    pub removed_actors: Vec<ActorId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsVerifiedLeafBinding {
    pub leaf_index: u32,
    /// Full accepted member identity; the endpoint is only signing evidence.
    pub actor_id: ActorId,
    pub endpoint: MlsEndpointIdentity,
    pub signature_key: Base64UrlString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorize_event_id: Option<EventId>,
}

// NOTE: `MlsMemberRemovalArtifacts` / `MlsMemberAdditionArtifacts` /
// `MlsMemberBatchAdditionArtifacts` no longer carry `commit_operation` /
// `welcome_device_message_target` projections. The envelope -> local scheduler draft and envelope
// -> `DeviceMessageTarget` bindings live in `arkret-event-draft`
// (`MlsEnvelopeOperationExt`, `MlsWelcomeTargetExt`) so this OpenMLS-isolation
// layer never depends on the drafting / collaboration crates.

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OpenMlsStateSnapshot {
    installed_recovery: Option<InstalledMlsRecovery>,
    content_roots: BTreeMap<String, arkret_models_crypto::ContentRootSecret>,
    context: String,
    group_id: MlsGroupId,
    /// The effective security scope, persisted because the `group_id` above is
    /// a one-way digest of it. Without this the restored group could not tell
    /// whether its own handshakes are public, and no amount of parsing the
    /// `group_id` would bring it back.
    scope: ScopeRef,
    epoch: u64,
    actor_id: ActorId,
    endpoint: MlsEndpointIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint_auth_bundle: Option<arkret_wire::EndpointAuthBundleEntry>,
    profile: ArkretMlsIdentityProfile,
    signer_public_key: String,
    storage_entries: PrivateEntries,
    leaf_bindings: BTreeMap<u32, MlsVerifiedLeafBinding>,
    /// Required counter continuity and its exact verified endpoint domain.
    /// Missing state cannot be interpreted as a fresh counter.
    signal_nonce_counter: crate::signal::SignalNonceCounter,
    own_pending_commit_digest: Option<Hash>,
}

/// Local checkpoint evidence for the one epoch whose binding lives in AAD.
/// This contains public material only and is never an authority assertion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InstalledMlsRecovery {
    base_group_info: Vec<u8>,
    base_ratchet_tree: Vec<u8>,
    commit: MlsCommitEnvelope,
    recovery: arkret_models_crypto::ContentRecoveryBinding,
    binding: MlsGovernanceBindingPayload,
}

impl InstalledMlsRecovery {
    fn verify_group(&self, group: &ArkretMlsGroup) -> Result<()> {
        let wire = decode(&self.commit.commit)?;
        if self.commit.group_id != group.group_id()
            || self.commit.epoch != group.epoch()
            || self.binding.effective_scope() != group.scope()
            || self.binding.next_epoch() != group.epoch()
            || canonical::sha256_digest(&wire) != self.commit.commit_digest.as_str()
        {
            return Err(Error::Protocol(
                "recovery checkpoint coordinates differ".into(),
            ));
        }
        let current = MlsGovernanceBindingPublicState::new(
            group.scope().clone(),
            Some(self.recovery.base_group_state_ref.clone()),
            self.recovery.expected_epoch,
            self.binding.key_access_revision(),
        );
        let mut replay = crate::MlsPublicGroupTracker::from_accepted_external(
            &self.base_group_info,
            &self.base_ratchet_tree,
            group.group_id().as_str(),
            self.recovery.expected_epoch,
        )?;
        replay.process_recovery_external_commit(&wire, &self.recovery, &current, &self.binding)?;
        let (info, tree) = group.public_group_state_bytes()?;
        replay.verify_publication(&info, &tree)
    }
}

impl ArkretMlsGroup {
    /// Whether this member still has an active leaf in the group. A client that
    /// processes a Remove commit targeting itself becomes inactive and must not
    /// treat subsequent epoch failures as an ordinary sync lag.
    pub fn is_active(&self) -> bool {
        self.group.is_active()
    }

    pub fn identity(&self) -> &ArkretMlsIdentity {
        &self.identity
    }

    /// Install the complete binding map derived from the accepted Genesis or
    /// winning Add/Commit transition. The map must cover every occupied leaf
    /// exactly once and match the RFC 9420 credential and signature key byte
    /// for byte before it can enter the durable T3 snapshot.
    pub fn install_verified_leaf_bindings(
        &mut self,
        bindings: Vec<MlsVerifiedLeafBinding>,
    ) -> Result<()> {
        let members = self
            .group
            .members()
            .map(|member| (member.index.u32(), member))
            .collect::<BTreeMap<_, _>>();
        if bindings.len() != members.len() {
            return Err(Error::Protocol(
                "verified MLS leaf bindings do not cover every occupied leaf".to_owned(),
            ));
        }
        let mut installed = BTreeMap::new();
        for binding in bindings {
            let member = members.get(&binding.leaf_index).ok_or_else(|| {
                Error::Protocol("verified MLS binding names an empty leaf".to_owned())
            })?;
            if installed.contains_key(&binding.leaf_index) {
                return Err(Error::Protocol(
                    "duplicate verified MLS leaf binding".to_owned(),
                ));
            }
            binding.actor_id.validate()?;
            if Some(binding.endpoint.principal_id()) != binding.actor_id.signing_principal_id() {
                return Err(Error::Protocol(
                    "verified MLS binding principal differs from endpoint actor".to_owned(),
                ));
            }
            match &binding.endpoint {
                MlsEndpointIdentity::HumanDevice { .. } => {
                    if binding.device_authorize_event_id.is_none() {
                        return Err(Error::Protocol(
                            "ordinary MLS leaf binding omits device authorization Event".to_owned(),
                        ));
                    }
                }
                MlsEndpointIdentity::AgentRuntime { .. } => {}
            }
            let expected_credential =
                arkret_models_crypto::mls_basic_credential_identity(&binding.actor_id)?;
            if member.credential.serialized_content() != expected_credential.as_slice() {
                return Err(Error::Protocol(
                    "verified MLS binding credential differs from the occupied leaf".to_owned(),
                ));
            }
            let signature_key = base64url_decode(binding.signature_key.as_str())?;
            if signature_key.as_slice() != member.signature_key.as_slice() {
                return Err(Error::Protocol(
                    "verified MLS binding signature key differs from the occupied leaf".to_owned(),
                ));
            }
            installed.insert(binding.leaf_index, binding);
        }
        self.leaf_bindings = installed;
        Ok(())
    }

    pub fn install_local_creator_binding(
        &mut self,
        actor_id: ActorId,
        device_authorize_event_id: Option<EventId>,
    ) -> Result<()> {
        let members = self.group.members().collect::<Vec<_>>();
        if members.len() != 1 || members[0].index.u32() != 0 {
            return Err(Error::Protocol(
                "local creator binding requires the unique epoch-0 leaf".to_owned(),
            ));
        }
        let member = &members[0];
        let credential_actor_id = arkret_models_crypto::decode_mls_basic_credential_identity(
            member.credential.serialized_content(),
        )?;
        if credential_actor_id != actor_id {
            return Err(Error::Protocol(
                "creator BasicCredential differs from the supplied ActorId".to_owned(),
            ));
        }
        let signature_key = Base64UrlString::new(base64url_encode(member.signature_key.as_slice()))
            .map_err(|error| Error::Protocol(error.to_owned()))?;
        self.install_verified_leaf_bindings(vec![MlsVerifiedLeafBinding {
            leaf_index: 0,
            actor_id,
            endpoint: self.identity.endpoint.clone(),
            signature_key,
            device_authorize_event_id,
        }])
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn install_test_leaf_bindings(
        &mut self,
        endpoints: Vec<MlsEndpointIdentity>,
    ) -> Result<()> {
        let mut remaining = endpoints;
        let mut bindings = Vec::new();
        for leaf in self.active_author_leaves() {
            let crate::AuthorLeafCredential::Basic { identity } = leaf.credential else {
                return Err(Error::Protocol(
                    "test MLS leaf is not BasicCredential".to_owned(),
                ));
            };
            let actor_id = arkret_models_crypto::decode_mls_basic_credential_identity(&identity)?;
            let position = remaining
                .iter()
                .position(|endpoint| match endpoint {
                    MlsEndpointIdentity::HumanDevice { principal_id, .. } => {
                        actor_id.signing_principal_id() == Some(principal_id)
                    }
                    MlsEndpointIdentity::AgentRuntime { agent_id, .. } => {
                        actor_id.signing_principal_id() == Some(agent_id)
                    }
                })
                .ok_or_else(|| {
                    Error::Protocol("test MLS endpoint does not match a leaf".to_owned())
                })?;
            let endpoint = remaining.remove(position);
            let device_authorize_event_id =
                matches!(endpoint, MlsEndpointIdentity::HumanDevice { .. }).then(|| {
                    EventId::new("ak:event:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1".to_owned())
                        .expect("fixed test Event id is valid")
                });
            bindings.push(MlsVerifiedLeafBinding {
                leaf_index: leaf.leaf_index,
                actor_id,
                endpoint,
                signature_key: Base64UrlString::new(base64url_encode(&leaf.signature_key))
                    .map_err(|error| Error::Protocol(error.to_owned()))?,
                device_authorize_event_id,
            });
        }
        if !remaining.is_empty() {
            return Err(Error::Protocol(
                "test MLS endpoints leave phantom members".to_owned(),
            ));
        }
        self.install_verified_leaf_bindings(bindings)
    }

    pub fn verified_leaf_bindings(&self) -> Result<Vec<MlsVerifiedLeafBinding>> {
        self.require_complete_leaf_bindings()?;
        Ok(self.leaf_bindings.values().cloned().collect())
    }

    /// Return the previously verified bindings that still match occupied
    /// leaves after staging a membership transition. A newly added leaf is
    /// deliberately absent until the caller supplies its independently
    /// verified authority evidence and installs the complete post-transition
    /// map with [`Self::install_verified_leaf_bindings`].
    pub fn retained_verified_leaf_bindings(&self) -> Result<Vec<MlsVerifiedLeafBinding>> {
        let members = self
            .group
            .members()
            .map(|member| (member.index.u32(), member))
            .collect::<BTreeMap<_, _>>();
        let mut retained = Vec::with_capacity(self.leaf_bindings.len());
        for binding in self.leaf_bindings.values() {
            let Some(member) = members.get(&binding.leaf_index) else {
                continue;
            };
            if member.credential.serialized_content()
                != arkret_models_crypto::mls_basic_credential_identity(&binding.actor_id)?
                    .as_slice()
                || member.signature_key.as_slice()
                    != base64url_decode(binding.signature_key.as_str())?.as_slice()
            {
                return Err(Error::Protocol(
                    "retained MLS leaf binding differs from the occupied leaf".to_owned(),
                ));
            }
            retained.push(binding.clone());
        }
        Ok(retained)
    }

    fn require_complete_leaf_bindings(&self) -> Result<()> {
        let occupied = self
            .group
            .members()
            .map(|member| member.index.u32())
            .collect::<Vec<_>>();
        if occupied.len() != self.leaf_bindings.len()
            || occupied
                .iter()
                .any(|index| !self.leaf_bindings.contains_key(index))
        {
            return Err(Error::Protocol(
                "MLS member attribution is unavailable until accepted transition bindings are installed"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// Read the governance binding authenticated by the live RFC 9420 GroupContext.
    pub fn authenticated_governance_binding(&self) -> Result<MlsGovernanceBindingPayload> {
        let extension = self
            .group
            .extensions()
            .unknown(MLS_GOVERNANCE_BINDING_EXTENSION_TYPE)
            .ok_or_else(|| {
                Error::Protocol(
                    "MLS governance binding GroupContext extension is missing".to_owned(),
                )
            })?;
        MlsGovernanceBindingPayload::from_deterministic_cbor(&extension.0)
            .map_err(|error| Error::Protocol(error.to_string()))
    }

    /// The effective security scope this group serves.
    pub fn scope(&self) -> &ScopeRef {
        &self.scope
    }

    /// The full local actor restored with this group's private state.
    pub fn local_actor_id(&self) -> &ActorId {
        &self.identity.actor_id
    }

    /// The local endpoint restored with this group's private state.
    pub fn local_endpoint_identity(&self) -> MlsEndpointIdentity {
        self.identity.endpoint_identity()
    }

    /// The RFC 9420 `group_id` in its wire spelling, always 43 characters.
    ///
    /// Equal by construction to `self.scope().canonical_mls_group_id()` and to
    /// the raw bytes the OpenMLS group carries; every constructor checks that
    /// before handing out an `ArkretMlsGroup`.
    pub fn group_id(&self) -> MlsGroupId {
        self.group_id.clone()
    }

    pub fn ratchet_tree(&self) -> Result<String> {
        let bytes = self
            .group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(mls_error)?;
        Ok(encode(&bytes))
    }

    /// Exact RFC 9420 MLSMessage(GroupInfo) and external ratchet-tree bytes
    /// for the installed epoch's content-addressed Genesis or Commit publication.
    pub fn public_group_state_bytes(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let group_info = self
            .group
            .export_group_info(
                self.identity.provider.crypto(),
                &self.identity.signer,
                false,
            )
            .map_err(mls_error)?
            .tls_serialize_detached()
            .map_err(mls_error)?;
        let ratchet_tree = self
            .group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(mls_error)?;
        Ok((group_info, ratchet_tree))
    }

    /// Export the staged next epoch's public material without installing it
    /// into the live holder. These exact bytes are uploaded before signing the
    /// Commit Event; only authority acceptance can later adopt private state.
    pub fn pending_public_group_state_bytes(
        &self,
        envelope: &MlsCommitEnvelope,
        binding: &MlsGovernanceBindingPayload,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut candidate = self.restore_candidate(&self.export_state_record()?)?;
        candidate.verify_exact_own_pending_commit(envelope)?;
        candidate
            .verify_governance_binding_for_next_epoch(binding)
            .map_err(|error| Error::Protocol(error.code().into()))?;
        let pending = candidate.group.pending_commit().ok_or_else(|| {
            Error::Protocol("public material requires a staged own Commit".into())
        })?;
        let actual = decode_group_context_governance_binding(pending.group_context())?;
        crate::verify_historical_governance_binding(&actual, binding)
            .map_err(|error| Error::Protocol(error.code().into()))?;
        candidate
            .group
            .merge_pending_commit(&candidate.identity.provider)
            .map_err(mls_error)?;
        candidate.public_group_state_bytes()
    }

    pub fn required_keypackage_capabilities(&self) -> Result<Vec<String>> {
        group_required_capabilities(self.group.extensions())
    }

    /// Verify the same next-epoch governance-binding coordinates used by the
    /// live add/remove Commit path and return an opaque typed success effect.
    pub fn verify_governance_binding_for_next_epoch(
        &self,
        binding: &MlsGovernanceBindingPayload,
    ) -> std::result::Result<VerifiedMlsGovernanceBinding, crate::MlsGovernanceBindingRejection>
    {
        crate::verify_next_epoch_governance_binding(&self.group_id(), self.epoch(), binding)
    }

    /// Derive an MLS RFC 9420 §8.5 exporter secret bound to the current
    /// epoch's key schedule. The output is deterministic for a given
    /// `(group, epoch, label, context, length)` and rotates on every commit,
    /// so two members on the same epoch derive identical bytes without
    /// exchanging material.
    ///
    /// Used for spec-defined key derivations layered on the group secret —
    /// e.g. the reaction routing root (`encryption-and-audit.md` §2.9, label
    /// `ak.reaction-routing-root-v1`, canonical effective-scope context) and SFrame media
    /// keys (`media-service-binding.md` §8.1). Callers MUST treat the returned
    /// bytes as secret key material (never log or persist them in the clear).
    /// The returned buffer is [`Zeroizing`] — it is wiped on drop.
    pub fn export_secret(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.group
            .export_secret(self.identity.provider.crypto(), label, context, length)
            .map(|secret| Zeroizing::new(secret.as_slice().to_vec()))
            .map_err(mls_error)
    }

    /// `canonical_id` of the ciphersuite this group negotiated.
    ///
    /// The wire value comes from the registry constant, never from the
    /// third-party `Ciphersuite` `Debug` form; the OpenMLS value is only
    /// compared, so an unexpected suite fails closed instead of being
    /// stringified onto the wire.
    pub fn group_ciphersuite_canonical_id(&self) -> Result<&'static str> {
        if self.group.ciphersuite() == ARKRET_MLS_CIPHERSUITE {
            Ok(ARKRET_MLS_CIPHERSUITE_CANONICAL_ID)
        } else {
            Err(Error::Protocol(format!(
                "{}: MLS group negotiated a ciphersuite with no registered canonical_id",
                ReasonCode::UNSUPPORTED_AEAD_PROFILE
            )))
        }
    }

    /// Compose the §10.1 full-width content counter nonce.
    /// Counter that must be frozen into the next exporter content header
    /// before encryption. The subsequent encryption consumes exactly this value.
    /// Return the sender-domain string derived from the unique active local
    /// BasicCredential leaf. Callers use this value when freezing the
    /// pre-encryption header; they must not infer it from UI profile state.
    pub fn local_content_sender_domain(&self) -> Result<String> {
        let mut own_leaves = self
            .group
            .members()
            .filter(|member| member.signature_key.as_slice() == self.identity.signer.public());
        let own_leaf = own_leaves.next().ok_or_else(|| {
            Error::Protocol("local MLS sender has no active leaf in this group".to_owned())
        })?;
        if own_leaves.next().is_some() {
            return Err(Error::Protocol(
                "local MLS signer matches multiple active leaves".to_owned(),
            ));
        }
        if own_leaf.credential.credential_type() != openmls::prelude::CredentialType::Basic {
            return Err(Error::Protocol(
                "local MLS sender leaf is not a BasicCredential".to_owned(),
            ));
        }
        let actual_identity = own_leaf.credential.serialized_content();
        let identity = std::str::from_utf8(actual_identity).map_err(|_| {
            Error::Protocol("active local MLS leaf identity is not canonical UTF-8".to_owned())
        })?;
        Ok(identity.to_owned())
    }

    /// Exact endpoint provenance from the installed accepted roster. Current
    /// native authorization and the global recovery barrier remain send gates
    /// at the caller; UI identity or a caller-supplied Event ref is insufficient.
    pub fn local_content_endpoint(&self) -> Result<arkret_models_crypto::ContentEndpoint> {
        self.require_complete_leaf_bindings()?;
        let binding = self
            .leaf_bindings
            .get(&self.group.own_leaf_index().u32())
            .ok_or_else(|| {
                Error::Protocol("local content endpoint has no accepted leaf binding".into())
            })?;
        if binding.actor_id != self.identity.actor_id
            || binding.endpoint != self.identity.endpoint
            || binding.signature_key.as_str() != encode(self.identity.signer.public())
        {
            return Err(Error::Protocol(
                "local content endpoint differs from accepted leaf provenance".into(),
            ));
        }
        let (endpoint, authorization_event_ref) = match &binding.endpoint {
            MlsEndpointIdentity::HumanDevice { device_id, .. } => (
                EndpointId::Device {
                    device_id: device_id.clone(),
                },
                binding.device_authorize_event_id.clone().ok_or_else(|| {
                    Error::Protocol("Device leaf omits its authorization Event".into())
                })?,
            ),
            MlsEndpointIdentity::AgentRuntime {
                verification_method,
                agent_key_authorize_event_id,
                ..
            } => (
                EndpointId::AgentRuntime {
                    verification_method: verification_method.clone(),
                },
                agent_key_authorize_event_id.clone(),
            ),
        };
        Ok(arkret_models_crypto::ContentEndpoint {
            actor_id: binding.actor_id.clone(),
            endpoint,
            authorization_event_ref,
            signature_key_base64url: binding.signature_key.as_str().to_owned(),
        })
    }

    /// Resolve the original producer through this exact accepted epoch's leaf
    /// provenance. The caller independently authenticates the original Event
    /// and covering Commit; this lookup does not confer write or read access.
    pub fn original_content_endpoint(
        &self,
        event: &arkret_wire::Event,
    ) -> Result<arkret_models_crypto::ContentEndpoint> {
        self.require_complete_leaf_bindings()?;
        crate::content_endpoint_from_verified_roster(
            &self.scope,
            self.leaf_bindings.values(),
            event,
        )
    }

    fn verified_local_content_sender_domain(&self, declared: &str) -> Result<Vec<u8>> {
        let derived_sender_domain = self.local_content_sender_domain()?;
        if derived_sender_domain != declared {
            return Err(Error::Protocol(
                "pre-encryption sender domain does not match the active local MLS leaf".to_owned(),
            ));
        }
        Ok(derived_sender_domain.into_bytes())
    }

    /// Snapshot complete member identities from the accepted binding map.
    /// Same-principal identities at different Stations remain distinct.
    pub fn member_actor_ids(&self) -> Result<Vec<ActorId>> {
        self.require_complete_leaf_bindings()?;
        Ok(self
            .leaf_bindings
            .values()
            .map(|binding| binding.actor_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect())
    }

    /// Signing-principal projection for cryptographic lookup only. This loses
    /// Station identity and MUST NOT be used for membership or roster authority.
    pub fn member_principal_ids(&self) -> Result<Vec<DidCoreId>> {
        self.require_complete_leaf_bindings()?;
        Ok(self
            .leaf_bindings
            .values()
            .map(|binding| binding.actor_id.require_signing_principal_id().cloned())
            .collect::<arkret_wire::Result<std::collections::BTreeSet<_>>>()?
            .into_iter()
            .collect())
    }

    /// Snapshot the group's active leaves for identity and key binding
    /// verification. Unlike
    /// [`Self::member_principal_ids`] this does NOT dedupe — duplicate
    /// credential identities must stay visible so
    /// callers can verify identity and key bindings against the exact winning state.
    pub fn occupied_endpoint_leaves(&self) -> Result<Vec<crate::MlsPublicEndpointLeaf>> {
        crate::public_group_state::public_leaves(self.group.public_group())
    }

    pub fn active_author_leaves(&self) -> Vec<crate::AuthorLeaf> {
        self.group
            .members()
            .map(|member| {
                let leaf_node_canonical_bytes = self
                    .group
                    .public_group()
                    .leaf(member.index)
                    .expect("member iterator only yields occupied LeafNodes")
                    .tls_serialize_detached()
                    .expect("verified RFC 9420 LeafNode serializes canonically");
                let credential = if member.credential.credential_type()
                    == openmls::prelude::CredentialType::Basic
                {
                    crate::AuthorLeafCredential::Basic {
                        // Author verification is byte-exact. Principal
                        // ownership comes from the verified group-local leaf
                        // binding, not from reinterpretation of these bytes.
                        identity: member.credential.serialized_content().to_vec(),
                    }
                } else {
                    crate::AuthorLeafCredential::Other {
                        credential_type: format!("{:?}", member.credential.credential_type()),
                    }
                };
                crate::AuthorLeaf {
                    leaf_index: member.index.u32(),
                    credential,
                    signature_key: member.signature_key,
                    leaf_node_canonical_bytes,
                }
            })
            .collect()
    }

    /// Build the [`crate::AuthorGroupStateView`] for this group's current
    /// state. The caller supplies the `group_state_ref` it has verified as
    /// the winning group state for this epoch (accepted genesis / winning
    /// commit event id).
    pub fn author_group_state_view(&self, group_state_ref: &str) -> crate::AuthorGroupStateView {
        crate::AuthorGroupStateView {
            group_id: self.group_id(),
            epoch: self.epoch(),
            group_state_ref: group_state_ref.to_owned(),
            active_leaves: self.active_author_leaves(),
        }
    }

    pub fn export_state_record(&self) -> Result<MlsGroupStateRecord> {
        self.require_complete_leaf_bindings()?;
        if self.has_pending_commit() != self.own_pending_commit_digest.is_some() {
            return Err(Error::Protocol(
                "MLS pending Commit has no exact wire binding".into(),
            ));
        }
        let snapshot = OpenMlsStateSnapshot {
            installed_recovery: self.installed_recovery.clone(),
            content_roots: self.content_roots.clone(),
            context: ARKRET_OPENMLS_STATE_SNAPSHOT.to_owned(),
            group_id: self.group_id.clone(),
            scope: self.scope.clone(),
            epoch: self.epoch(),
            actor_id: self.identity.actor_id.clone(),
            endpoint: self.identity.endpoint.clone(),
            endpoint_auth_bundle: self.identity.endpoint_auth_bundle.clone(),
            profile: self.identity.profile().clone(),
            signer_public_key: encode(self.identity.signer.public()),
            storage_entries: PrivateEntries(snapshot_provider_storage(&self.identity.provider)?),
            leaf_bindings: self.leaf_bindings.clone(),
            signal_nonce_counter: self.signal_nonce_counter.clone(),
            own_pending_commit_digest: self.own_pending_commit_digest.clone(),
        };
        Ok(MlsGroupStateRecord {
            group_id: snapshot.group_id.clone(),
            actor_id: snapshot.actor_id.clone(),
            endpoint: snapshot.endpoint.clone(),
            epoch: snapshot.epoch,
            serialized_state: Zeroizing::new(serde_json::to_vec(&snapshot)?),
            updated_at: arkret_canonical::Timestamp::now(),
        })
    }

    pub fn persist_state(&self, store: &mut impl MlsGroupStateSink) -> Result<()> {
        store
            .put_mls_group_state(self.export_state_record()?)
            .map_err(Into::into)
    }

    pub fn restore_from_state_record(record: &MlsGroupStateRecord) -> Result<Self> {
        Self::restore_checked(record, ArkretMlsIdentity::validate_local_authority)
    }

    /// Restore an isolated codec fixture with a preassigned actor ID.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn restore_test_codec_group(record: &MlsGroupStateRecord) -> Result<Self> {
        Self::restore_checked(record, ArkretMlsIdentity::validate_test_codec_authority)
    }

    // An internal fork retains exactly the already verified credential.
    // Never import different authority from an untrusted pending transition.
    fn restore_candidate(&self, record: &MlsGroupStateRecord) -> Result<Self> {
        Self::restore_checked(record, |candidate| {
            if candidate.actor_id != self.identity.actor_id
                || candidate.endpoint != self.identity.endpoint
                || candidate.profile != self.identity.profile
                || candidate.signer.public() != self.identity.signer.public()
                || candidate.endpoint_auth_bundle != self.identity.endpoint_auth_bundle
            {
                return Err(Error::Protocol(
                    "MLS candidate changed local authority".into(),
                ));
            }
            candidate.validate_local_binding()
        })
    }

    fn restore_checked(
        record: &MlsGroupStateRecord,
        check: impl FnOnce(&ArkretMlsIdentity) -> Result<()>,
    ) -> Result<Self> {
        let snapshot: OpenMlsStateSnapshot = serde_json::from_slice(&record.serialized_state)?;
        if snapshot.context != ARKRET_OPENMLS_STATE_SNAPSHOT {
            return Err(Error::Protocol(
                "unsupported OpenMLS state snapshot".to_owned(),
            ));
        }
        if snapshot.group_id != record.group_id
            || snapshot.epoch != record.epoch
            || snapshot.actor_id != record.actor_id
            || snapshot.endpoint != record.endpoint
        {
            return Err(Error::Protocol(
                "OpenMLS state snapshot metadata mismatch".to_owned(),
            ));
        }
        // The persisted scope is what decides the handshake policy below, so a
        // snapshot whose scope does not derive its own group_id is rejected
        // here rather than quietly serving the wrong policy.
        let group_id = snapshot.scope.canonical_mls_group_id()?;
        if group_id != snapshot.group_id {
            return Err(Error::Protocol(
                "OpenMLS state snapshot scope does not derive its own group_id".to_owned(),
            ));
        }

        let provider = OpenMlsRustCrypto::default();
        restore_provider_storage(&provider, &snapshot.storage_entries)?;
        let signer_public_key = decode(&snapshot.signer_public_key)?;
        let signer = SignatureKeyPair::read(
            provider.storage(),
            &signer_public_key,
            ARKRET_MLS_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| Error::Protocol("OpenMLS signer is missing from snapshot".to_owned()))?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(snapshot.profile.credential_bytes(&record.actor_id)?)
                .into(),
            signature_key: signer.public().into(),
        };
        let raw_group_id = GroupId::from_slice(&decode(record.group_id.as_str())?);
        let group = MlsGroup::load(provider.storage(), &raw_group_id)
            .map_err(mls_error)?
            .ok_or_else(|| Error::Protocol("OpenMLS group state is missing".to_owned()))?;
        if group.configuration().wire_format_policy() != handshake_policy(&snapshot.scope)? {
            return Err(Error::Protocol(
                "OpenMLS snapshot does not enforce the handshake wire-format policy its scope requires"
                    .to_owned(),
            ));
        }
        if group.epoch().as_u64() != record.epoch {
            return Err(Error::Protocol(
                "OpenMLS restored epoch mismatch".to_owned(),
            ));
        }
        if group.pending_commit().is_some() != snapshot.own_pending_commit_digest.is_some() {
            return Err(Error::Protocol(
                "MLS snapshot pending Commit has no exact wire binding".into(),
            ));
        }

        let bindings = snapshot.leaf_bindings;
        let mut restored = Self {
            installed_recovery: snapshot.installed_recovery,
            identity: ArkretMlsIdentity {
                actor_id: record.actor_id.clone(),
                endpoint: record.endpoint.clone(),
                endpoint_auth_bundle: snapshot.endpoint_auth_bundle,
                profile: snapshot.profile,
                provider,
                signer,
                credential,
            },
            group,
            scope: snapshot.scope,
            group_id,
            leaf_bindings: BTreeMap::new(),
            signal_nonce_counter: snapshot.signal_nonce_counter,
            own_pending_commit_digest: snapshot.own_pending_commit_digest,
            content_roots: snapshot.content_roots,
        };
        check(&restored.identity)?;
        if restored.identity.signer.public() != signer_public_key.as_slice()
            || restored.group.ciphersuite() != ARKRET_MLS_CIPHERSUITE
        {
            return Err(Error::Protocol(
                "restored MLS signer or ciphersuite mismatch".into(),
            ));
        }
        let required = restored.required_keypackage_capabilities()?;
        validate_group_capability_floor(&restored.group, &required)?;
        if restored.group.is_active() {
            let own = restored
                .group
                .own_leaf_node()
                .ok_or_else(|| Error::Protocol("active MLS snapshot lacks local leaf".into()))?;
            if own.signature_key().as_slice() != restored.identity.signer.public()
                || crate::identity::endpoint_bundle_id(own)?.as_ref()
                    != restored
                        .identity
                        .endpoint_auth_bundle
                        .as_ref()
                        .map(|entry| &entry.endpoint_auth_bundle_id)
            {
                return Err(Error::Protocol(
                    "MLS snapshot endpoint differs from local leaf".into(),
                ));
            }
        }
        restored.install_verified_leaf_bindings(bindings.into_values().collect())?;
        if restored.group.is_active() {
            restored.local_content_endpoint()?;
        }
        restored
            .signal_nonce_counter
            .validate(&restored.group_id(), restored.epoch())?;
        if let Some(context) = &restored.signal_nonce_counter.context
            && context.epoch == restored.epoch()
            && context != &restored.local_signal_nonce_context()?
        {
            return Err(Error::Protocol(
                "restored Signal allocator belongs to another accepted endpoint".into(),
            ));
        }
        if let Some(recovery) = &restored.installed_recovery {
            recovery.verify_group(&restored)?;
        }
        Ok(restored)
    }

    /// Produce a "self-update" commit envelope — the MLS commit that
    /// rotates the local member's leaf-node key without changing
    /// membership. Callers (e.g. inkson's chat Send Secure path) use
    /// this to get a real `MlsCommitEnvelope` over the actual ratchet
    /// state instead of synthesizing one with hardcoded epoch / hash
    /// values.
    ///
    /// Returns an `MlsCommitEnvelope` whose `commit` field is the
    /// TLS-serialised commit message (base64-url encoded) and whose
    /// `commit_digest` is the SHA-256 of that wire bytes — the same
    /// shape the SDK already emits from `add_member` / `remove_member_*`.
    /// The resulting commit remains staged. It is installed only by
    /// [`Self::install_accepted_commit`] after the governance Station has
    /// committed the Event to this scope's independent stream.
    pub fn self_update_commit(&mut self) -> Result<MlsCommitEnvelope> {
        self.self_update_commit_with_optional_governance_binding(None)
    }

    /// Rotate the sender's leaf and replace the fixed GroupContext binding in
    /// the same inline Commit, without changing membership.
    pub fn self_update_commit_with_governance_binding(
        &mut self,
        binding: &MlsGovernanceBindingPayload,
    ) -> Result<MlsCommitEnvelope> {
        self.self_update_commit_with_optional_governance_binding(Some(binding))
    }

    fn self_update_commit_with_optional_governance_binding(
        &mut self,
        binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsCommitEnvelope> {
        if self.has_pending_commit() {
            return Err(Error::Protocol(
                "MLS self-update requires installation of the existing pending Commit".to_owned(),
            ));
        }
        let bundle = if let Some(binding) = binding {
            let extensions = self
                .verify_governance_binding_for_next_epoch(binding)
                .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))
                .and_then(group_context_extensions_for_verified_binding)?;
            self.group
                .commit_builder()
                .consume_proposal_store(false)
                .force_self_update(true)
                .propose_group_context_extensions(extensions)
                .map_err(mls_error)?
                .load_psks(self.identity.provider.storage())
                .map_err(mls_error)?
                .build(
                    self.identity.provider.rand(),
                    self.identity.provider.crypto(),
                    &self.identity.signer,
                    |_| true,
                )
                .map_err(mls_error)?
                .stage_commit(&self.identity.provider)
                .map_err(mls_error)?
        } else {
            self.group
                .self_update(
                    &self.identity.provider,
                    &self.identity.signer,
                    LeafNodeParameters::default(),
                )
                .map_err(mls_error)?
        };
        let commit_bytes = bundle
            .commit()
            .tls_serialize_detached()
            .map_err(mls_error)?;
        let ratchet_tree = Some(self.ratchet_tree()?);
        let commit_digest = Hash::new(canonical::sha256_digest(&commit_bytes))?;
        self.own_pending_commit_digest = Some(commit_digest.clone());
        Ok(MlsCommitEnvelope {
            group_id: self.group_id(),
            epoch: self
                .epoch()
                .checked_add(1)
                .ok_or_else(|| Error::Protocol("MLS epoch overflow".to_owned()))?,
            commit: encode(&commit_bytes),
            commit_digest,
            ratchet_tree,
        })
    }

    /// Whether a local transition still awaits exact authority acceptance.
    pub fn has_pending_commit(&self) -> bool {
        self.group.pending_commit().is_some()
    }

    /// Abandon the exact own candidate after its frozen submission has received
    /// a definitive authority rejection. The caller must establish that terminal
    /// outcome; a timeout, retryable failure or missing response is insufficient.
    /// This preserves the installed epoch and live application ratchets.
    /// An unrelated historical rejection leaves the current candidate untouched.
    pub fn discard_rejected_own_commit(&mut self, envelope: &MlsCommitEnvelope) -> Result<bool> {
        if !self.has_pending_commit()
            || self.own_pending_commit_digest.as_ref() != Some(&envelope.commit_digest)
        {
            return Ok(false);
        }
        self.verify_exact_own_pending_commit(envelope)?;
        self.group
            .clear_pending_commit(self.identity.provider.storage())
            .map_err(mls_error)?;
        self.own_pending_commit_digest = None;
        Ok(true)
    }

    /// Restore one already frozen own transition on its identical private
    /// base, retaining the live base's application ratchets and Signal nonce.
    /// This does not install or authorize a Commit. The caller must still
    /// obtain and verify authority acceptance before merging it.
    pub fn resume_frozen_pending_commit(
        &self,
        frozen: &MlsGroupStateRecord,
        envelope: &MlsCommitEnvelope,
        binding: &MlsGovernanceBindingPayload,
    ) -> Result<Self> {
        let live_record = self.export_state_record()?;
        let live: OpenMlsStateSnapshot = serde_json::from_slice(&live_record.serialized_state)?;
        let mut saved: OpenMlsStateSnapshot = serde_json::from_slice(&frozen.serialized_state)?;
        if live.context != saved.context
            || live.group_id != saved.group_id
            || live.scope != saved.scope
            || live.epoch != saved.epoch
            || live.actor_id != saved.actor_id
            || live.endpoint != saved.endpoint
            || live.profile != saved.profile
            || live.signer_public_key != saved.signer_public_key
            || live.leaf_bindings != saved.leaf_bindings
            || live.installed_recovery != saved.installed_recovery
        {
            return Err(Error::Protocol(
                "frozen MLS transition has another private base".into(),
            ));
        }
        // These are the pinned MemoryStorage adapter's candidate-only entries.
        // All epoch secrets, public context, tree, proposals and identity keys
        // must remain byte-identical. Unknown storage entries also fail closed.
        let candidate_entry = |key: &str| -> Result<bool> {
            let key = decode(key)?;
            Ok([
                b"GroupState".as_slice(),
                b"OwnLeafNodes",
                b"EncryptionKeyPair",
                b"MessageSecrets",
            ]
            .iter()
            .any(|label| key.starts_with(label)))
        };
        for (key, value) in live
            .storage_entries
            .iter()
            .chain(saved.storage_entries.iter())
        {
            if !candidate_entry(key)?
                && (live.storage_entries.get(key) != Some(value)
                    || saved.storage_entries.get(key) != Some(value))
            {
                return Err(Error::Protocol(
                    "frozen MLS transition would replace its private base".into(),
                ));
            }
        }
        for (key, value) in live.storage_entries.iter() {
            if !decode(key)?.starts_with(b"MessageSecrets") {
                continue;
            }
            let original = saved.storage_entries.get(key).ok_or_else(|| {
                Error::Protocol("frozen MLS transition has no matching message secrets".into())
            })?;
            let live_secrets = Zeroizing::new(decode(value)?);
            let saved_secrets = Zeroizing::new(decode(original)?);
            if message_secret_base(&live_secrets)? != message_secret_base(&saved_secrets)? {
                return Err(Error::Protocol(
                    "frozen MLS transition has another message-secret base".into(),
                ));
            }
            // Preserve the entire live store, including every retained epoch's
            // used and skipped generations. Never rewind to the frozen copy.
            if let Some(old) = saved.storage_entries.0.get_mut(key) {
                old.zeroize();
                old.push_str(value);
            }
        }
        saved.signal_nonce_counter = live
            .signal_nonce_counter
            .merge(&saved.signal_nonce_counter)?;
        for (context, root) in live.content_roots {
            if saved
                .content_roots
                .get(&context)
                .is_some_and(|old| old != &root)
            {
                return Err(Error::Protocol(
                    "frozen MLS snapshot conflicts with retained content root".to_owned(),
                ));
            }
            saved.content_roots.insert(context, root);
        }
        let record = MlsGroupStateRecord {
            group_id: frozen.group_id.clone(),
            actor_id: frozen.actor_id.clone(),
            endpoint: frozen.endpoint.clone(),
            epoch: frozen.epoch,
            updated_at: frozen.updated_at,
            serialized_state: Zeroizing::new(serde_json::to_vec(&saved)?),
        };
        let mut resumed = self.restore_candidate(&record)?;
        resumed
            .verify_governance_binding_for_next_epoch(binding)
            .map_err(|rejection| Error::Protocol(rejection.code().into()))?;
        if envelope.group_id != resumed.group_id()
            || Some(envelope.epoch) != resumed.epoch().checked_add(1)
        {
            return Err(Error::Protocol(
                "frozen MLS Commit has another group or epoch".into(),
            ));
        }
        resumed.verify_exact_own_pending_commit(envelope)?;
        let pending = resumed
            .group
            .pending_commit()
            .ok_or_else(|| Error::Protocol("frozen MLS Commit has no pending state".into()))?;
        let authenticated = decode_group_context_governance_binding(pending.group_context())?;
        crate::verify_historical_governance_binding(&authenticated, binding)
            .map_err(|rejection| Error::Protocol(rejection.code().into()))?;
        Ok(resumed)
    }

    pub fn add_member(
        &mut self,
        member_key_package: &MlsKeyPackageRecord,
    ) -> Result<MlsMemberAdditionArtifacts> {
        self.add_member_with_optional_governance_binding(member_key_package, None)
    }

    pub fn add_member_with_governance_binding(
        &mut self,
        member_key_package: &MlsKeyPackageRecord,
        governance_binding: &MlsGovernanceBindingPayload,
    ) -> Result<MlsMemberAdditionArtifacts> {
        self.add_member_with_optional_governance_binding(
            member_key_package,
            Some(governance_binding),
        )
    }

    fn add_member_with_optional_governance_binding(
        &mut self,
        member_key_package: &MlsKeyPackageRecord,
        governance_binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsMemberAdditionArtifacts> {
        let result = self.add_members_with_optional_governance_binding(
            std::slice::from_ref(member_key_package),
            governance_binding,
            &[],
        )?;
        let welcome = result
            .welcomes
            .into_iter()
            .next()
            .ok_or_else(|| Error::Protocol("MLS add_member returned no Welcome".to_owned()))?;
        Ok(MlsMemberAdditionArtifacts {
            commit: result.commit,
            welcome,
        })
    }

    pub fn add_members(
        &mut self,
        member_key_packages: &[MlsKeyPackageRecord],
    ) -> Result<MlsMemberBatchAdditionArtifacts> {
        self.add_members_with_optional_governance_binding(member_key_packages, None, &[])
    }

    /// Add a batch under the same verified governance binding and Commit.
    pub fn add_members_with_governance_binding(
        &mut self,
        member_key_packages: &[MlsKeyPackageRecord],
        governance_binding: &MlsGovernanceBindingPayload,
    ) -> Result<MlsMemberBatchAdditionArtifacts> {
        self.add_members_with_optional_governance_binding(
            member_key_packages,
            Some(governance_binding),
            &[],
        )
    }

    /// Locate an accepted endpoint incarnation of the exact member. Human
    /// devices are distinct endpoints; an Agent's current runtime replaces
    /// that same Agent's previous runtime authorization.
    pub fn member_endpoint_replacement_actor(
        &self,
        endpoint: &MlsEndpointIdentity,
        actor: &ActorId,
    ) -> Result<Option<ActorId>> {
        Ok(self
            .verified_leaf_bindings()?
            .into_iter()
            .find(|leaf| leaf.actor_id == *actor && endpoint_replaces(&leaf.endpoint, endpoint))
            .map(|leaf| leaf.actor_id))
    }

    pub fn replace_member_endpoint(
        &mut self,
        package: &MlsKeyPackageRecord,
        actor: &ActorId,
        binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsMemberAdditionArtifacts> {
        if self
            .member_endpoint_replacement_actor(&package.endpoint, actor)?
            .is_none()
        {
            return Err(Error::Protocol(
                "endpoint replacement requires the exact current member ActorId and endpoint"
                    .to_owned(),
            ));
        }
        let result = self.add_members_with_optional_governance_binding(
            std::slice::from_ref(package),
            binding,
            std::slice::from_ref(actor),
        )?;
        Ok(MlsMemberAdditionArtifacts {
            commit: result.commit,
            welcome: result.welcomes.into_iter().next().ok_or_else(|| {
                Error::Protocol("endpoint replacement produced no Welcome".to_owned())
            })?,
        })
    }

    pub(crate) fn add_members_with_optional_governance_binding(
        &mut self,
        member_key_packages: &[MlsKeyPackageRecord],
        governance_binding: Option<&MlsGovernanceBindingPayload>,
        replace_actors: &[ActorId],
    ) -> Result<MlsMemberBatchAdditionArtifacts> {
        if member_key_packages.is_empty() {
            return Err(Error::Protocol(
                "refusing to add an empty MLS KeyPackage batch".to_owned(),
            ));
        }
        let governance_extensions = governance_binding
            .map(|binding| {
                self.verify_governance_binding_for_next_epoch(binding)
                    .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))
                    .and_then(group_context_extensions_for_verified_binding)
            })
            .transpose()?;
        let mut keypackages = Vec::with_capacity(member_key_packages.len());
        let required_capabilities = self.required_keypackage_capabilities()?;
        for member_key_package in member_key_packages {
            if member_key_package.state != arkret_models_crypto::MlsKeyPackageState::Claimed {
                return Err(Error::Protocol(
                    "MLS Add requires an authority-claimed KeyPackage".to_owned(),
                ));
            }
            let claim_id = member_key_package.claim_id.as_deref().ok_or_else(|| {
                Error::Protocol("claimed MLS KeyPackage omits claim_id".to_owned())
            })?;
            KeypackageClaimId::new(claim_id.to_owned())?;
            let keypackage = decode_key_package(&self.identity.provider, member_key_package)?;
            validate_keypackage_capability_binding(
                member_key_package,
                &keypackage,
                &required_capabilities,
            )?;
            keypackages.push(keypackage);
        }
        let base_epoch = self.epoch();
        let ratchet_tree = Some(self.ratchet_tree()?);
        // A fresh package for an existing endpoint repairs that endpoint in
        // the same winning Commit. Keeping both leaves would give one device
        // two incarnations and leave the abandoned package active.
        let replacements: Vec<_> = self
            .leaf_bindings
            .values()
            .filter(|binding| {
                replace_actors.contains(&binding.actor_id)
                    && member_key_packages
                        .iter()
                        .any(|record| endpoint_replaces(&binding.endpoint, &record.endpoint))
            })
            .map(|binding| LeafNodeIndex::new(binding.leaf_index))
            .collect();
        if replacements.contains(&self.group.own_leaf_index()) {
            return Err(Error::Protocol(
                "an MLS sender cannot replace its own endpoint via Add".to_owned(),
            ));
        }
        // Every Proposal travels inline in the one Commit
        // (authority-commit-log.md §9): the governance Station verifies the
        // whole public transition from the Commit bytes alone.
        let mut commit_builder = self
            .group
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(true)
            .propose_removals(replacements)
            .propose_adds(keypackages);
        if let Some(extensions) = governance_extensions {
            commit_builder = commit_builder
                .propose_group_context_extensions(extensions)
                .map_err(mls_error)?;
        }
        let bundle = commit_builder
            .load_psks(self.identity.provider.storage())
            .map_err(mls_error)?
            .build(
                self.identity.provider.rand(),
                self.identity.provider.crypto(),
                &self.identity.signer,
                |_| true,
            )
            .map_err(mls_error)?
            .stage_commit(&self.identity.provider)
            .map_err(mls_error)?;
        let welcome = bundle.to_welcome_msg().ok_or_else(|| {
            Error::Protocol("MLS add_members produced no Welcome message".to_owned())
        })?;
        let (commit, ..) = bundle.into_contents();

        let commit_bytes = commit.tls_serialize_detached().map_err(mls_error)?;
        let welcome_bytes = welcome.tls_serialize_detached().map_err(mls_error)?;
        let commit_digest = Hash::new(canonical::sha256_digest(&commit_bytes))?;
        let group_id = self.group_id();
        let epoch = base_epoch
            .checked_add(1)
            .ok_or_else(|| Error::Protocol("MLS epoch overflow".to_owned()))?;
        let welcomes = member_key_packages
            .iter()
            .map(|member_key_package| {
                Ok(MlsWelcomeDraft {
                    recipient: member_key_package.endpoint.clone(),
                    keypackage_claim_ref: KeypackageClaimId::new(
                        member_key_package
                            .claim_id
                            .clone()
                            .expect("claimed package was validated"),
                    )?,
                    ciphertext_base64url: Base64UrlString::new(encode(&welcome_bytes))
                        .map_err(|error| Error::Protocol(error.to_owned()))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.own_pending_commit_digest = Some(commit_digest.clone());

        Ok(MlsMemberBatchAdditionArtifacts {
            commit: MlsCommitEnvelope {
                group_id,
                epoch,
                commit: encode(&commit_bytes),
                commit_digest,
                ratchet_tree,
            },
            welcomes,
        })
    }

    /// Remove every leaf owned by any complete actor in `targets` in one MLS
    /// Commit. Each removed leaf produces a durable Remove proposal and the
    /// single Commit consumes all of them by reference.
    ///
    /// Errors when `targets` is empty or any target actor has no leaf in
    /// the group. This keeps a membership-transition rotation fail-closed:
    /// callers cannot accidentally commit only a subset of the required
    /// removals.
    pub fn remove_members_by_actor(
        &mut self,
        targets: &[ActorId],
    ) -> Result<MlsMemberRemovalArtifacts> {
        self.remove_members_by_actor_with_optional_governance_binding(targets, None)
    }

    pub fn remove_members_by_actor_with_governance_binding(
        &mut self,
        targets: &[ActorId],
        governance_binding: &MlsGovernanceBindingPayload,
    ) -> Result<MlsMemberRemovalArtifacts> {
        self.remove_members_by_actor_with_optional_governance_binding(
            targets,
            Some(governance_binding),
        )
    }

    fn remove_members_by_actor_with_optional_governance_binding(
        &mut self,
        targets: &[ActorId],
        governance_binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsMemberRemovalArtifacts> {
        if targets.is_empty() {
            return Err(Error::Protocol(
                "remove_members_by_actor requires at least one target".to_owned(),
            ));
        }
        self.require_complete_leaf_bindings()?;

        let mut canonical_targets: Vec<&ActorId> = targets.iter().collect();
        canonical_targets.sort_unstable();
        canonical_targets.dedup();
        let leaves: Vec<LeafNodeIndex> = self
            .group
            .members()
            .filter(|member| {
                self.leaf_bindings
                    .get(&member.index.u32())
                    .is_some_and(|binding| canonical_targets.contains(&&binding.actor_id))
            })
            .map(|member| member.index)
            .collect();

        for target in canonical_targets {
            if !self
                .leaf_bindings
                .values()
                .any(|binding| &binding.actor_id == target)
            {
                return Err(Error::Protocol(format!(
                    "actor {target} has no leaf in group {}",
                    self.group_id()
                )));
            }
        }

        self.remove_leaves(&leaves, governance_binding)
    }

    /// Remove exactly the selected occupied leaves, preserving other endpoints
    /// even when they belong to the same Actor.
    pub fn remove_members_by_leaf_indices_with_governance_binding(
        &mut self,
        leaf_indices: &[u32],
        governance_binding: &MlsGovernanceBindingPayload,
    ) -> Result<MlsMemberRemovalArtifacts> {
        self.remove_members_by_leaf_indices_internal(leaf_indices, Some(governance_binding))
    }

    pub fn remove_members_by_leaf_indices(
        &mut self,
        leaf_indices: &[u32],
    ) -> Result<MlsMemberRemovalArtifacts> {
        self.remove_members_by_leaf_indices_internal(leaf_indices, None)
    }

    fn remove_members_by_leaf_indices_internal(
        &mut self,
        leaf_indices: &[u32],
        governance_binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsMemberRemovalArtifacts> {
        if leaf_indices.is_empty()
            || leaf_indices.len() > 65_536
            || leaf_indices.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::Protocol(
                "MLS removal indices must be nonempty, bounded and strictly increasing".to_owned(),
            ));
        }
        self.require_complete_leaf_bindings()?;
        let leaves = leaf_indices
            .iter()
            .copied()
            .map(LeafNodeIndex::new)
            .collect::<Vec<_>>();
        self.remove_leaves(&leaves, governance_binding)
    }

    fn remove_leaves(
        &mut self,
        leaves: &[LeafNodeIndex],
        governance_binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsMemberRemovalArtifacts> {
        let governance_extensions = governance_binding
            .map(|binding| {
                self.verify_governance_binding_for_next_epoch(binding)
                    .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))
                    .and_then(group_context_extensions_for_verified_binding)
            })
            .transpose()?;
        // Capture the complete actor before commit so we can report
        // which Station-bound member owned each removed leaf even after it
        // is gone from the post-commit group state.
        let pre_commit: Vec<(LeafNodeIndex, ActorId)> = self
            .group
            .members()
            .filter(|member| leaves.contains(&member.index))
            .map(|member| {
                let binding = self.leaf_bindings.get(&member.index.u32()).ok_or_else(|| {
                    Error::Protocol("removed MLS leaf has no verified binding".to_owned())
                })?;
                Ok((member.index, binding.actor_id.clone()))
            })
            .collect::<Result<Vec<_>>>()?;

        if pre_commit.len() != leaves.len() {
            return Err(Error::Protocol(format!(
                "remove_leaves: {} of {} leaf indices not present in group {}",
                leaves.len() - pre_commit.len(),
                leaves.len(),
                self.group_id()
            )));
        }

        let base_epoch = self.epoch();
        let ratchet_tree = Some(self.ratchet_tree()?);
        let mut commit_builder = self
            .group
            .commit_builder()
            .consume_proposal_store(false)
            .propose_removals(leaves.iter().copied());
        if let Some(extensions) = governance_extensions {
            commit_builder = commit_builder
                .propose_group_context_extensions(extensions)
                .map_err(mls_error)?;
        }
        let (commit, _welcome_opt, _) = commit_builder
            .load_psks(self.identity.provider.storage())
            .map_err(mls_error)?
            .build(
                self.identity.provider.rand(),
                self.identity.provider.crypto(),
                &self.identity.signer,
                |_| true,
            )
            .map_err(mls_error)?
            .stage_commit(&self.identity.provider)
            .map_err(mls_error)?
            .into_contents();

        let commit_bytes = commit.tls_serialize_detached().map_err(mls_error)?;

        let mut removed_leaves: Vec<u32> = Vec::with_capacity(pre_commit.len());
        let mut removed_actors: Vec<ActorId> = Vec::with_capacity(pre_commit.len());
        for (idx, principal) in pre_commit {
            removed_leaves.push(idx.u32());
            removed_actors.push(principal);
        }
        let commit_digest = Hash::new(canonical::sha256_digest(&commit_bytes))?;
        self.own_pending_commit_digest = Some(commit_digest.clone());

        Ok(MlsMemberRemovalArtifacts {
            commit: MlsCommitEnvelope {
                group_id: self.group_id(),
                epoch: base_epoch
                    .checked_add(1)
                    .ok_or_else(|| Error::Protocol("MLS epoch overflow".to_owned()))?,
                commit: encode(&commit_bytes),
                commit_digest,
                ratchet_tree,
            },
            removed_leaves,
            removed_actors,
        })
    }

    /// Consume an authority-queued Welcome only after resolving the exact
    /// accepted Commit Event it names. Producer-proof verification is a
    /// prerequisite performed by the caller against the accepted producer
    /// identity; this method validates every MLS and stream binding.
    pub fn join_from_verified_welcome_delivery(
        identity: ArkretMlsIdentity,
        delivery: &MlsWelcomeDelivery,
        accepted_commit: &CommittedEventFullView,
    ) -> Result<Self> {
        delivery.validate_shape()?;
        accepted_commit.validate_shape()?;
        if accepted_commit.event.kind != EventKind::MlsCommit
            || delivery.commit_event_ref != accepted_commit.event.event_id
            || delivery.effective_scope != accepted_commit.event.scope_ref
        {
            return Err(Error::Protocol(
                "MLS Welcome does not name the exact accepted Commit Event".to_owned(),
            ));
        }
        let expected_stream = StreamRef::from_scope(&delivery.effective_scope, None)?;
        if accepted_commit.commit.stream_ref != expected_stream {
            return Err(Error::Protocol(
                "MLS Welcome Commit is in a different independent stream".to_owned(),
            ));
        }
        let commit_payload = serde_json::from_value::<MlsCommitPayload>(
            serde_json::Value::Object(accepted_commit.event.payload.clone().into_iter().collect()),
        )?;
        commit_payload.validate()?;
        if commit_payload.governance_binding().effective_scope() != &delivery.effective_scope {
            return Err(Error::Protocol(
                "MLS Welcome scope differs from the accepted Commit payload".to_owned(),
            ));
        }
        let recipient_matches = match (&identity.endpoint, &delivery.recipient_endpoint) {
            (
                MlsEndpointIdentity::HumanDevice {
                    principal_id,
                    device_id,
                },
                EndpointId::Device {
                    device_id: delivered_device,
                },
            ) => {
                device_id == delivered_device
                    && delivery.recipient_actor_id.signing_principal_id() == Some(principal_id)
            }
            (
                MlsEndpointIdentity::AgentRuntime {
                    agent_id,
                    verification_method,
                    ..
                },
                EndpointId::AgentRuntime {
                    verification_method: delivered_method,
                },
            ) => {
                verification_method == delivered_method
                    && delivery.recipient_actor_id.signing_principal_id() == Some(agent_id)
            }
            _ => false,
        };
        if !recipient_matches || delivery.recipient_actor_id != identity.actor_id {
            return Err(Error::Protocol(
                "MLS Welcome recipient does not match this endpoint".to_owned(),
            ));
        }

        let welcome_bytes = decode(delivery.ciphertext_base64url.as_str())?;
        let message =
            MlsMessageIn::tls_deserialize_exact(welcome_bytes.as_slice()).map_err(mls_error)?;
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            return Err(Error::Protocol(
                "MLS delivery does not contain a Welcome".to_owned(),
            ));
        };
        let builder = StagedWelcome::build_from_welcome(
            &identity.provider,
            &MlsGroupJoinConfig::default(),
            welcome,
        )
        .map_err(mls_error)?;
        let package = builder
            .processed_welcome()
            .own_key_package()
            .ok_or_else(|| Error::Protocol("Welcome has no matching original KeyPackage".into()))?;
        let accepted_at: u64 = accepted_commit
            .commit
            .committed_at
            .as_second()
            .try_into()
            .map_err(|_| Error::Protocol("Welcome admission predates Unix epoch".into()))?;
        let lifetime = package.life_time();
        // OpenMLS uses different SystemTime types on native and WASM. The
        // wire lifetime is the same inclusive-start, exclusive-end interval.
        if accepted_at < lifetime.not_before() || accepted_at >= lifetime.not_after() {
            return Err(Error::Protocol(
                "Welcome admission is outside the original KeyPackage lifetime".into(),
            ));
        }
        // Existing members' leaf lifetimes were checked on their own Add.
        let staged_welcome = builder
            .skip_lifetime_validation()
            .build()
            .map_err(mls_error)?;
        let context = staged_welcome.group_context();
        if encode(context.group_id().as_slice()) != commit_payload.mls_group_id()?.as_str()
            || context.epoch().as_u64() != commit_payload.next_epoch()
        {
            return Err(Error::Protocol(
                "MLS Welcome authenticated group state differs from the accepted Commit".to_owned(),
            ));
        }
        let authenticated_binding = decode_group_context_governance_binding(context)?;
        let verified = crate::verify_historical_governance_binding(
            &authenticated_binding,
            commit_payload.governance_binding(),
        )
        .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))?;
        Self::join_staged_welcome(
            identity,
            &delivery.effective_scope,
            staged_welcome,
            verified,
        )
    }

    fn join_staged_welcome(
        identity: ArkretMlsIdentity,
        scope: &ScopeRef,
        staged_welcome: StagedWelcome,
        _verified: VerifiedMlsGovernanceBinding,
    ) -> Result<Self> {
        let context = staged_welcome.group_context();
        // The joiner is told which scope it is joining; it cannot read that
        // back out of the authenticated group_id, so it checks the two agree
        // instead. A Welcome whose group_id is not this scope's derivation is
        // a Welcome into a different group.
        let group_id = scope.canonical_mls_group_id()?;
        if encode(context.group_id().as_slice()) != group_id.as_str() {
            return Err(Error::Protocol(
                "MLS Welcome group_id is not the derivation of the named effective scope"
                    .to_owned(),
            ));
        }
        // Like a group it creates, a joined member carries the ratchet tree
        // in every Welcome it seals: a member it adds has no other source
        // for the tree.
        let join_config = MlsGroupJoinConfig::builder()
            .wire_format_policy(handshake_policy(scope)?)
            .use_ratchet_tree_extension(true)
            .build();
        let required = group_required_capabilities(context.extensions())?;
        let required_refs = required.iter().map(String::as_str).collect::<Vec<_>>();
        validate_required_keypackage_capabilities(
            &required_refs,
            crate::identity::ARKRET_MLS_KEY_PACKAGE_CAPABILITIES,
        )
        .map_err(|error| Error::Protocol(error.to_string()))?;

        let mut group = staged_welcome
            .into_group(&identity.provider)
            .map_err(mls_error)?;
        group
            .set_configuration(identity.provider.storage(), &join_config)
            .map_err(mls_error)?;
        if let Err(error) = validate_group_capability_floor(&group, &required) {
            group
                .delete(identity.provider.storage())
                .map_err(mls_error)?;
            return Err(error);
        }
        Ok(Self {
            identity,
            group,
            scope: scope.clone(),
            group_id,
            installed_recovery: None,
            leaf_bindings: BTreeMap::new(),
            signal_nonce_counter: Default::default(),
            own_pending_commit_digest: None,
            content_roots: BTreeMap::new(),
        })
    }

    /// Export or restore only the registered content root, never the MLS key schedule.
    /// Context must already be pinned to original accepted group and strategy facts.
    pub fn content_root(
        &mut self,
        context: &arkret_models_crypto::ContentRootContext,
    ) -> Result<arkret_models_crypto::ContentRootSecret> {
        let root = self.export_content_root(context)?;
        let index = String::from_utf8(canonical::canonical_json_bytes(context)?)
            .map_err(|_| Error::Protocol("invalid canonical root context".to_owned()))?;
        self.content_roots.insert(index, root.clone());
        Ok(root)
    }

    /// Read an available root without mutating the MLS checkpoint.
    pub fn export_content_root(
        &self,
        context: &arkret_models_crypto::ContentRootContext,
    ) -> Result<arkret_models_crypto::ContentRootSecret> {
        context.validate()?;
        if context.effective_scope != self.scope
            || context.cipher_suite != self.group_ciphersuite_canonical_id()?
        {
            return Err(Error::Protocol(
                "content root belongs to another group or suite".to_owned(),
            ));
        }
        let bytes = canonical::canonical_json_bytes(context)?;
        let index = String::from_utf8(bytes.clone())
            .map_err(|_| Error::Protocol("invalid canonical root context".to_owned()))?;
        if let Some(root) = self.content_roots.get(&index) {
            return Ok(root.clone());
        }
        if context.epoch != self.epoch() || !self.is_active() {
            return Err(Error::Protocol(
                "content root unavailable; restore its authorized original backup".to_owned(),
            ));
        }
        let secret = crate::exporter_kdf::export_registered_secret(
            self,
            arkret_wire::ExporterLabelId::EpochContentRootV1,
            &bytes,
            32,
        )?;
        let root = arkret_models_crypto::ContentRootSecret::new(
            secret
                .as_slice()
                .try_into()
                .map_err(|_| Error::Crypto("invalid content exporter width".to_owned()))?,
        );
        Ok(root)
    }

    /// Import an authorized history-only root after original backup authentication.
    /// This never installs old MLS private state, membership or endpoint authority.
    pub fn install_content_root(
        &mut self,
        item: &arkret_models_crypto::ContentRootBackupEntry,
    ) -> Result<()> {
        item.root_context.validate()?;
        if item.root_context.effective_scope != self.scope
            || arkret_crypto::content_history::content_root_ref(
                &item.root_base64url,
                &item.root_context,
            )? != item.root_ref
        {
            return Err(Error::Protocol(
                "history root context or commitment mismatch".to_owned(),
            ));
        }
        let index = String::from_utf8(canonical::canonical_json_bytes(&item.root_context)?)
            .map_err(|_| Error::Protocol("invalid canonical root context".to_owned()))?;
        if self
            .content_roots
            .get(&index)
            .is_some_and(|old| old != &item.root_base64url)
        {
            return Err(Error::Protocol(
                "history root conflicts with accepted local root".to_owned(),
            ));
        }
        self.content_roots
            .insert(index, item.root_base64url.clone());
        Ok(())
    }

    pub fn encrypt_payload(
        &mut self,
        header: EventContentPreEncryptionHeader,
        plaintext: &[u8],
    ) -> Result<EncryptedPayload> {
        header.validate()?;
        self.verified_local_content_sender_domain(&header.sender_domain)?;
        let producer = &header.material.content_context.producer;
        if !self.is_active()
            || header.scheme != EncryptedPayloadScheme::EpochContentAead
            || header.mls_group_id != self.group_id()
            || header.epoch != self.epoch()
            || producer != &self.local_content_endpoint()?
        {
            return Err(Error::Protocol(
                "content header differs from the active native endpoint".to_owned(),
            ));
        }
        let root = self.content_root(&header.material.content_context.root_context)?;
        let ciphertext = arkret_crypto::content_history::seal_content(&root, &header, plaintext)?;
        let payload_digest =
            EncryptedPayload::payload_digest_for_header(&header, ciphertext.clone())?;
        Ok(EncryptedPayload {
            scheme: EncryptedPayloadScheme::EpochContentAead,
            group_id: self.group_id(),
            epoch: self.epoch(),
            content_type: header.content_type.clone(),
            ciphertext,
            pre_encryption_header: header,
            payload_digest,
        })
    }

    /// The caller has verified the original Event proof and exact historical author.
    pub fn decrypt_payload(&mut self, payload: &EncryptedPayload) -> Result<Vec<u8>> {
        payload.verify_payload_digest()?;
        if payload.scheme != EncryptedPayloadScheme::EpochContentAead
            || payload.group_id != self.group_id()
            || payload.epoch > self.epoch()
        {
            return Err(Error::Protocol(
                "content scheme, scope or epoch mismatch".to_owned(),
            ));
        }
        let root = self.content_root(
            &payload
                .pre_encryption_header
                .material
                .content_context
                .root_context,
        )?;
        arkret_crypto::content_history::open_content(
            &root,
            &payload.pre_encryption_header,
            &payload.ciphertext,
        )
        .map_err(Into::into)
    }

    /// Install an MLS Commit only after the containing Event has an accepted
    /// `StreamCommit` in the same independent Realm/Sidecar stream.
    /// `current` is the exact Station `MlsGroupValue` base result pinned
    /// before this transition; callers must not reconstruct it from the Event
    /// payload being verified.
    pub fn install_accepted_commit(
        &mut self,
        item: &CommittedEventFullView,
        current: &MlsGroupValue,
    ) -> Result<u64> {
        item.validate_shape()?;
        if item.event.kind != EventKind::MlsCommit {
            return Err(Error::Protocol(
                "accepted MLS transition must contain ak.mls.commit".to_owned(),
            ));
        }
        let payload = serde_json::from_value::<MlsCommitPayload>(serde_json::Value::Object(
            item.event.payload.clone().into_iter().collect(),
        ))?;
        payload.validate()?;
        if payload.governance_binding().effective_scope() != &item.event.scope_ref {
            return Err(Error::Protocol(
                "accepted MLS Commit payload differs from its independent Event stream".to_owned(),
            ));
        }
        let public_state = MlsGovernanceBindingPublicState::new(
            current.effective_scope.clone(),
            Some(current.current_mls_commit_event_ref.clone()),
            current.epoch,
            current.current_key_access_revision,
        );
        if let Some(recovery) = payload.recovery_binding() {
            let wire = decode(payload.commit_base64url())?;
            if let MlsMessageBodyIn::PublicMessage(message) =
                MlsMessageIn::tls_deserialize_exact(&wire)
                    .map_err(mls_error)?
                    .extract()
                && matches!(message.sender(), openmls::prelude::Sender::NewMemberCommit)
            {
                return self.merge_accepted_recovery_external_commit(
                    &payload.commit_envelope()?,
                    recovery,
                    &public_state,
                    payload.governance_binding(),
                );
            }
        }
        self.merge_accepted_commit_envelope(
            &payload.commit_envelope()?,
            &public_state,
            payload.governance_binding(),
        )
    }

    /// Bind a persisted accepted base Event to this group's actual installed
    /// GroupContext. The caller must independently verify this full Event's
    /// authority signature and its continuous stream before calling.
    pub fn verify_installed_historical_base(
        &self,
        predecessor: &CommittedEventFullView,
        installed_base: &EventId,
    ) -> Result<()> {
        predecessor.validate_shape()?;
        if &predecessor.event.event_id != installed_base
            || &predecessor.event.scope_ref != self.scope()
        {
            return Err(Error::Protocol(
                "historical MLS base differs from installed scope/reference".to_owned(),
            ));
        }
        let value =
            serde_json::Value::Object(predecessor.event.payload.clone().into_iter().collect());
        let binding = match predecessor.event.kind {
            EventKind::MlsGenesis => {
                let payload: arkret_models_kernel::events_payloads::MlsGenesisPayload =
                    serde_json::from_value(value)?;
                payload.validate()?;
                payload.governance_binding
            }
            EventKind::MlsCommit => {
                let payload: MlsCommitPayload = serde_json::from_value(value)?;
                payload.validate()?;
                if let Some(recovery) = &self.installed_recovery {
                    if payload.recovery_binding() != Some(&recovery.recovery)
                        || payload.governance_binding() != &recovery.binding
                        || payload.commit_envelope()? != recovery.commit
                    {
                        return Err(Error::Protocol(
                            "historical recovery base differs from frozen evidence".into(),
                        ));
                    }
                    return recovery.verify_group(self);
                }
                payload.governance_binding().clone()
            }
            _ => {
                return Err(Error::Protocol(
                    "historical MLS base is not Genesis or Commit".to_owned(),
                ));
            }
        };
        if binding.mls_group_id()? != self.group_id() || binding.next_epoch() != self.epoch() {
            return Err(Error::Protocol(
                "historical MLS base differs from actual installed group/epoch".to_owned(),
            ));
        }
        let extension = self
            .group
            .extensions()
            .unknown(MLS_GOVERNANCE_BINDING_EXTENSION_TYPE)
            .ok_or_else(|| {
                Error::Protocol("installed MLS governance binding is missing".to_owned())
            })?;
        let actual = MlsGovernanceBindingPayload::from_deterministic_cbor(&extension.0)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        crate::verify_historical_governance_binding(&actual, &binding)
            .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))?;
        Ok(())
    }

    /// Finish this device's durably staged Commit after recovering its exact
    /// accepted Event. The installed checkpoint supplies the accepted base
    /// Event; the authenticated pending GroupContext supplies the immutable
    /// historical binding. This cannot install a remote or newly authored
    /// transition and does not use a later current result as its base.
    pub fn install_recovered_own_commit(
        &mut self,
        item: &CommittedEventFullView,
        installed_base: &EventId,
    ) -> Result<u64> {
        item.validate_shape()?;
        if item.event.kind != EventKind::MlsCommit {
            return Err(Error::Protocol(
                "recovery requires an accepted MLS Commit".to_owned(),
            ));
        }
        let payload: MlsCommitPayload = serde_json::from_value(serde_json::Value::Object(
            item.event.payload.clone().into_iter().collect(),
        ))?;
        payload.validate()?;
        let binding = payload.governance_binding();
        if binding.effective_scope() != &item.event.scope_ref
            || binding.effective_scope() != self.scope()
            || binding.base_group_state_ref() != Some(installed_base)
            || binding.previous_epoch() != self.epoch()
        {
            return Err(Error::Protocol(
                "recovered MLS Commit differs from its installed base".to_owned(),
            ));
        }
        let envelope = payload.commit_envelope()?;
        if envelope.group_id != self.group_id()
            || Some(envelope.epoch) != self.epoch().checked_add(1)
        {
            return Err(Error::Protocol(
                "recovered MLS Commit is not the next local epoch".to_owned(),
            ));
        }
        self.verify_exact_own_pending_commit(&envelope)?;
        let pending = self
            .group
            .pending_commit()
            .ok_or_else(|| Error::Protocol("own MLS Commit has no pending state".to_owned()))?;
        let authenticated = decode_group_context_governance_binding(pending.group_context())?;
        let verified = crate::verify_historical_governance_binding(&authenticated, binding)
            .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))?;
        self.merge_verified_pending_commit(&envelope, verified)
    }

    /// Replay a remote Commit from a verified, authorized continuous stream.
    /// The caller pins the installed accepted base and verifies the Event's
    /// authority Commit before calling. Historical GroupContext evidence is
    /// compared to that immutable Event, never to today's key-access revision.
    /// Own pending commits must use their separate exact recovery path.
    pub fn install_recovered_remote_commit(
        &mut self,
        item: &CommittedEventFullView,
        installed_base: &EventId,
    ) -> Result<u64> {
        item.validate_shape()?;
        if item.event.kind != EventKind::MlsCommit {
            return Err(Error::Protocol(
                "recovery requires an accepted MLS Commit".to_owned(),
            ));
        }
        let payload: MlsCommitPayload = serde_json::from_value(serde_json::Value::Object(
            item.event.payload.clone().into_iter().collect(),
        ))?;
        payload.validate()?;
        let binding = payload.governance_binding();
        if binding.effective_scope() != &item.event.scope_ref
            || binding.effective_scope() != self.scope()
            || binding.base_group_state_ref() != Some(installed_base)
            || binding.previous_epoch() != self.epoch()
        {
            return Err(Error::Protocol(
                "recovered remote Commit differs from its installed base".to_owned(),
            ));
        }
        let envelope = payload.commit_envelope()?;
        if let Some(recovery) = payload.recovery_binding() {
            let wire = decode(payload.commit_base64url())?;
            if let MlsMessageBodyIn::PublicMessage(message) =
                MlsMessageIn::tls_deserialize_exact(&wire)
                    .map_err(mls_error)?
                    .extract()
                && matches!(message.sender(), openmls::prelude::Sender::NewMemberCommit)
            {
                let state = MlsGovernanceBindingPublicState::new(
                    self.scope().clone(),
                    Some(installed_base.clone()),
                    self.epoch(),
                    binding.key_access_revision(),
                );
                return self
                    .merge_accepted_recovery_external_commit(&envelope, recovery, &state, binding);
            }
        }
        if envelope.group_id != self.group_id()
            || Some(envelope.epoch) != self.epoch().checked_add(1)
        {
            return Err(Error::Protocol(
                "recovered remote Commit is not the next local epoch".to_owned(),
            ));
        }
        let bytes = decode(&envelope.commit)?;
        if canonical::sha256_digest(&bytes) != envelope.commit_digest.as_str() {
            return Err(Error::Protocol("MLS Commit hash mismatch".to_owned()));
        }
        let message = MlsMessageIn::tls_deserialize_exact(bytes.as_slice()).map_err(mls_error)?;
        let protocol = message
            .try_into_protocol_message()
            .map_err(|_| Error::Protocol("MLS Commit is not a protocol message".to_owned()))?;
        let processed = self
            .group
            .process_message(&self.identity.provider, protocol)
            .map_err(mls_error)?;
        let ProcessedMessageContent::StagedCommitMessage(commit) = processed.into_content() else {
            return Err(Error::Protocol(
                "remote recovery requires a remote staged Commit".to_owned(),
            ));
        };
        validate_staged_commit_capability_floor(&self.group, &self.identity.provider, &commit)?;
        let authenticated = decode_group_context_governance_binding(commit.group_context())?;
        let verified = crate::verify_historical_governance_binding(&authenticated, binding)
            .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))?;
        self.merge_verified_staged_commit(&envelope, *commit, verified)
    }

    fn merge_accepted_recovery_external_commit(
        &mut self,
        envelope: &MlsCommitEnvelope,
        recovery: &arkret_models_crypto::ContentRecoveryBinding,
        current: &MlsGovernanceBindingPublicState,
        binding: &MlsGovernanceBindingPayload,
    ) -> Result<u64> {
        let bytes = decode(&envelope.commit)?;
        if envelope.group_id != self.group_id()
            || Some(envelope.epoch) != self.epoch().checked_add(1)
            || canonical::sha256_digest(&bytes) != envelope.commit_digest.as_str()
        {
            return Err(Error::Protocol(
                "recovery Commit differs from exact group, epoch or wire digest".into(),
            ));
        }
        let (info, tree) = self.public_group_state_bytes()?;
        let mut public = crate::MlsPublicGroupTracker::from_accepted_external(
            &info,
            &tree,
            self.group_id().as_str(),
            self.epoch(),
        )?;
        public.process_recovery_external_commit(&bytes, recovery, current, binding)?;
        let verified = crate::verify_governance_binding_against_public_state_and_payload(
            binding, current, binding,
        )
        .map_err(|error| Error::Protocol(error.code().into()))?;
        let mut candidate = self.restore_candidate(&self.export_state_record()?)?;
        let message = MlsMessageIn::tls_deserialize_exact(&bytes)
            .map_err(mls_error)?
            .try_into_protocol_message()
            .map_err(mls_error)?;
        let processed = candidate
            .group
            .process_message(&candidate.identity.provider, message)
            .map_err(mls_error)?;
        let ProcessedMessageContent::StagedCommitMessage(commit) = processed.into_content() else {
            return Err(Error::Protocol(
                "recovery did not stage an RFC Commit".into(),
            ));
        };
        validate_staged_commit_capability_floor(
            &candidate.group,
            &candidate.identity.provider,
            &commit,
        )?;
        let epoch = candidate.merge_verified_staged_commit(envelope, *commit, verified)?;
        candidate.installed_recovery = Some(InstalledMlsRecovery {
            base_group_info: info,
            base_ratchet_tree: tree,
            commit: envelope.clone(),
            recovery: recovery.clone(),
            binding: binding.clone(),
        });
        candidate
            .installed_recovery
            .as_ref()
            .expect("just installed")
            .verify_group(&candidate)?;
        *self = candidate;
        Ok(epoch)
    }

    fn merge_accepted_commit_envelope(
        &mut self,
        envelope: &MlsCommitEnvelope,
        public_state: &MlsGovernanceBindingPublicState,
        event_payload_binding: &MlsGovernanceBindingPayload,
    ) -> Result<u64> {
        if envelope.group_id != self.group_id() {
            return Err(Error::Protocol(
                "MLS Commit group_id does not match the local group".to_owned(),
            ));
        }
        let expected_epoch = self
            .epoch()
            .checked_add(1)
            .ok_or_else(|| Error::Protocol("MLS epoch overflow".to_owned()))?;
        if envelope.epoch != expected_epoch {
            return Err(Error::Protocol(format!(
                "MLS Commit epoch {} is not the next local epoch {expected_epoch}",
                envelope.epoch
            )));
        }
        let commit_bytes = decode(&envelope.commit)?;
        let actual_commit_digest = canonical::sha256_digest(&commit_bytes);
        if actual_commit_digest != envelope.commit_digest.as_str() {
            return Err(Error::Protocol("MLS Commit hash mismatch".to_owned()));
        }

        if self.own_pending_commit_digest.as_ref() == Some(&envelope.commit_digest) {
            self.verify_exact_own_pending_commit(envelope)?;
            let verified = verify_group_context_governance_binding(
                self.group
                    .pending_commit()
                    .ok_or_else(|| Error::Protocol("own MLS Commit has no pending state".into()))?
                    .group_context(),
                public_state,
                event_payload_binding,
            )?;
            return self.merge_verified_pending_commit(envelope, verified);
        }

        let message =
            MlsMessageIn::tls_deserialize_exact(commit_bytes.as_slice()).map_err(mls_error)?;
        let protocol_message = message
            .try_into_protocol_message()
            .map_err(|_| Error::Protocol("MLS Commit is not a protocol message".to_owned()))?;
        let processed = self
            .group
            .process_message(&self.identity.provider, protocol_message)
            .map_err(mls_error)?;

        match processed.into_content() {
            ProcessedMessageContent::OwnPendingCommit => Err(Error::Protocol(
                "own MLS Commit differs from its exact staged wire binding".into(),
            )),
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                validate_staged_commit_capability_floor(
                    &self.group,
                    &self.identity.provider,
                    &commit,
                )?;
                let verified = verify_group_context_governance_binding(
                    commit.group_context(),
                    public_state,
                    event_payload_binding,
                )?;
                self.merge_verified_staged_commit(envelope, *commit, verified)
            }
            _ => Err(Error::Protocol("expected MLS Commit".to_owned())),
        }
    }

    fn verify_exact_own_pending_commit(&mut self, envelope: &MlsCommitEnvelope) -> Result<()> {
        if self.own_pending_commit_digest.as_ref() != Some(&envelope.commit_digest)
            || !self.has_pending_commit()
            || envelope.group_id != self.group_id()
            || Some(envelope.epoch) != self.epoch().checked_add(1)
        {
            return Err(Error::Protocol(
                "MLS state is not the exact own pending Commit".into(),
            ));
        }
        let bytes = decode(&envelope.commit)?;
        if canonical::sha256_digest(&bytes) != envelope.commit_digest.as_str() {
            return Err(Error::Protocol("MLS Commit hash mismatch".into()));
        }
        let protocol = MlsMessageIn::tls_deserialize_exact(bytes.as_slice())
            .map_err(mls_error)?
            .try_into_protocol_message()
            .map_err(|_| Error::Protocol("MLS Commit is not a protocol message".into()))?;
        self.scope.requires_public_mls_handshake()?;
        if protocol.group_id() != self.group.group_id()
            || protocol.epoch().as_u64() != self.epoch()
            || protocol.content_type() != ContentType::Commit
            || protocol.wire_format() != WireFormat::PublicMessage
        {
            return Err(Error::Protocol(
                "own MLS Commit has another framing or handshake policy".into(),
            ));
        }
        let processed = self
            .group
            .process_message(&self.identity.provider, protocol)
            .map_err(mls_error)?;
        if !matches!(
            processed.into_content(),
            ProcessedMessageContent::OwnPendingCommit
        ) {
            return Err(Error::Protocol(
                "MLS state is not the exact own pending Commit".into(),
            ));
        }
        Ok(())
    }

    fn merge_verified_pending_commit(
        &mut self,
        envelope: &MlsCommitEnvelope,
        _verified: VerifiedMlsGovernanceBinding,
    ) -> Result<u64> {
        // The original staged wire identity and pending GroupContext have
        // been verified. Authority acceptance is required before this mutation.
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(mls_error)?;
        let applied_epoch = self.epoch();
        if applied_epoch != envelope.epoch {
            return Err(Error::Protocol(
                "pending MLS Commit epoch mismatch".to_owned(),
            ));
        }
        self.leaf_bindings.clear();
        self.own_pending_commit_digest = None;
        self.installed_recovery = None;
        Ok(applied_epoch)
    }

    fn merge_verified_staged_commit(
        &mut self,
        envelope: &MlsCommitEnvelope,
        commit: StagedCommit,
        _verified: VerifiedMlsGovernanceBinding,
    ) -> Result<u64> {
        self.group
            .merge_staged_commit(&self.identity.provider, commit)
            .map_err(mls_error)?;
        let applied_epoch = self.epoch();
        if applied_epoch != envelope.epoch {
            return Err(Error::Protocol(format!(
                "MLS Commit entered epoch {applied_epoch}, envelope declared {}",
                envelope.epoch
            )));
        }
        // A transition may add, remove, or replace occupied leaves. The old
        // map is never a valid compatibility fallback; the caller must install
        // the every-and-only accepted-transition binding before roster access.
        self.leaf_bindings.clear();
        self.own_pending_commit_digest = None;
        self.installed_recovery = None;
        Ok(applied_epoch)
    }
}

// The pinned OpenMLS MessageSecretsStore has one current secret tree and a
// list of past trees. Only ratchets may change while the public epoch is fixed.
// Borrow raw JSON from the wiped decode buffers. The provider emits a
// deterministic representation, so all non-ratchet values must match exactly.
type SecretFields<'a> = BTreeMap<&'a str, &'a str>;
#[derive(PartialEq)]
struct MessageBase<'a> {
    store: SecretFields<'a>,
    current: SecretFields<'a>,
    past: Vec<(SecretFields<'a>, SecretFields<'a>)>,
}
fn message_secret_base(bytes: &[u8]) -> Result<MessageBase<'_>> {
    use serde_json::value::RawValue;
    fn fields(bytes: &[u8]) -> Result<SecretFields<'_>> {
        let map: BTreeMap<&str, &RawValue> = serde_json::from_slice(bytes)?;
        Ok(map.into_iter().map(|(k, v)| (k, v.get())).collect())
    }
    fn take<'a>(fields: &mut SecretFields<'a>, key: &str) -> Result<&'a str> {
        fields
            .remove(key)
            .ok_or_else(|| Error::Protocol(format!("missing OpenMLS {key}")))
    }
    fn secrets<'a>(entry: &mut SecretFields<'a>) -> Result<SecretFields<'a>> {
        let mut items = fields(take(entry, "message_secrets")?.as_bytes())?;
        take(&mut items, "secret_tree")?;
        Ok(items)
    }
    let mut store = fields(bytes)?;
    let current = secrets(&mut store)?;
    let trees: Vec<&RawValue> = serde_json::from_str(take(&mut store, "past_epoch_trees")?)?;
    let mut past = Vec::with_capacity(trees.len());
    for tree in trees {
        let mut entry = fields(tree.get().as_bytes())?;
        let base = secrets(&mut entry)?;
        past.push((entry, base));
    }
    Ok(MessageBase {
        store,
        current,
        past,
    })
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct PrivateEntries(pub(super) BTreeMap<String, String>);
impl std::fmt::Debug for PrivateEntries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateEntries(<redacted>)")
    }
}
impl std::ops::Deref for PrivateEntries {
    type Target = BTreeMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Zeroize for PrivateEntries {
    fn zeroize(&mut self) {
        while let Some((mut key, mut value)) = self.0.pop_first() {
            key.zeroize();
            value.zeroize();
        }
    }
}
impl Drop for PrivateEntries {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for PrivateEntries {}
impl Zeroize for OpenMlsStateSnapshot {
    fn zeroize(&mut self) {
        self.storage_entries.zeroize();
        self.content_roots.clear();
    }
}
impl zeroize::ZeroizeOnDrop for OpenMlsStateSnapshot {}

pub(super) fn snapshot_provider_storage(
    provider: &OpenMlsRustCrypto,
) -> Result<BTreeMap<String, String>> {
    let values = provider
        .storage()
        .values
        .read()
        .map_err(|_| Error::Protocol("OpenMLS storage lock poisoned".to_owned()))?;
    Ok(values
        .iter()
        .map(|(key, value)| (encode(key), encode(value)))
        .collect())
}

pub(super) fn restore_provider_storage(
    provider: &OpenMlsRustCrypto,
    entries: &BTreeMap<String, String>,
) -> Result<()> {
    let mut values = provider
        .storage()
        .values
        .write()
        .map_err(|_| Error::Protocol("OpenMLS storage lock poisoned".to_owned()))?;
    values.clear();
    for (key, value) in entries {
        values.insert(decode(key)?, decode(value)?);
    }
    Ok(())
}

pub(super) fn encode(bytes: &[u8]) -> String {
    base64url_encode(bytes)
}

pub(super) fn decode(value: &str) -> Result<Vec<u8>> {
    Ok(base64url_decode(value)?)
}

fn verify_group_context_governance_binding(
    context: &GroupContext,
    public_state: &MlsGovernanceBindingPublicState,
    event_payload_binding: &MlsGovernanceBindingPayload,
) -> Result<VerifiedMlsGovernanceBinding> {
    let binding = decode_group_context_governance_binding(context)?;
    crate::verify_governance_binding_against_public_state_and_payload(
        &binding,
        public_state,
        event_payload_binding,
    )
    .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))
}

pub(crate) fn decode_group_context_governance_binding(
    context: &GroupContext,
) -> Result<MlsGovernanceBindingPayload> {
    let extension = context
        .extensions()
        .unknown(MLS_GOVERNANCE_BINDING_EXTENSION_TYPE)
        .ok_or_else(|| {
            Error::Protocol("MLS governance binding GroupContext extension is missing".to_owned())
        })?;
    MlsGovernanceBindingPayload::from_deterministic_cbor(&extension.0)
        .map_err(|error| Error::Protocol(error.to_string()))
}

pub(super) fn arkret_required_capabilities_extension() -> Extension {
    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
        &[
            ExtensionType::Unknown(MLS_GOVERNANCE_BINDING_EXTENSION_TYPE),
            ExtensionType::Unknown(MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE),
            ExtensionType::Unknown(MLS_REQUIRED_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE),
        ],
        &[],
        &[],
    ))
}

pub(super) fn arkret_openmls_capabilities() -> Capabilities {
    arkret_openmls_capabilities_with_extensions(vec![
        ExtensionType::Unknown(MLS_GOVERNANCE_BINDING_EXTENSION_TYPE),
        ExtensionType::Unknown(MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE),
        ExtensionType::Unknown(MLS_REQUIRED_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE),
    ])
}

pub(super) fn arkret_openmls_capabilities_with_extensions(
    extensions: Vec<ExtensionType>,
) -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![ARKRET_MLS_CIPHERSUITE])
        .credentials(vec![openmls::prelude::CredentialType::Basic])
        .extensions(extensions)
        .build()
}

pub(super) fn keypackage_capabilities_leaf_extensions() -> Result<Extensions<LeafNode>> {
    let extension_data = encode_keypackage_capability_extension(
        crate::identity::ARKRET_MLS_KEY_PACKAGE_CAPABILITIES,
    )
    .map_err(|error| Error::Protocol(error.to_string()))?;
    Extensions::from_vec(vec![Extension::Unknown(
        MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE,
        UnknownExtension(extension_data),
    )])
    .map_err(mls_error)
}

fn required_keypackage_capabilities_group_context_extension() -> Result<Extension> {
    let extension_data = encode_keypackage_capability_extension(REQUIRED_ARKRET_GROUP_CAPABILITIES)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    Ok(Extension::Unknown(
        MLS_REQUIRED_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE,
        UnknownExtension(extension_data),
    ))
}

pub(super) fn arkret_group_context_extensions(
    binding: &MlsGovernanceBindingPayload,
) -> Result<Extensions<GroupContext>> {
    Extensions::from_vec(vec![
        arkret_required_capabilities_extension(),
        required_keypackage_capabilities_group_context_extension()?,
        Extension::Unknown(
            MLS_GOVERNANCE_BINDING_EXTENSION_TYPE,
            UnknownExtension(binding.to_deterministic_cbor()?),
        ),
    ])
    .map_err(mls_error)
}

fn group_context_extensions_for_verified_binding(
    verified: VerifiedMlsGovernanceBinding,
) -> Result<Extensions<GroupContext>> {
    arkret_group_context_extensions(verified.binding())
}

fn validate_keypackage_capability_binding(
    record: &MlsKeyPackageRecord,
    keypackage: &openmls::prelude::KeyPackage,
    required: &[String],
) -> Result<()> {
    let extension = keypackage
        .leaf_node()
        .extensions()
        .unknown(MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE)
        .ok_or_else(|| {
            Error::Protocol("KeyPackage LeafNode keypackage_capabilities is missing".to_owned())
        })?;
    let signed = decode_keypackage_capability_extension(&extension.0)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    if signed != record.capabilities {
        return Err(Error::Protocol(
            "outer KeyPackage capabilities do not match signed LeafNode capabilities".to_owned(),
        ));
    }
    let required = required.iter().map(String::as_str).collect::<Vec<_>>();
    let signed = signed.iter().map(String::as_str).collect::<Vec<_>>();
    validate_required_keypackage_capabilities(&required, &signed)
        .map_err(|error| Error::Protocol(error.to_string()))
}

pub(super) fn group_required_capabilities(
    extensions: &Extensions<GroupContext>,
) -> Result<Vec<String>> {
    let extension = extensions
        .unknown(MLS_REQUIRED_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE)
        .ok_or_else(|| {
            Error::Protocol(
                "required_keypackage_capabilities GroupContext extension is missing".into(),
            )
        })?;
    let required = decode_keypackage_capability_extension(&extension.0)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    let refs = required.iter().map(String::as_str).collect::<Vec<_>>();
    validate_required_keypackage_capabilities(REQUIRED_ARKRET_GROUP_CAPABILITIES, &refs)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    Ok(required)
}

pub(super) fn validate_leaf_capability_floor(leaf: &LeafNode, required: &[String]) -> Result<()> {
    let actor = crate::identity::decode_leaf_credential(leaf.credential().serialized_content())?;
    if actor.as_account_id().is_some() != crate::identity::endpoint_bundle_id(leaf)?.is_some() {
        return Err(Error::Protocol(
            "MLS LeafNode endpoint authorization differs from actor role".into(),
        ));
    }
    let extension = leaf
        .extensions()
        .unknown(MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE)
        .ok_or_else(|| Error::Protocol("LeafNode keypackage_capabilities is missing".to_owned()))?;
    let advertised = decode_keypackage_capability_extension(&extension.0)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    let required = required.iter().map(String::as_str).collect::<Vec<_>>();
    let advertised = advertised.iter().map(String::as_str).collect::<Vec<_>>();
    validate_required_keypackage_capabilities(&required, &advertised)
        .map_err(|error| Error::Protocol(error.to_string()))
}

fn validate_group_capability_floor(group: &MlsGroup, required: &[String]) -> Result<()> {
    for leaf in group.export_ratchet_tree().leaves() {
        validate_leaf_capability_floor(leaf, required)?;
    }
    Ok(())
}

fn validate_staged_commit_capability_floor(
    current_group: &MlsGroup,
    provider: &OpenMlsRustCrypto,
    staged: &StagedCommit,
) -> Result<()> {
    let required = group_required_capabilities(staged.group_context().extensions())?;
    // OpenMLS keeps only public state when this authenticated Commit removes
    // the local member. There is no prospective member tree to inspect; merge
    // the removal so subsequent content operations observe an inactive group.
    if staged.self_removed() {
        return Ok(());
    }
    let original_tree = current_group.export_ratchet_tree();
    let prospective_tree = staged
        .export_ratchet_tree(provider.crypto(), original_tree)
        .map_err(mls_error)?
        .ok_or_else(|| Error::Protocol("staged member Commit has no ratchet tree".to_owned()))?;
    for leaf in prospective_tree.leaves() {
        validate_leaf_capability_floor(leaf, &required)?;
    }
    Ok(())
}

pub(super) fn mls_error(error: impl std::fmt::Debug) -> Error {
    Error::Mls(format!("{error:?}"))
}

/// A live Arkret MLS group is the only authorized source for SFrame media
/// frame / recording / transcript keys (`arkret_crypto::sframe`). The bound
/// makes a non-MLS provenance unrepresentable at the type level.
impl arkret_crypto::sframe::MlsExporterSource for ArkretMlsGroup {
    fn verify_call_epoch(
        &self,
        parent: &ScopeRef,
        id: &arkret_wire::CallId,
        epoch: u64,
    ) -> arkret_crypto::Result<()> {
        if !matches!(self.scope(), ScopeRef::Call{parent_scope,call_id} if parent_scope.as_ref()==parent && id==call_id)
            || self.epoch() != epoch
        {
            return Err(arkret_crypto::Error::Protocol(
                "frame key requires the installed Call epoch".into(),
            ));
        }
        Ok(())
    }

    fn export_secret(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> arkret_crypto::Result<Zeroizing<Vec<u8>>> {
        // Bridge the MLS behavior-layer error into the crypto-boundary error.
        ArkretMlsGroup::export_secret(self, label, context, length)
            .map_err(|error| arkret_crypto::Error::Crypto(error.to_string()))
    }
}

#[cfg(test)]
mod tests;
