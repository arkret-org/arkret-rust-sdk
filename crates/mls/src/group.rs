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

#[cfg(test)]
mod tests;

mod commit_installation;
mod commit_lifecycle;
mod content;
mod membership;
mod snapshot;
mod welcome;

mod capabilities;
pub(super) use capabilities::*;
