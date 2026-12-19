use std::collections::BTreeMap;

use arkret_canonical::{Timestamp, base64url_decode, base64url_encode};
use arkret_models_crypto::{
    KeyOperationSignature, KeyPackageUploadEntry, KeyPackagesUploadRequestBody,
    MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE, MlsEndpointIdentity, MlsGovernanceBindingPayload,
    MlsKeyPackageRecord, RecipientMlsDurableReceipt, RecipientMlsDurableSigner,
    decode_keypackage_capability_extension, decode_mls_basic_credential_identity,
    mls_basic_credential_identity, mls_key_package_record_upload_entry,
    validate_advertised_keypackage_capabilities,
};
use arkret_wire::{
    ActorId, CommittedEventFullView, DeviceId, DidCoreId, DidUrl, EventKind, Hash,
    KeypackageClaimId, ScopeRef, canonical,
};
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, GroupId, KeyPackage, KeyPackageBundle,
    KeyPackageIn, MlsGroup, MlsGroupCreateConfig, OpenMlsProvider, ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::Signer as _;
use openmls_traits::storage::StorageProvider as _;
use serde::{Deserialize, Serialize};
use tls_codec::{Deserialize as TlsDeserializeTrait, Serialize as TlsSerializeTrait};

use crate::group::{
    ArkretMlsGroup, arkret_group_context_extensions, arkret_openmls_capabilities, decode, encode,
    keypackage_capabilities_leaf_extensions, mls_error, restore_provider_storage,
    snapshot_provider_storage,
};
use crate::{MlsError as Error, Result};

pub const ARKRET_MLS_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Project an authority claim for consumption by MLS Add/Welcome.
/// Claim receipt and endpoint authorization are verified by the caller; this
/// projection verifies the actual MLS package, full ActorId and capabilities.
pub fn mls_key_package_record_from_claim(
    claim: &arkret_models_crypto::KeyPackageClaimRecord,
) -> Result<MlsKeyPackageRecord> {
    project_claim_key_package(claim, None)
}

/// Reconstruct a claimed package for delivery after an accepted Add. The caller
/// authenticates the original Station claim and governance Commit before passing
/// them here. Bind the selected package to that exact inline Add and check its
/// RFC lifetime at governance acceptance, even when delivery arrives later.
pub fn mls_key_package_record_for_accepted_add(
    claim: &arkret_models_crypto::KeyPackageClaimRecord,
    winning: &CommittedEventFullView,
) -> Result<MlsKeyPackageRecord> {
    let proof = &claim.claim_attestation;
    if proof.intended_scope != winning.event.scope_ref
        || proof.requester_actor_id != winning.event.actor_id
        || winning.commit.committed_at >= proof.expires_at
    {
        return Err(Error::Protocol(
            "claimed endpoint differs from its winning Add or admission window".into(),
        ));
    }
    let at = accepted_package_time(&claim.keypackage, winning)?;
    project_claim_key_package(claim, Some(at))
}

fn accepted_package_time(package: &str, winning: &CommittedEventFullView) -> Result<Timestamp> {
    winning.validate_shape()?;
    if winning.event.kind != EventKind::MlsCommit {
        return Err(Error::Protocol("expected a winning MLS Commit".into()));
    }
    let payload: arkret_models_crypto::MlsCommitPayload = serde_json::from_value(
        serde_json::Value::Object(winning.event.payload.clone().into_iter().collect()),
    )?;
    payload.validate()?;
    if payload.governance_binding().effective_scope() != &winning.event.scope_ref {
        return Err(Error::Protocol(
            "MLS Commit payload differs from the winning scope".into(),
        ));
    }
    let at = winning.commit.committed_at;
    let additions = crate::verify_adds_from_accepted_public_commit(
        &decode(payload.commit_base64url())?,
        payload.mls_group_id()?.as_str(),
        payload.governance_binding().previous_epoch(),
        at,
    )?;
    let bytes = decode(package)?;
    if !additions.iter().any(|add| add.key_package_bytes == bytes) {
        return Err(Error::Protocol(
            "claimed KeyPackage is absent from the winning Add".into(),
        ));
    }
    Ok(at)
}

fn project_claim_key_package(
    claim: &arkret_models_crypto::KeyPackageClaimRecord,
    accepted_at: Option<Timestamp>,
) -> Result<MlsKeyPackageRecord> {
    claim
        .validate_shape()
        .map_err(|error| Error::Protocol(error.to_owned()))?;
    let endpoint = match (
        &claim.device_id,
        &claim.agent_id,
        &claim.agent_verification_method,
        &claim.agent_key_authorize_event_id,
    ) {
        (Some(device), None, None, None) => {
            MlsEndpointIdentity::human_device(claim.principal_id.clone(), device.clone())
        }
        (None, Some(agent), Some(method), Some(event)) => {
            MlsEndpointIdentity::agent_runtime(agent.clone(), method.clone(), event.clone())?
        }
        _ => {
            return Err(Error::Protocol(
                "claim must select a Human-device or Agent endpoint".to_owned(),
            ));
        }
    };
    let bytes = base64url_decode(claim.keypackage.as_bytes())?;
    let provider = OpenMlsRustCrypto::default();
    let package = parse_key_package_at(&provider, &bytes, accepted_at)?;
    if base64url_encode(package.leaf_node().signature_key().as_slice())
        != claim
            .claim_attestation
            .leaf_signature_key_base64url
            .as_str()
    {
        return Err(Error::Protocol(
            "claimed leaf key differs from the portable claim".into(),
        ));
    }
    let credential = package.leaf_node().credential();
    if credential.credential_type() != openmls::prelude::CredentialType::Basic
        || decode_leaf_credential(credential.serialized_content())? != claim.actor_id
    {
        return Err(Error::Protocol(
            "claimed KeyPackage BasicCredential differs from claim actor_id".to_owned(),
        ));
    }
    verify_package_capabilities(&package, &claim.capabilities)?;
    let keypackage_ref = Hash::new(canonical::sha256_digest(&bytes))?;
    if keypackage_ref.as_str() != claim.keypackage_ref {
        return Err(Error::Protocol(
            "claimed KeyPackage reference differs from its bytes".to_owned(),
        ));
    }
    Ok(MlsKeyPackageRecord {
        // Claims omit the upload inventory identity; allocate a local typed
        // identity without changing the exact claim or content reference.
        keypackage_id: format!("ak:mls:kp:{}", uuid::Uuid::now_v7()),
        actor_id: claim.actor_id.clone(),
        endpoint,
        keypackage: claim.keypackage.clone(),
        keypackage_ref,
        cipher_suites: vec![ARKRET_MLS_CIPHERSUITE_CANONICAL_ID.to_owned()],
        capabilities: claim.capabilities.clone(),
        state: arkret_models_crypto::MlsKeyPackageState::Claimed,
        claim_id: Some(claim.claim_id.clone()),
        created_at: arkret_canonical::normalize_timestamp_canonical(Timestamp::now()),
        expires_at: Some(claim.expires_at),
        last_resort: claim.last_resort.unwrap_or(false),
    })
}

/// Canonical wire string for [`ARKRET_MLS_CIPHERSUITE`], taken verbatim from
/// `mls-ciphersuite-registry.json` (`canonical_id`). This is the ONLY source
/// of the `cipher_suite` / `cipher_suites` wire value — implementations MUST
/// NOT derive it from the third-party `Ciphersuite` `Debug` representation,
/// which is not a wire contract and could silently drift on an openmls
/// upgrade. The `ciphersuite_canonical_id_matches_registry` test pins that
/// the current openmls `Debug` output still equals this constant so any
/// upstream drift fails loudly rather than reaching the wire.
pub const ARKRET_MLS_CIPHERSUITE_CANONICAL_ID: &str =
    "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519";
pub const ARKRET_MLS_KEY_PACKAGE_CAPABILITIES: &[&str] = &["ak.content.v1", "mimi.content.v1"];

const ARKRET_OPENMLS_IDENTITY_STATE_SNAPSHOT: &str = "arkret-openmls-identity-state-v1";

fn account_actor_principal(actor_id: &ActorId) -> Result<DidCoreId> {
    actor_id
        .as_account_id()
        .map(|account_id| account_id.principal_id.clone())
        .ok_or_else(|| {
            Error::Protocol("human-device and Agent MLS holders require an account ActorId".into())
        })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArkretMlsIdentityProfile {
    HumanDevice,
    RealmDevice,
    Agent {
        verification_method: DidUrl,
        agent_key_authorize_event_id: arkret_wire::EventId,
    },
}

impl ArkretMlsIdentityProfile {
    pub(super) fn credential_bytes(&self, actor_id: &ActorId) -> Result<Vec<u8>> {
        let valid = match self {
            Self::RealmDevice => actor_id.as_realm_actor_id().is_some(),
            Self::HumanDevice | Self::Agent { .. } => actor_id.as_account_id().is_some(),
        };
        if !valid {
            return Err(Error::Protocol(
                "MLS profile does not match its complete ActorId".into(),
            ));
        }
        mls_basic_credential_identity(actor_id).map_err(Into::into)
    }

    pub(crate) fn validate_endpoint(&self, endpoint: &MlsEndpointIdentity) -> Result<()> {
        let valid = match (self, endpoint) {
            (Self::HumanDevice | Self::RealmDevice, MlsEndpointIdentity::HumanDevice { .. }) => {
                true
            }
            (
                Self::Agent {
                    verification_method,
                    agent_key_authorize_event_id,
                },
                MlsEndpointIdentity::AgentRuntime {
                    verification_method: method,
                    agent_key_authorize_event_id: authorization,
                    ..
                },
            ) => method == verification_method && authorization == agent_key_authorize_event_id,
            _ => false,
        };
        if !valid {
            return Err(Error::Protocol(
                "MLS profile differs from its endpoint authorization".into(),
            ));
        }
        Ok(())
    }
}

pub fn decode_leaf_credential(bytes: &[u8]) -> Result<ActorId> {
    decode_mls_basic_credential_identity(bytes).map_err(Into::into)
}

pub struct ArkretMlsSigner(SignatureKeyPair);

impl ArkretMlsSigner {
    pub fn from_ed25519_signing_key(signing_key: ed25519_dalek::SigningKey) -> Self {
        let public_key = signing_key.verifying_key().to_bytes().to_vec();
        let private_key = signing_key.as_bytes().to_vec();
        Self(SignatureKeyPair::from_raw(
            ARKRET_MLS_CIPHERSUITE.signature_algorithm(),
            private_key,
            public_key,
        ))
    }
}

pub struct ArkretMlsIdentity {
    pub actor_id: ActorId,
    pub endpoint: MlsEndpointIdentity,
    pub(super) profile: ArkretMlsIdentityProfile,
    pub(super) endpoint_auth_bundle: Option<arkret_wire::EndpointAuthBundleEntry>,
    pub(super) provider: OpenMlsRustCrypto,
    pub(super) signer: SignatureKeyPair,
    pub(super) credential: CredentialWithKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OpenMlsIdentityStateSnapshot {
    context: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint_auth_bundle: Option<arkret_wire::EndpointAuthBundleEntry>,
    actor_id: ActorId,
    endpoint: MlsEndpointIdentity,
    profile: ArkretMlsIdentityProfile,
    signer_public_key: String,
    storage_entries: crate::group::PrivateEntries,
}

/// Signed LeafNode extension carrying the exact endpoint credential ID.
/// GroupContext extension codes belong to a different registry context.
pub const ENDPOINT_AUTH_BUNDLE_EXTENSION_TYPE: u16 = 0xF1C2;

pub fn endpoint_auth_bundle_id_from_key_package_bytes(
    bytes: &[u8],
) -> Result<Option<arkret_wire::EndpointAuthBundleId>> {
    let package = parse_active_key_package(&OpenMlsRustCrypto::default(), bytes)?;
    endpoint_bundle_id(package.leaf_node())
}

pub(crate) fn endpoint_bundle_id(
    leaf: &openmls::prelude::LeafNode,
) -> Result<Option<arkret_wire::EndpointAuthBundleId>> {
    let Some(extension) = leaf
        .extensions()
        .unknown(ENDPOINT_AUTH_BUNDLE_EXTENSION_TYPE)
    else {
        return Ok(None);
    };
    if !leaf
        .capabilities()
        .extensions()
        .contains(&openmls::prelude::ExtensionType::Unknown(
            ENDPOINT_AUTH_BUNDLE_EXTENSION_TYPE,
        ))
    {
        return Err(Error::Protocol(
            "endpoint bundle absent from LeafNode capabilities".into(),
        ));
    }
    let raw =
        std::str::from_utf8(&extension.0).map_err(|error| Error::Protocol(error.to_string()))?;
    Ok(Some(
        arkret_wire::EndpointAuthBundleId::new(raw)
            .map_err(|error| Error::Protocol(error.to_string()))?,
    ))
}

/// Check proof of possession and the original signatures at the first
/// common certificate cut. This is a structural, local credential check.
/// Live authorization, pins and the independently accepted time still belong
/// to each operation. A historical snapshot must not depend on wall-clock time.
fn verify_local_bundle(entry: &arkret_wire::EndpointAuthBundleEntry) -> Result<()> {
    let bundle = &entry.bundle;
    let generation = bundle
        .generation_entries
        .last()
        .ok_or_else(|| Error::Protocol("missing account generation".into()))?;
    let anchor = &generation.certificate;
    let mut at = anchor.issued_at;
    for generation in &bundle.generation_entries {
        for update in &generation.policy_updates {
            at = at.max(update.policy.not_before);
        }
    }
    let subject = if let Some(cert) = bundle.capability_certificates.last() {
        at = at.max(cert.not_before);
        cert.endpoint_subject.clone()
    } else {
        arkret_wire::EndpointSubject::HumanDevice {
            device_id: anchor.anchor_device_id.clone(),
            signing_key: anchor.anchor_signing_key.clone(),
            hpke_key: anchor.anchor_hpke_key.clone(),
            algorithms: anchor.anchor_algorithms.clone(),
        }
    };
    let pins = arkret_wire::EndpointAuthPins::default();
    let verifier = arkret_identity::WebvhEndpointVerifier::new_historical(
        entry,
        &bundle.account_id,
        at,
        &pins,
    )
    .map_err(|error| Error::Protocol(error.to_string()))?;
    arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle(
        entry,
        &bundle.account_id,
        &subject,
        at,
        &verifier,
    )
    .map_err(|error| Error::Protocol(error.to_string()))?;
    Ok(())
}

impl ArkretMlsIdentity {
    /// Bind one independently authorized endpoint. The local credential and
    /// signing key must match the subject even on snapshot restoration.
    pub fn with_endpoint_auth_bundle(
        mut self,
        entry: arkret_wire::EndpointAuthBundleEntry,
    ) -> Result<Self> {
        self.endpoint_auth_bundle = Some(entry);
        self.validate_local_authority()?;
        Ok(self)
    }

    /// Bind a signed codec fixture with a preassigned test account. This
    /// explicit test entry point cannot authorize a real enrollment.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_test_codec_bundle(
        mut self,
        entry: arkret_wire::EndpointAuthBundleEntry,
    ) -> Result<Self> {
        self.endpoint_auth_bundle = Some(entry);
        self.validate_test_codec_authority()?;
        Ok(self)
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub(super) fn validate_test_codec_authority(&self) -> Result<()> {
        self.validate_local_binding()?;
        if let Some(entry) = &self.endpoint_auth_bundle {
            if !arkret_crypto::test_support::is_signed_codec_anchor(entry)? {
                verify_local_bundle(entry)?;
            }
        }
        Ok(())
    }

    pub(super) fn validate_local_authority(&self) -> Result<()> {
        self.validate_local_binding()?;
        if let Some(entry) = &self.endpoint_auth_bundle {
            verify_local_bundle(entry)?;
        }
        Ok(())
    }

    pub(super) fn validate_local_binding(&self) -> Result<()> {
        self.actor_id.validate()?;
        self.profile.validate_endpoint(&self.endpoint)?;
        if Some(self.endpoint.principal_id()) != self.actor_id.signing_principal_id() {
            return Err(Error::Protocol(
                "MLS identity principal differs from endpoint".into(),
            ));
        }
        self.bound_leaf_extensions()?;
        Ok(())
    }

    pub(super) fn bound_leaf_extensions(
        &self,
    ) -> Result<openmls::prelude::Extensions<openmls::prelude::LeafNode>> {
        let mut extensions = keypackage_capabilities_leaf_extensions()?;
        if matches!(self.profile, ArkretMlsIdentityProfile::RealmDevice) {
            if self.endpoint_auth_bundle.is_some() {
                return Err(Error::Protocol(
                    "realm endpoint cannot claim user authority".into(),
                ));
            }
            return Ok(extensions);
        }
        let entry = self
            .endpoint_auth_bundle
            .as_ref()
            .ok_or_else(|| Error::Protocol("missing user endpoint authority".into()))?;
        entry
            .validate_content_address()
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let bundle = &entry.bundle;
        let anchor = &bundle
            .generation_entries
            .last()
            .ok_or_else(|| Error::Protocol("missing account generation".into()))?
            .certificate;
        let key = encode(self.signer.public());
        let matches = match (
            &self.endpoint,
            bundle
                .capability_certificates
                .last()
                .map(|cert| &cert.endpoint_subject),
        ) {
            (MlsEndpointIdentity::HumanDevice { device_id, .. }, None) => {
                self.actor_id.as_account_id() == Some(&bundle.account_id)
                    && device_id == &anchor.anchor_device_id
                    && key == anchor.anchor_signing_key.as_str()
            }
            (
                MlsEndpointIdentity::HumanDevice { device_id, .. },
                Some(arkret_wire::EndpointSubject::HumanDevice {
                    device_id: expected,
                    signing_key,
                    ..
                }),
            ) => {
                self.actor_id.as_account_id() == Some(&bundle.account_id)
                    && device_id == expected
                    && key == signing_key.as_str()
            }
            (
                MlsEndpointIdentity::AgentRuntime {
                    agent_id,
                    verification_method,
                    ..
                },
                Some(arkret_wire::EndpointSubject::OwnedAgentRuntime {
                    agent_id: expected,
                    verification_method: method,
                    signing_key,
                    ..
                }),
            ) => {
                self.actor_id
                    .as_account_id()
                    .is_some_and(|actor| actor.station_id == bundle.account_id.station_id)
                    && agent_id == expected
                    && verification_method == method
                    && key == signing_key.as_str()
            }
            _ => false,
        };
        if !matches {
            return Err(Error::Protocol("MLS endpoint credential mismatch".into()));
        }
        extensions
            .add(openmls::prelude::Extension::Unknown(
                ENDPOINT_AUTH_BUNDLE_EXTENSION_TYPE,
                openmls::prelude::UnknownExtension(
                    entry.endpoint_auth_bundle_id.as_str().as_bytes().to_vec(),
                ),
            ))
            .map_err(mls_error)?;
        Ok(extensions)
    }

    /// Leaf-codec fixture for tests with preassigned actor identifiers.
    /// The independent test root cannot authenticate an arbitrary account.
    /// Authorization tests require a WebVH fixture with its derived actor.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn new_test_human_device(actor_id: ActorId, device_id: DeviceId) -> Result<Self> {
        use openmls_traits::random::OpenMlsRand as _;
        let provider = OpenMlsRustCrypto::default();
        let seed: [u8; 32] = provider.rand().random_array().map_err(mls_error)?;
        let account = actor_id
            .as_account_id()
            .ok_or_else(|| Error::Protocol("expected human account".into()))?;
        let entry = arkret_crypto::test_support::codec_only_anchor(
            account.clone(),
            device_id.clone(),
            seed,
        )
        .map_err(|error| Error::Protocol(error.to_string()))?;
        Self::new_human_device(
            actor_id,
            device_id,
            ArkretMlsSigner::from_ed25519_signing_key(ed25519_dalek::SigningKey::from_bytes(&seed)),
        )?
        .with_test_codec_bundle(entry)
    }

    pub fn new_human_device(
        actor_id: ActorId,
        device_id: DeviceId,
        signer: ArkretMlsSigner,
    ) -> Result<Self> {
        let principal_id = account_actor_principal(&actor_id)?;
        Self::new_with_signer(
            actor_id,
            MlsEndpointIdentity::human_device(principal_id, device_id),
            ArkretMlsIdentityProfile::HumanDevice,
            signer.0,
        )
    }

    /// Build a Device MLS endpoint whose complete identity belongs to a Realm.
    pub fn new_realm_device(
        actor_id: ActorId,
        device_id: DeviceId,
        signer: ArkretMlsSigner,
    ) -> Result<Self> {
        let principal = actor_id
            .as_realm_actor_id()
            .ok_or_else(|| Error::Protocol("Realm Device requires a Realm ActorId".into()))?
            .principal_id
            .clone();
        Self::new_with_signer(
            actor_id,
            MlsEndpointIdentity::human_device(principal, device_id),
            ArkretMlsIdentityProfile::RealmDevice,
            signer.0,
        )
    }

    pub fn endpoint_auth_bundle(&self) -> Option<&arkret_wire::EndpointAuthBundleEntry> {
        self.endpoint_auth_bundle.as_ref()
    }

    /// Dedicated codec fixture. No Agent PCR, live owner status, audience or
    /// business authorization is asserted by these test keys.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn new_test_agent(
        actor_id: ActorId,
        verification_method: DidUrl,
        agent_key_authorize_event_id: arkret_wire::EventId,
        signer: ArkretMlsSigner,
    ) -> Result<Self> {
        use arkret_signatures::endpoint_auth::{
            capability_candidate_pop_input, countersign_endpoint_capability,
        };
        use arkret_wire::{EndpointCapabilityCert, EndpointSubject};
        let actor = actor_id
            .as_account_id()
            .ok_or_else(|| Error::Protocol("test Agent requires an account".into()))?;
        let bytes = |raw: &[u8]| {
            arkret_wire::Base64UrlString::new(encode(raw))
                .map_err(|e| Error::Protocol(e.to_owned()))
        };
        let anchor_seed = [87; 32];
        let owner_device =
            DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000d").map_err(mls_error)?;
        let mut entry = arkret_crypto::test_support::codec_agent_owner(
            actor.station_id.clone(),
            owner_device.clone(),
            anchor_seed,
        )?;
        let at = entry.bundle.generation_entries[0].certificate.issued_at;
        let mut cert = EndpointCapabilityCert {
            account_id: entry.bundle.account_id.clone(),
            device_generation: 1,
            delegation_depth: 1,
            issuer_device_id: owner_device,
            endpoint_subject: EndpointSubject::OwnedAgentRuntime {
                agent_id: actor.principal_id.clone(),
                key_id: arkret_wire::AgentKeyId::new("codec-runtime")?,
                verification_method: verification_method.clone(),
                signing_key: bytes(signer.0.public())?,
                agent_key_scope_digest: Hash::new(arkret_canonical::sha256_digest(b"codec-only"))
                    .map_err(mls_error)?,
            },
            not_before: at,
            expires_at: at + jiff::SignedDuration::from_hours((30) * 24),
            candidate_pop_signature: bytes(&[0; 64])?,
            issuer_signature: bytes(&[0; 64])?,
        };
        cert.candidate_pop_signature = bytes(
            &signer
                .0
                .sign(&capability_candidate_pop_input(&cert)?)
                .map_err(mls_error)?,
        )?;
        countersign_endpoint_capability(&mut cert, &anchor_seed)?;
        entry.bundle.capability_certificates.push(cert);
        entry.endpoint_auth_bundle_id = entry.bundle.content_id()?;
        Self::new_agent(
            actor_id,
            verification_method,
            agent_key_authorize_event_id,
            signer,
        )?
        .with_endpoint_auth_bundle(entry)
    }

    pub fn new_agent(
        actor_id: ActorId,
        verification_method: DidUrl,
        agent_key_authorize_event_id: arkret_wire::EventId,
        signer: ArkretMlsSigner,
    ) -> Result<Self> {
        let agent_id = account_actor_principal(&actor_id)?;
        let endpoint = MlsEndpointIdentity::agent_runtime(
            agent_id,
            verification_method.clone(),
            agent_key_authorize_event_id.clone(),
        )?;
        Self::new_with_signer(
            actor_id,
            endpoint,
            ArkretMlsIdentityProfile::Agent {
                verification_method,
                agent_key_authorize_event_id,
            },
            signer.0,
        )
    }

    fn new_with_signer(
        actor_id: ActorId,
        endpoint: MlsEndpointIdentity,
        profile: ArkretMlsIdentityProfile,
        signer: SignatureKeyPair,
    ) -> Result<Self> {
        actor_id.validate()?;
        profile.validate_endpoint(&endpoint)?;
        if Some(endpoint.principal_id()) != actor_id.signing_principal_id() {
            return Err(Error::Protocol(
                "MLS endpoint selector differs from complete ActorId".to_owned(),
            ));
        }
        let provider = OpenMlsRustCrypto::default();
        signer.store(provider.storage()).map_err(mls_error)?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(profile.credential_bytes(&actor_id)?).into(),
            signature_key: signer.public().into(),
        };

        Ok(Self {
            endpoint_auth_bundle: None,
            actor_id,
            endpoint,
            profile,
            provider,
            signer,
            credential,
        })
    }

    pub fn profile(&self) -> &ArkretMlsIdentityProfile {
        &self.profile
    }

    pub fn endpoint_identity(&self) -> MlsEndpointIdentity {
        self.endpoint.clone()
    }

    /// Build a single-use KeyPackage record (consumed on claim).
    pub fn key_package_record(&self) -> Result<MlsKeyPackageRecord> {
        self.build_key_package_record(
            KeyPackage::builder().leaf_node_capabilities(arkret_openmls_capabilities()),
        )
    }

    /// Generate a signed package whose RFC lifetime ends at the specified test cutoff.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn key_package_record_expiring_at(
        &self,
        expires_at: Timestamp,
    ) -> Result<MlsKeyPackageRecord> {
        let before = Timestamp::now().as_second().try_into().map_err(mls_error)?;
        let after = expires_at.as_second().try_into().map_err(mls_error)?;
        let mut record = self.build_key_package_record(
            KeyPackage::builder()
                .leaf_node_capabilities(arkret_openmls_capabilities())
                .key_package_lifetime(openmls::prelude::Lifetime::init(before, after)),
        )?;
        record.expires_at = Some(expires_at);
        Ok(record)
    }

    /// Generate a real reusable KeyPackage for live lifecycle conformance.
    /// The MLS last_resort extension is signed into the package itself.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn last_resort_key_package_record(&self) -> Result<MlsKeyPackageRecord> {
        let mut extensions = arkret_openmls_capabilities().extensions().to_vec();
        extensions.push(openmls::prelude::ExtensionType::LastResort);
        let capabilities = crate::group::arkret_openmls_capabilities_with_extensions(extensions);
        self.build_key_package_record(
            KeyPackage::builder()
                .mark_as_last_resort()
                .leaf_node_capabilities(capabilities),
        )
    }

    /// Produce a signed single-use package with an optional private-use extension
    /// for native roster byte-budget conformance. The extension stays in the
    /// KeyPackage, so it does not enlarge every later copy of the ratchet tree.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn key_package_record_with_private_extension(
        &self,
        data: Vec<u8>,
    ) -> Result<MlsKeyPackageRecord> {
        use openmls::prelude::{Extension, ExtensionType, Extensions, UnknownExtension};

        const TEST_EXTENSION: u16 = 0xffea;
        let mut supported = arkret_openmls_capabilities().extensions().to_vec();
        supported.push(ExtensionType::Unknown(TEST_EXTENSION));
        let extensions =
            Extensions::single(Extension::Unknown(TEST_EXTENSION, UnknownExtension(data)))
                .map_err(mls_error)?;
        self.build_key_package_record(
            KeyPackage::builder()
                .leaf_node_capabilities(crate::group::arkret_openmls_capabilities_with_extensions(
                    supported,
                ))
                .key_package_extensions(extensions),
        )
    }

    /// Convert a locally generated MLS record into the canonical typed upload
    /// entry shared by ordinary clients and Agent runtimes.
    pub fn key_package_upload_entry(
        &self,
        record: &MlsKeyPackageRecord,
    ) -> Result<KeyPackageUploadEntry> {
        if record.actor_id != self.actor_id || record.endpoint != self.endpoint_identity() {
            return Err(Error::Protocol(
                "MLS KeyPackage record owner differs from identity".to_owned(),
            ));
        }
        let keypackage = base64url_decode(record.keypackage.as_bytes())
            .map_err(|error| Error::Protocol(error.to_string()))?;
        if canonical::sha256_digest(&keypackage) != record.keypackage_ref.as_str() {
            return Err(Error::Protocol("MLS KeyPackage hash mismatch".to_owned()));
        }
        validate_record_ciphersuite(record)?;
        let leaf = author_leaf_from_key_package_bytes(&keypackage, 0)?;
        let crate::AuthorLeafCredential::Basic { identity } = leaf.credential else {
            return Err(Error::Protocol(
                "uploaded KeyPackage does not carry an Arkret BasicCredential".to_owned(),
            ));
        };
        let credential_actor = decode_mls_basic_credential_identity(&identity)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        if credential_actor != record.actor_id {
            return Err(Error::Protocol(
                "uploaded KeyPackage credential differs from record actor_id".to_owned(),
            ));
        }
        mls_key_package_record_upload_entry(record)
            .map_err(|error| Error::Protocol(error.to_owned()))
    }

    /// Build and sign a standard KeyPackage upload request with this MLS
    /// identity key. Agent runtimes call this only after the identity private
    /// state and generated KeyPackage material are durably persisted.
    pub fn signed_key_packages_upload_request(
        &self,
        records: &[MlsKeyPackageRecord],
        verification_method: &str,
    ) -> Result<KeyPackagesUploadRequestBody> {
        if records.is_empty() {
            return Err(Error::Protocol(
                "KeyPackage upload requires at least one record".to_owned(),
            ));
        }
        let keypackages = records
            .iter()
            .map(|record| self.key_package_upload_entry(record))
            .collect::<Result<Vec<_>>>()?;
        let (principal_id, device_id, agent_verification_method, agent_key_authorize_event_id) =
            match (&self.profile, &self.endpoint) {
                (
                    ArkretMlsIdentityProfile::HumanDevice | ArkretMlsIdentityProfile::RealmDevice,
                    MlsEndpointIdentity::HumanDevice {
                        principal_id,
                        device_id,
                    },
                ) => (principal_id.clone(), Some(device_id.clone()), None, None),
                (
                    ArkretMlsIdentityProfile::Agent {
                        verification_method: method,
                        agent_key_authorize_event_id,
                    },
                    MlsEndpointIdentity::AgentRuntime { agent_id, .. },
                ) if method.as_str() == verification_method => (
                    agent_id.clone(),
                    None,
                    Some(method.clone()),
                    Some(agent_key_authorize_event_id.clone()),
                ),
                _ => {
                    return Err(Error::Protocol(
                        "MLS identity profile/endpoint or upload signer mismatch".to_owned(),
                    ));
                }
            };
        if self.actor_id.signing_principal_id() != Some(&principal_id) {
            return Err(Error::Protocol("upload signer differs from actor".into()));
        }
        let body = KeyPackagesUploadRequestBody {
            endpoint_auth_bundles: self.endpoint_auth_bundle.clone().into_iter().collect(),
            actor_id: self.actor_id.clone(),
            device_id,
            agent_verification_method,
            agent_key_authorize_event_id,
            keypackages,
            expires_at: None,
            strand_id: None,
            mls_group_id: None,
        };
        body.validate_shape()
            .map_err(|error| Error::Protocol(error.to_owned()))?;
        Ok(body)
    }

    /// Sign the recipient's durable-acceptance receipt with the exact MLS
    /// endpoint key that owned the claimed KeyPackage. This is called only
    /// after the joined snapshot has crossed the client's durable barrier.
    pub fn sign_recipient_mls_durable_receipt(
        &self,
        mut receipt: RecipientMlsDurableReceipt,
    ) -> Result<RecipientMlsDurableReceipt> {
        let verification_method = self.durable_receipt_method(&receipt)?;
        receipt.signature = self.sign_keypackage_input(
            verification_method.as_str(),
            &receipt.canonical_signing_bytes()?,
        )?;
        receipt
            .validate_shape()
            .map_err(|error| Error::Protocol(error.to_owned()))?;
        Ok(receipt)
    }

    fn durable_receipt_method(&self, receipt: &RecipientMlsDurableReceipt) -> Result<DidUrl> {
        let verification_method = match (&self.endpoint, &receipt.recipient) {
            (
                MlsEndpointIdentity::HumanDevice {
                    principal_id,
                    device_id,
                },
                RecipientMlsDurableSigner::RealmDevice {
                    recipient_actor_id,
                    recipient_device_id,
                    device_verification_method,
                },
            ) if &self.actor_id == recipient_actor_id
                && recipient_actor_id.as_realm_actor_id().is_some()
                && recipient_actor_id.signing_principal_id() == Some(principal_id)
                && recipient_device_id == device_id =>
            {
                device_verification_method
            }
            (
                MlsEndpointIdentity::HumanDevice {
                    principal_id,
                    device_id,
                },
                RecipientMlsDurableSigner::Device {
                    recipient_account_id,
                    recipient_device_id,
                    device_verification_method,
                },
            ) if self.actor_id.as_account_id() == Some(recipient_account_id)
                && &recipient_account_id.principal_id == principal_id
                && recipient_device_id == device_id =>
            {
                device_verification_method
            }
            (
                MlsEndpointIdentity::AgentRuntime {
                    agent_id,
                    verification_method,
                    agent_key_authorize_event_id,
                },
                RecipientMlsDurableSigner::Agent {
                    recipient_agent_id,
                    recipient_agent_verification_method,
                    agent_key_authorize_event_id: recipient_agent_key_authorize_event_id,
                },
            ) if receipt.recipient_principal_id().as_ref() == Some(agent_id)
                && recipient_agent_id == agent_id
                && recipient_agent_verification_method == verification_method
                && recipient_agent_key_authorize_event_id == agent_key_authorize_event_id =>
            {
                recipient_agent_verification_method
            }
            _ => {
                return Err(Error::Protocol(
                    "recipient durable receipt does not match this MLS endpoint".to_owned(),
                ));
            }
        }
        .clone();
        Ok(verification_method)
    }

    /// Reuse the original endpoint signature without signing a second envelope.
    pub fn signed_key_packages_consume_request(
        &self,
        claim_id: KeypackageClaimId,
        recipient_durable_receipt: RecipientMlsDurableReceipt,
    ) -> Result<RecipientMlsDurableReceipt> {
        if claim_id != recipient_durable_receipt.claim_id {
            return Err(Error::Protocol(
                "consume claim differs from signed receipt".into(),
            ));
        }
        recipient_durable_receipt
            .validate_shape()
            .map_err(|e| Error::Protocol(e.into()))?;
        let method = self.durable_receipt_method(&recipient_durable_receipt)?;
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            self.signer
                .public()
                .try_into()
                .map_err(|_| Error::Protocol("invalid endpoint public key".into()))?,
            method.as_str(),
            &recipient_durable_receipt.canonical_signing_bytes()?,
            &recipient_durable_receipt.signature,
        )
        .map_err(|e| Error::Protocol(e.to_string()))?;
        Ok(recipient_durable_receipt)
    }

    fn sign_keypackage_input(
        &self,
        verification_method: &str,
        signing_input: &[u8],
    ) -> Result<KeyOperationSignature> {
        let signature = self.signer.sign(signing_input).map_err(mls_error)?;
        arkret_signatures::keypackages::keypackage_signature_from_bytes(
            verification_method,
            &signature,
        )
        .map_err(|error| Error::Protocol(error.to_string()))
    }

    fn build_key_package_record(
        &self,
        builder: openmls::key_packages::KeyPackageBuilder,
    ) -> Result<MlsKeyPackageRecord> {
        let keypackage = builder
            .leaf_node_extensions(self.bound_leaf_extensions()?)
            .build(
                ARKRET_MLS_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .map_err(mls_error)?;
        let keypackage = keypackage.key_package();
        let key_package_bytes = keypackage.tls_serialize_detached().map_err(mls_error)?;
        let keypackage_ref = Hash::new(canonical::sha256_digest(&key_package_bytes))?;

        let created_at = Timestamp::now();
        Ok(MlsKeyPackageRecord {
            keypackage_id: format!("ak:mls:kp:{}", uuid::Uuid::now_v7()),
            actor_id: self.actor_id.clone(),
            endpoint: self.endpoint_identity(),
            keypackage: encode(&key_package_bytes),
            keypackage_ref,
            cipher_suites: vec![ARKRET_MLS_CIPHERSUITE_CANONICAL_ID.to_owned()],
            capabilities: ARKRET_MLS_KEY_PACKAGE_CAPABILITIES
                .iter()
                .map(|capability| (*capability).to_owned())
                .collect(),
            state: arkret_models_crypto::MlsKeyPackageState::Published,
            claim_id: None,
            created_at,
            expires_at: Some(created_at + jiff::SignedDuration::from_hours((7) * 24)),
            last_resort: keypackage.last_resort(),
        })
    }

    /// Check the exact locally held private bundle before reconstructing
    /// public inventory metadata from a verified Station claim.
    pub fn holds_private_key_package(&self, record: &MlsKeyPackageRecord) -> Result<bool> {
        self.holds_matching_private_bundle(record, None)
    }

    /// Repair lost public inventory only when the private bundle is still held
    /// and its exact signed package appears in the authenticated winning Add.
    pub fn holds_private_key_package_for_accepted_add(
        &self,
        record: &MlsKeyPackageRecord,
        winning: &CommittedEventFullView,
    ) -> Result<bool> {
        let at = accepted_package_time(&record.keypackage, winning)?;
        self.holds_matching_private_bundle(record, Some(at))
    }

    fn holds_matching_private_bundle(
        &self,
        record: &MlsKeyPackageRecord,
        accepted_at: Option<Timestamp>,
    ) -> Result<bool> {
        if record.actor_id != self.actor_id || record.endpoint != self.endpoint {
            return Ok(false);
        }
        let package = decode_key_package_at(&self.provider, record, accepted_at)?;
        let reference = package
            .hash_ref(self.provider.crypto())
            .map_err(mls_error)?;
        let bundle: Option<KeyPackageBundle> = self
            .provider
            .storage()
            .key_package(&reference)
            .map_err(mls_error)?;
        Ok(bundle.is_some_and(|bundle| bundle.key_package() == &package))
    }

    pub fn export_private_state(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let snapshot = OpenMlsIdentityStateSnapshot {
            endpoint_auth_bundle: self.endpoint_auth_bundle.clone(),
            context: ARKRET_OPENMLS_IDENTITY_STATE_SNAPSHOT.to_owned(),
            actor_id: self.actor_id.clone(),
            endpoint: self.endpoint.clone(),
            profile: self.profile.clone(),
            signer_public_key: encode(self.signer.public()),
            storage_entries: crate::group::PrivateEntries(snapshot_provider_storage(
                &self.provider,
            )?),
        };
        serde_json::to_vec(&snapshot)
            .map(zeroize::Zeroizing::new)
            .map_err(Into::into)
    }

    pub fn restore_from_private_state(
        expected_actor_id: ActorId,
        expected_endpoint: MlsEndpointIdentity,
        serialized_state: &[u8],
    ) -> Result<Self> {
        Self::restore_checked(
            expected_actor_id,
            expected_endpoint,
            serialized_state,
            Self::validate_local_authority,
        )
    }

    /// Restore isolated tests that explicitly bind preassigned actor IDs.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn restore_test_codec_identity(
        expected_actor_id: ActorId,
        expected_endpoint: MlsEndpointIdentity,
        serialized_state: &[u8],
    ) -> Result<Self> {
        Self::restore_checked(
            expected_actor_id,
            expected_endpoint,
            serialized_state,
            Self::validate_test_codec_authority,
        )
    }

    fn restore_checked(
        expected_actor_id: ActorId,
        expected_endpoint: MlsEndpointIdentity,
        serialized_state: &[u8],
        check: fn(&Self) -> Result<()>,
    ) -> Result<Self> {
        let snapshot: OpenMlsIdentityStateSnapshot = serde_json::from_slice(serialized_state)?;
        if snapshot.context != ARKRET_OPENMLS_IDENTITY_STATE_SNAPSHOT {
            return Err(Error::Protocol(
                "unsupported OpenMLS identity state snapshot".to_owned(),
            ));
        }
        if snapshot.actor_id != expected_actor_id || snapshot.endpoint != expected_endpoint {
            return Err(Error::Protocol(
                "OpenMLS identity state snapshot metadata mismatch".to_owned(),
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
        if signer.public() != signer_public_key.as_slice() {
            return Err(Error::Protocol(
                "restored MLS signer differs from snapshot".into(),
            ));
        }
        let credential = CredentialWithKey {
            credential: BasicCredential::new(
                snapshot.profile.credential_bytes(&snapshot.actor_id)?,
            )
            .into(),
            signature_key: signer.public().into(),
        };

        let restored = Self {
            endpoint_auth_bundle: snapshot.endpoint_auth_bundle,
            actor_id: snapshot.actor_id,
            endpoint: snapshot.endpoint,
            profile: snapshot.profile,
            provider,
            signer,
            credential,
        };
        check(&restored)?;
        Ok(restored)
    }

    /// Create the MLS group for an effective security scope.
    ///
    /// The `group_id` is derived here and only here, from the scope, so no
    /// caller can seed a group with bytes of its own choosing — that is what
    /// made the pre-2218 reversible `group_id` possible. The scope also decides
    /// the handshake wire-format policy and is kept on the group, because the
    /// digest cannot be read back.
    pub fn create_group(self, scope: &ScopeRef) -> Result<ArkretMlsGroup> {
        let genesis = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
        self.create_group_with_governance_binding(scope, &genesis)
    }

    pub fn create_group_with_governance_binding(
        self,
        scope: &ScopeRef,
        binding: &MlsGovernanceBindingPayload,
    ) -> Result<ArkretMlsGroup> {
        let group_id_bytes = scope.canonical_mls_group_id_bytes()?;
        binding.validate()?;
        if binding.effective_scope() != scope {
            return Err(Error::Protocol(
                "mls_governance_binding.effective_scope does not match the new MLS group"
                    .to_owned(),
            ));
        }
        if binding.mls_group_id()?.as_str() != base64url_encode(group_id_bytes) {
            return Err(Error::Protocol(
                "mls_governance_binding.mls_group_id does not match new MLS group".to_owned(),
            ));
        }
        if binding.previous_epoch() != 0 || binding.next_epoch() != 0 {
            return Err(Error::Protocol(
                "initial mls_governance_binding epoch must be 0".to_owned(),
            ));
        }

        let config = MlsGroupCreateConfig::builder()
            .wire_format_policy(crate::group::handshake_policy(scope)?)
            .ciphersuite(ARKRET_MLS_CIPHERSUITE)
            .capabilities(arkret_openmls_capabilities())
            .with_group_context_extensions(arkret_group_context_extensions(binding)?)
            .with_leaf_node_extensions(self.bound_leaf_extensions()?)
            .map_err(mls_error)?
            .use_ratchet_tree_extension(true)
            .build();
        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            GroupId::from_slice(&group_id_bytes),
            self.credential.clone(),
        )
        .map_err(mls_error)?;

        #[allow(unused_mut)]
        let mut result = ArkretMlsGroup {
            installed_recovery: None,
            identity: self,
            group,
            scope: scope.clone(),
            group_id: scope.canonical_mls_group_id()?,
            leaf_bindings: BTreeMap::new(),
            signal_nonce_counter: Default::default(),
            own_pending_commit_digest: None,
            content_roots: BTreeMap::new(),
        };
        #[cfg(any(test, feature = "test-utils"))]
        result.install_test_leaf_bindings(vec![result.identity.endpoint.clone()])?;
        Ok(result)
    }
}

pub(super) fn decode_key_package(
    provider: &OpenMlsRustCrypto,
    record: &MlsKeyPackageRecord,
) -> Result<KeyPackage> {
    decode_key_package_at(provider, record, None)
}

fn decode_key_package_at(
    provider: &OpenMlsRustCrypto,
    record: &MlsKeyPackageRecord,
    accepted_at: Option<Timestamp>,
) -> Result<KeyPackage> {
    let bytes = decode(&record.keypackage)?;
    let actual_hash = canonical::sha256_digest(&bytes);
    if actual_hash != record.keypackage_ref.as_str() {
        return Err(Error::Protocol("MLS KeyPackage hash mismatch".to_owned()));
    }

    validate_record_ciphersuite(record)?;
    let keypackage = parse_key_package_at(provider, &bytes, accepted_at)?;
    let credential = keypackage.leaf_node().credential();
    if credential.credential_type() != openmls::prelude::CredentialType::Basic
        || decode_leaf_credential(credential.serialized_content())? != record.actor_id
    {
        return Err(Error::Protocol(
            "claimed KeyPackage BasicCredential differs from record actor_id".to_owned(),
        ));
    }
    Ok(keypackage)
}

fn validate_record_ciphersuite(record: &MlsKeyPackageRecord) -> Result<()> {
    if record.cipher_suites.as_slice() != [ARKRET_MLS_CIPHERSUITE_CANONICAL_ID] {
        return Err(Error::Protocol(format!(
            "{}: KeyPackage record cipher_suites must name the active suite",
            arkret_wire::ReasonCode::UNSUPPORTED_CIPHERSUITE
        )));
    }
    Ok(())
}

fn parse_active_key_package(provider: &OpenMlsRustCrypto, bytes: &[u8]) -> Result<KeyPackage> {
    parse_key_package_at(provider, bytes, None)
}

fn parse_key_package_at(
    provider: &OpenMlsRustCrypto,
    bytes: &[u8],
    at: Option<Timestamp>,
) -> Result<KeyPackage> {
    let key_package_in = KeyPackageIn::tls_deserialize_exact(bytes).map_err(mls_error)?;
    let keypackage = match at {
        Some(at) => key_package_in.validate_with_lifetime_policy(
            provider.crypto(),
            ProtocolVersion::Mls10,
            openmls::group::LeafNodeLifetimePolicy::VerifyAt(at.as_second().try_into().map_err(
                |_| Error::Protocol("KeyPackage verification predates Unix epoch".to_owned()),
            )?),
        ),
        None => key_package_in.validate(provider.crypto(), ProtocolVersion::Mls10),
    }
    .map_err(mls_error)?;
    if keypackage.ciphersuite() != ARKRET_MLS_CIPHERSUITE {
        return Err(Error::Protocol(format!(
            "{}: KeyPackage cipher suite has no active registry row",
            arkret_wire::ReasonCode::UNSUPPORTED_CIPHERSUITE
        )));
    }
    Ok(keypackage)
}

pub(crate) fn verified_key_package_actor_and_signature_key(
    bytes: &[u8],
    at: Option<Timestamp>,
) -> Result<(ActorId, Vec<u8>, Option<arkret_wire::EndpointAuthBundleId>)> {
    let provider = OpenMlsRustCrypto::default();
    let keypackage = parse_key_package_at(&provider, bytes, at)?;
    let leaf = keypackage.leaf_node();
    let credential = leaf.credential();
    if credential.credential_type() != openmls::prelude::CredentialType::Basic {
        return Err(Error::Protocol(
            "KeyPackage LeafNode must carry an Arkret BasicCredential".to_owned(),
        ));
    }
    Ok((
        decode_leaf_credential(credential.serialized_content())?,
        leaf.signature_key().as_slice().to_vec(),
        endpoint_bundle_id(leaf)?,
    ))
}

/// Decode a TLS-serialized wire KeyPackage into minimal-metadata author-leaf
/// material (encryption-and-audit.md §2.10.3). The KeyPackage is
/// cryptographically validated (RFC 9420 §10) before its leaf fields are
/// trusted. `leaf_index` is caller-assigned — a wire KeyPackage carries no
/// tree position; servers folding claimed KeyPackages into an
/// [`crate::AuthorGroupStateView`] number them by iteration order.
pub fn author_leaf_from_key_package_bytes(
    bytes: &[u8],
    leaf_index: u32,
) -> Result<crate::AuthorLeaf> {
    let provider = OpenMlsRustCrypto::default();
    let keypackage = parse_active_key_package(&provider, bytes)?;
    let leaf = keypackage.leaf_node();
    let leaf_credential = leaf.credential();
    if leaf_credential.credential_type() != openmls::prelude::CredentialType::Basic {
        return Err(Error::Protocol(
            "KeyPackage LeafNode must carry an Arkret BasicCredential".to_owned(),
        ));
    }
    decode_leaf_credential(leaf_credential.serialized_content())?;
    let credential = crate::AuthorLeafCredential::Basic {
        identity: leaf_credential.serialized_content().to_vec(),
    };
    Ok(crate::AuthorLeaf {
        leaf_index,
        credential,
        signature_key: leaf.signature_key().as_slice().to_vec(),
        leaf_node_canonical_bytes: leaf.tls_serialize_detached().map_err(mls_error)?,
    })
}

/// Registered `canonical_id` of the cipher suite a TLS-serialized KeyPackage
/// declares (`mls-ciphersuite-registry.json`).
///
/// Only the active registry suite has a wire identity in v1: any other
/// suite, including a reserved one the MLS library could process, fails
/// closed with `unsupported_ciphersuite` and is never mapped onto the active
/// suite.
pub fn keypackage_ciphersuite_canonical_id(bytes: &[u8]) -> Result<&'static str> {
    let provider = OpenMlsRustCrypto::default();
    parse_active_key_package(&provider, bytes)?;
    Ok(ARKRET_MLS_CIPHERSUITE_CANONICAL_ID)
}

/// Return the application capabilities authenticated by the KeyPackage
/// LeafNode signature.
pub fn keypackage_capabilities_from_key_package_bytes(bytes: &[u8]) -> Result<Vec<String>> {
    let provider = OpenMlsRustCrypto::default();
    let keypackage = parse_active_key_package(&provider, bytes)?;
    signed_package_capabilities(&keypackage)
}

fn signed_package_capabilities(keypackage: &KeyPackage) -> Result<Vec<String>> {
    let extension = keypackage
        .leaf_node()
        .extensions()
        .unknown(MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE)
        .ok_or_else(|| {
            Error::Protocol("KeyPackage LeafNode keypackage_capabilities is missing".to_owned())
        })?;
    decode_keypackage_capability_extension(&extension.0)
        .map_err(|error| Error::Protocol(error.to_string()))
}

/// Verify that the HTTP/storage projection exactly repeats the capabilities
/// authenticated by the KeyPackage LeafNode signature.
pub fn validate_keypackage_capability_binding(bytes: &[u8], advertised: &[String]) -> Result<()> {
    let keypackage = parse_active_key_package(&OpenMlsRustCrypto::default(), bytes)?;
    verify_package_capabilities(&keypackage, advertised)
}

fn verify_package_capabilities(keypackage: &KeyPackage, advertised: &[String]) -> Result<()> {
    let advertised_refs = advertised.iter().map(String::as_str).collect::<Vec<_>>();
    validate_advertised_keypackage_capabilities(&advertised_refs)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    let signed = signed_package_capabilities(keypackage)?;
    if signed != advertised {
        return Err(Error::Protocol(
            "outer KeyPackage capabilities do not match signed LeafNode capabilities".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod write_transcript_tests {
    use super::*;

    fn verify_batch(
        request: &serde_json::Value,
        key: &ed25519_dalek::VerifyingKey,
    ) -> std::result::Result<(), &'static str> {
        // Upload no longer carries a second batch signature. Each TLS
        // KeyPackage and its embedded LeafNode must verify independently.
        use openmls::key_packages::errors::KeyPackageVerifyError;
        let packages: Vec<KeyPackageUploadEntry> =
            serde_json::from_value(request["keypackages"].clone()).unwrap();
        for entry in packages {
            let bytes = base64url_decode(entry.keypackage.as_str()).unwrap();
            if entry.keypackage_ref != arkret_canonical::sha256_digest(&bytes) {
                return Err("reference");
            }
            let package = KeyPackageIn::tls_deserialize_exact(&bytes)
                .map_err(|_| "tls")?
                .validate_with_lifetime_policy(
                    OpenMlsRustCrypto::default().crypto(),
                    ProtocolVersion::Mls10,
                    openmls::group::LeafNodeLifetimePolicy::VerifyAt(
                        entry.created_at.as_second().try_into().unwrap(),
                    ),
                )
                .map_err(|error| match error {
                    KeyPackageVerifyError::InvalidSignature
                    | KeyPackageVerifyError::InvalidLeafNodeSignature => "signature",
                    _ => "invalid package",
                })?;
            if package.ciphersuite() != ARKRET_MLS_CIPHERSUITE {
                return Err("suite");
            }
            if entry.cipher_suites.as_slice() != [ARKRET_MLS_CIPHERSUITE_CANONICAL_ID] {
                return Err("suite");
            }
            verify_package_capabilities(&package, &entry.capabilities).map_err(|_| "capability")?;
            let (actor, leaf_key, _) =
                verified_key_package_actor_and_signature_key(&bytes, Some(entry.created_at))
                    .unwrap();
            assert_eq!(serde_json::to_value(actor).unwrap(), request["actor_id"]);
            if leaf_key != key.as_bytes() {
                return Err("signature");
            }
        }
        Ok(())
    }

    #[test]
    fn write_transcript_mixed_batch_fails_at_declared_check() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/keypackage-write-transcript-fixture.json",
        )
        .unwrap();
        let role_key = |name: &str| {
            let bytes = base64url_decode(fixture[name]["public_key"].as_str().unwrap()).unwrap();
            ed25519_dalek::VerifyingKey::from_bytes(&bytes.try_into().unwrap()).unwrap()
        };
        let human = role_key("test_key");
        let agent = role_key("agent_upload_test_key");
        let station = role_key("station_test_key");
        assert!(human != agent && station != human && station != agent);
        let uploads = &fixture["cases"];
        for (index, key) in [(0, &human), (1, &agent)] {
            let case = &uploads[index];
            let input = &case["unsigned_request"];
            verify_batch(input, key).unwrap();
            assert_eq!(verify_batch(input, &station), Err("signature"));
        }
        let cases = fixture["batch_negatives"].as_array().unwrap();
        assert_eq!(cases.len(), 5);
        for case in cases {
            assert_eq!(
                verify_batch(&case["unsigned_request"], &human).unwrap_err(),
                case["check"].as_str().unwrap()
            );
        }
    }
}

impl zeroize::Zeroize for OpenMlsIdentityStateSnapshot {
    fn zeroize(&mut self) {
        self.storage_entries.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for OpenMlsIdentityStateSnapshot {}
