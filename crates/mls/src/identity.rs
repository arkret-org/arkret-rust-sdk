use std::collections::BTreeMap;

use arkret_canonical::{Timestamp, base64url_decode, base64url_encode};
use arkret_models_crypto::{
    KeyOperationSignature, KeyPackageUploadEntry, KeyPackagesUploadRequestBody,
    MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE, MlsEndpointIdentity, MlsGovernanceBindingPayload,
    MlsKeyPackageRecord, RecipientMlsDurableReceipt, decode_keypackage_capability_extension,
    decode_mls_basic_credential_identity, mls_basic_credential_identity,
    mls_key_package_record_upload_entry, validate_advertised_keypackage_capabilities,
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
use openmls_traits::signatures::Signer as _;
use openmls_traits::storage::StorageProvider as _;
use serde::{Deserialize, Serialize};
use tls_codec::{Deserialize as TlsDeserializeTrait, Serialize as TlsSerializeTrait};

use crate::group::{
    ArkretMlsGroup, arkret_group_context_extensions, arkret_openmls_capabilities, decode, encode,
    keypackage_capabilities_leaf_extensions, mls_error, restore_provider_storage,
    snapshot_provider_storage,
};
use crate::provider::PrivateProvider;
use crate::{MlsError as Error, Result};

pub const ARKRET_MLS_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

pub(crate) fn require_leaf_signing_key(raw: &[u8]) -> Result<()> {
    let key: &[u8; 32] = raw
        .try_into()
        .map_err(|_| Error::Protocol("signature_invalid: MLS leaf key width".into()))?;
    arkret_signatures::native_ed25519_key(key)
        .map_err(|_| Error::Protocol("signature_invalid: ineligible MLS leaf key".into()))?;
    Ok(())
}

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
    let endpoint = match (&claim.actor_id, &claim.endpoint) {
        (ActorId::Realm { realm_actor_id }, arkret_wire::EndpointId::Device { device_id }) => {
            MlsEndpointIdentity::RealmDevice {
                realm_actor_id: realm_actor_id.clone(),
                device_id: device_id.clone(),
            }
        }
        (ActorId::Account { account_id }, arkret_wire::EndpointId::Device { device_id }) => {
            MlsEndpointIdentity::human_device(account_id.principal_id.clone(), device_id.clone())
        }
        (
            ActorId::Account { account_id },
            arkret_wire::EndpointId::AgentRuntime {
                verification_method,
            },
        ) => MlsEndpointIdentity::agent_runtime(
            account_id.principal_id.clone(),
            verification_method.clone(),
            claim.authorization_event_id.clone(),
        )?,
        _ => {
            return Err(Error::Protocol(
                "claim must select a Device or Agent endpoint".to_owned(),
            ));
        }
    };
    let bytes = base64url_decode(claim.keypackage.as_bytes())?;
    let provider = PrivateProvider::default();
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
pub const ARKRET_MLS_KEY_PACKAGE_CAPABILITIES: &[&str] =
    arkret_models_crypto::ACTIVE_KEYPACKAGE_CAPABILITIES;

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
            (Self::HumanDevice, MlsEndpointIdentity::HumanDevice { .. })
            | (Self::RealmDevice, MlsEndpointIdentity::RealmDevice { .. }) => true,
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
    pub(super) provider: PrivateProvider,
    pub(super) signer: SignatureKeyPair,
    pub(super) credential: CredentialWithKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

pub fn endpoint_bundle_ref_from_key_package_bytes(
    bytes: &[u8],
) -> Result<Option<arkret_wire::EndpointBundleRef>> {
    let package = parse_active_key_package(&PrivateProvider::default(), bytes)?;
    endpoint_bundle_ref(package.leaf_node())
}

pub(crate) fn endpoint_bundle_ref(
    leaf: &openmls::prelude::LeafNode,
) -> Result<Option<arkret_wire::EndpointBundleRef>> {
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
        arkret_wire::EndpointBundleRef::new(raw)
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

#[cfg(any(test, feature = "test-utils"))]
fn key_package_backdate_secs() -> u64 {
    u64::try_from(
        arkret_wire::ProtocolTimeToleranceScenario::MlsKeyPackage
            .rule()
            .backdate_ms
            .expect("registered KeyPackage backdate")
            / 1000,
    )
    .expect("nonnegative KeyPackage backdate")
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
        if !self.endpoint.matches_actor(&self.actor_id) {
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
                    entry.endpoint_bundle_ref.as_str().as_bytes().to_vec(),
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
        let provider = PrivateProvider::default();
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
            .clone();
        Self::new_with_signer(
            actor_id,
            MlsEndpointIdentity::RealmDevice {
                realm_actor_id: principal,
                device_id,
            },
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
                key_id: arkret_wire::AgentKeyId::new(
                    verification_method
                        .as_str()
                        .split_once('#')
                        .ok_or_else(|| {
                            Error::Protocol("test Agent requires a runtime fragment".into())
                        })?
                        .1,
                )?,
                verification_method: verification_method.clone(),
                signing_key: bytes(signer.0.public())?,
                agent_key_scope_digest: Hash::new(arkret_canonical::sha256_digest(b"codec-only"))
                    .map_err(mls_error)?,
            },
            candidate_issued_at: at,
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
        entry.endpoint_bundle_ref = entry.bundle.content_ref()?;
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
        if !endpoint.matches_actor(&actor_id) {
            return Err(Error::Protocol(
                "MLS endpoint selector differs from complete ActorId".to_owned(),
            ));
        }
        let provider = PrivateProvider::default();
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
        let before = u64::try_from(Timestamp::now().as_second())
            .map_err(mls_error)?
            .saturating_sub(key_package_backdate_secs());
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
        let now = Timestamp::now();
        let mut end = now + jiff::SignedDuration::from_hours(7 * 24);
        if let Some(bundle) = self.endpoint_auth_bundle() {
            for cert in &bundle.bundle.capability_certificates {
                end = end.min(cert.expires_at);
            }
        }
        let issued = u64::try_from(now.as_second()).map_err(mls_error)?;
        let before = issued.saturating_sub(key_package_backdate_secs());
        let after = u64::try_from(end.as_second()).map_err(mls_error)?;
        if after <= issued {
            return Err(Error::Protocol("no remaining last-resort lifetime".into()));
        }
        let mut record = self.build_key_package_record(
            KeyPackage::builder()
                .mark_as_last_resort()
                .key_package_lifetime(openmls::prelude::Lifetime::init(before, after))
                .leaf_node_capabilities(capabilities),
        )?;
        record.expires_at = Timestamp::from_parts(end.as_second(), 0);
        Ok(record)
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
    provider: &PrivateProvider,
    record: &MlsKeyPackageRecord,
) -> Result<KeyPackage> {
    decode_key_package_at(provider, record, None)
}

#[cfg(test)]
mod write_transcript_tests;

mod key_packages;
mod snapshot;

mod package_validation;
pub use package_validation::*;
