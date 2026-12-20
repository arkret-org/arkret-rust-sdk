//! Realm lifecycle, policy, and organization event payloads.

use arkret_canonical::serde_helpers::deserialize_non_null_optional;
use arkret_models_identity::primary_handle::HandleIssuerPolicyEntry;
use arkret_wire::{ActorId, DidCoreId, DomainSeparationId};

use crate::events_payloads::join_policy::JoinPolicyPayload;
use crate::governance::agent_participation::AgentParticipationPolicy;
use crate::internal_prelude::*;
use crate::objects::media_types::MediaBackendKind;

/// `ak.realm.governance_station.change` payload. The accepted change Event is
/// committed in the Realm stream before the dual-signed authority handoff is
/// usable by any other stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmGovernanceStationChangePayload {
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub expected_governance_generation: u64,
    pub expected_realm_stream_commit_id: StreamCommitId,
    pub new_governance_station_id: DidCoreId,
}

pub use arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferPatch;

impl RealmOwnerTransferPayload {
    /// The successor signs before the enclosing Event and its ID exist.
    pub fn acceptance_intent(
        &self,
        scope_ref: &ScopeRef,
        actor_id: &ActorId,
    ) -> Result<arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptanceIntent>
    {
        use arkret_models_crypto::realm_owner_transfer::{
            RealmOwnerTransferAcceptanceIntent, RealmOwnerTransferUnsignedPayload,
        };
        let intent = RealmOwnerTransferAcceptanceIntent {
            scope_ref: scope_ref.clone(),
            actor_id: actor_id.clone(),
            payload_without_successor_acceptance: RealmOwnerTransferUnsignedPayload {
                expected_state_digest: self.expected_state_digest.clone(),
                patch: self.patch.clone(),
            },
        };
        intent.validate()?;
        Ok(intent)
    }

    pub fn successor_controller_epoch(current: u64) -> Result<u64> {
        const JSON_SAFE_INTEGER_MAX: u64 = 9_007_199_254_740_991;
        current
            .checked_add(1)
            .filter(|successor| *successor <= JSON_SAFE_INTEGER_MAX)
            .ok_or_else(|| WireError::Protocol("Realm controller_epoch is exhausted".to_owned()))
    }
}

impl RealmAuthorityResetPayload {
    pub fn successor_authority_generation(current: u64) -> Result<u64> {
        current.checked_add(1).ok_or_else(|| {
            WireError::Protocol("Realm authority_generation is exhausted".to_owned())
        })
    }
}

/// `account_deactivation.member_action` of [`RealmPolicyBundlePayload`].
///
/// An absent component defaults to `leave_all`. Unknown values are invalid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountDeactivationMemberAction {
    RetainMembership,
    #[default]
    LeaveAll,
}

/// `account_deactivation` component of [`RealmPolicyBundlePayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAccountDeactivationPolicy {
    pub member_action: AccountDeactivationMemberAction,
}

/// `preauth` component of [`RealmPolicyBundlePayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmPreauthPolicy {
    /// When true, every invite into this Realm MUST pass the holder consent
    /// admission gate in `identity/consent-model.md` §6.1 before the invite
    /// Event is submitted. It MUST NOT be read as permission for a
    /// cross-Realm authority-commit condition.
    pub consent_required: bool,
}

/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/realm_policy_bundle_payload`.
///
/// Payload of `ak.realm.policy_bundle`: the payload **is** this flat closed
/// object, not a `state_payload` wrapper. Every revision restates the complete
/// enabled component set. The governance Station commits each replacement as
/// one Realm-stream Event and projections use the latest committed revision.
///
/// The closed property set is exactly the Realm policy components that have
/// **no** independent facet Event kind. Components that own their own kind and
/// cell (`ak.realm.join_rule`, `ak.realm.history_access`,
/// `ak.scope.read_receipt_policy`, `ak.realm.media_service`, …) are written by
/// those events and reach the accepted policy projection through their own
/// current state; echoing them here would create a second, drifting
/// truth.
///
/// `policy_revision` is strictly monotonic: the governance Station rejects a
/// rollback or a gap, so a later revision always supersedes an earlier one even
/// when the restated component set repeats a value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
// Field declaration order is byte-for-byte the `properties` order of
// `event-payload.schema.json#/$defs/realm_policy_bundle_payload`.
pub struct RealmPolicyBundlePayload {
    pub policy_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub federation_policy: Option<FederationPolicy>,
    /// Whether a media service listed in `plaintext_visible_services` may
    /// decrypt call media. Absent means `false`. One of three conditions that
    /// MUST all hold (`crypto-media/media-service-binding.md` §8.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub media_service_decryption_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub join_policy: Option<JoinPolicyPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub handle_issuer_policies: Option<Vec<HandleIssuerPolicyEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub agent_participation: Option<AgentParticipationPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub account_deactivation: Option<RealmAccountDeactivationPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_authority_lifetime_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub preauth: Option<RealmPreauthPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub invite_link_limits: Option<crate::governance::realm_invite_link::RealmInviteLinkLimits>,
}

impl RealmPolicyBundlePayload {
    /// A bundle revision carrying one component set.
    ///
    /// Every component starts absent, and absent means **disabled**: the cell
    /// is sequenced state, so a revision restates the complete enabled set and
    /// anything not written here is cleared. Authors building the next revision
    /// start from the currently accepted bundle
    /// ([`Self::restate`]) rather than from this constructor.
    pub fn new(policy_revision: u64) -> Self {
        Self {
            policy_revision,
            max_authority_lifetime_ms: None,
            federation_policy: None,
            media_service_decryption_allowed: None,
            join_policy: None,
            handle_issuer_policies: None,
            agent_participation: None,
            account_deactivation: None,
            preauth: None,
            invite_link_limits: None,
        }
    }

    /// The next revision of an accepted bundle, carrying every component
    /// forward.
    ///
    /// This is the only safe way to author a follow-up revision. Because
    /// `ak.component.realm.policy_bundle.v1` is sequenced state, a revision
    /// that writes only the components it means to change **clears** the rest.
    pub fn restate(&self, policy_revision: u64) -> Self {
        Self {
            policy_revision,
            ..self.clone()
        }
    }

    pub fn media_service_decryption_allowed(&self) -> bool {
        self.media_service_decryption_allowed.unwrap_or(false)
    }

    /// `minProperties: 2` — a revision that enables nothing is a
    /// `schema_violation`, because restating "the complete enabled component
    /// set" as the empty set would silently disable every component.
    pub fn validate(&self) -> Result<()> {
        if self.policy_revision == 0 {
            return Err(WireError::Protocol(
                "realm_policy_bundle_payload.policy_revision must be >= 1 (schema_violation)"
                    .to_owned(),
            ));
        }
        if self.declared_component_count() == 0 {
            return Err(WireError::Protocol(
                "realm_policy_bundle_payload must declare at least one component beside \
                 policy_revision (schema_violation)"
                    .to_owned(),
            ));
        }
        if let Some(limits) = &self.invite_link_limits {
            limits.validate()?;
        }
        Ok(())
    }

    /// Components declared beside `policy_revision`.
    ///
    /// Derived from the serialized object rather than from a hand-maintained
    /// chain of `is_none()` tests: a new component added to the struct is
    /// counted automatically, so `minProperties` cannot go stale the way it
    /// did when the payload carried five of the fifteen components.
    fn declared_component_count(&self) -> usize {
        serde_json::to_value(self)
            .ok()
            .and_then(|value| value.as_object().map(|object| object.len()))
            .map_or(0, |len| len.saturating_sub(1))
    }

    pub fn to_value(&self) -> Result<Value> {
        self.validate()?;
        serde_json::to_value(self).map_err(|err| {
            WireError::Protocol(format!("realm policy bundle payload serialize: {err}"))
        })
    }
}

impl BirthAnchorAssertion {
    fn validate_shape(&self) -> Result<()> {
        if self.signature_algorithm != "Ed25519"
            || self.requested_scope_digest.digest_suite()? != arkret_canonical::DigestSuite::Sha256
            || !arkret_canonical::base64url_decode(self.signature.as_str()).is_ok_and(|sig| {
                sig.len() == 64
                    && arkret_canonical::base64url_encode(sig) == self.signature.as_str()
            })
        {
            return Err(WireError::Protocol(
                "invalid Ed25519 Agent birth anchor".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for BirthAnchorAssertion {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate_shape().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}
impl<'de> Deserialize<'de> for BirthAnchorAssertion {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        value.validate_shape().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

impl Serialize for RealmCreatePayload {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate_birth_carrier()
            .map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}
impl<'de> Deserialize<'de> for RealmCreatePayload {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        value
            .validate_birth_carrier()
            .map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

impl RealmCreatePayload {
    fn validate_birth_carrier(&self) -> Result<()> {
        if (self.object.purpose == RealmPurpose::AgentControl)
            != self.birth_anchor_assertion.is_some()
        {
            return Err(WireError::Protocol(
                "only Agent PCR genesis requires a birth anchor".into(),
            ));
        }
        Ok(())
    }

    pub fn new(object: RealmGenesis) -> Self {
        Self {
            object,
            birth_anchor_assertion: None,
        }
    }

    pub fn to_value(&self) -> Result<Value> {
        self.object.validate()?;
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("realm create payload serialize: {err}")))
    }
}

/// Closed Realm identity branch selected by the genesis payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmPurpose {
    Collaboration,
    DirectConversation,
    PrincipalControl,
    AgentControl,
    Sidecar,
}

impl RealmPurpose {
    /// Only these purposes use the ordinary member bootstrap and history path.
    pub fn is_member_realm(self) -> bool {
        matches!(self, Self::Collaboration | Self::DirectConversation)
    }

    /// The v1 Call purpose allowlist. Supply the accepted Realm purpose;
    /// this predicate does not confer membership, device or media authority.
    pub fn allows_call(self) -> bool {
        matches!(self, Self::Collaboration | Self::DirectConversation)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FoundingDeviceKeyAlgorithm {
    Ed25519,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FoundingDeviceKeyPurpose {
    EventSigningAndMlsIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FoundingDeviceHpkeKeyAlgorithm {
    X25519,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// The descriptor carries the keys themselves, never their digests.
///
/// Review 2026-09-02-1955 deleted `device_key_digest` and `hpke_key_digest`:
/// both are pure functions of members that stay on the wire, so a second copy
/// could only ever disagree with the key it claims to commit to. The receipt
/// side (`pcr_genesis_scope`) still carries them because it carries no raw key;
/// it recomputes them from this descriptor with [`Self::device_key_digest`] and
/// [`Self::hpke_key_digest`].
pub struct FoundingDeviceDescriptor {
    pub descriptor_version: u8,
    pub device_id: DeviceId,
    pub device_public_key_did: DidKey,
    pub device_key_algorithm: FoundingDeviceKeyAlgorithm,
    pub device_key_purpose: FoundingDeviceKeyPurpose,
    pub hpke_key: NonEmptyString,
    pub hpke_key_algorithm: FoundingDeviceHpkeKeyAlgorithm,
    pub algorithms: Vec<NonEmptyString>,
    pub founding_authorize_payload_digest: Hash,
}

impl FoundingDeviceDescriptor {
    /// `SHA-256(UTF-8(canonical multikey))` over the bare `z6Mk…` string.
    ///
    /// Fixed at SHA-256 by the receipt schema, never the Realm digest suite.
    pub fn device_key_digest(&self) -> Result<Hash> {
        let multikey = self
            .device_public_key_did
            .as_str()
            .strip_prefix("did:key:")
            .ok_or_else(|| {
                WireError::Protocol(
                    "founding device_public_key_did is not a did:key URI".to_owned(),
                )
            })?;
        Hash::new(canonical::sha256_digest(multikey.as_bytes())).map_err(Into::into)
    }

    /// `SHA-256(UTF-8(canonical multikey))` over `hpke_key` exactly as carried.
    pub fn hpke_key_digest(&self) -> Result<Hash> {
        Hash::new(canonical::sha256_digest(self.hpke_key.as_bytes())).map_err(Into::into)
    }

    pub fn validate(&self) -> Result<()> {
        let valid_hpke = self
            .hpke_key
            .as_str()
            .strip_prefix("z6LS")
            .is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix.bytes().all(|byte| {
                        matches!(byte,
                b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z')
                    })
            });
        if !valid_hpke
            || self.descriptor_version != 1
            || !self.device_public_key_did.as_str().starts_with("did:key:z")
            || self.algorithms.is_empty()
            || self
                .algorithms
                .windows(2)
                .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
        {
            return Err(WireError::Protocol(
                "schema_violation: invalid founding device descriptor".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Minimal immutable identity and authority root carried by `ak.realm.create`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmGenesis {
    pub schema: String,
    pub purpose: RealmPurpose,
    pub genesis_salt: GenesisSalt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub founding_device_descriptor: Option<FoundingDeviceDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub initial_resolution: Option<arkret_models_identity::ResolutionCommitment>,
    pub trust_domain: TrustDomainId,
    pub security_class: SecurityClass,
    pub governance_station_id: DidCoreId,
    pub initial_join_rule: JoinRule,
    pub initial_history_access: HistoryAccess,
    #[serde(rename = "initial_encryption_backup_policy")]
    pub initial_encryption_backup_strategy: EncryptionBackupStrategy,
    pub initial_discoverability: Discoverability,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_optional"
    )]
    pub source_realm_id: Option<RealmId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_optional"
    )]
    pub encryption_mode: Option<crate::sidecar_types::SidecarEncryptionMode>,
}

impl RealmGenesis {
    /// Build the immutable object. Source qualification, protection floor and owner
    /// authentication are checked by the home Station in the ensure transaction.
    pub fn sidecar(
        genesis_salt: GenesisSalt,
        trust_domain: TrustDomainId,
        security_class: SecurityClass,
        owner: &AccountId,
        source_realm_id: RealmId,
        mode: crate::sidecar_types::SidecarEncryptionMode,
    ) -> Result<Self> {
        let value = Self {
            schema: SchemaId::REALM_GENESIS_V1.to_owned(),
            purpose: RealmPurpose::Sidecar,
            genesis_salt,
            founding_device_descriptor: None,
            initial_resolution: None,
            trust_domain,
            security_class,
            governance_station_id: owner.station_id.clone(),
            initial_join_rule: JoinRule::Closed,
            initial_history_access: HistoryAccess::SinceJoin,
            initial_encryption_backup_strategy: EncryptionBackupStrategy::EpochContentRoots,
            initial_discoverability: Discoverability::InviteOnly,
            source_realm_id: Some(source_realm_id),
            encryption_mode: Some(mode),
        };
        value.validate()?;
        Ok(value)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        purpose: RealmPurpose,
        genesis_salt: GenesisSalt,
        trust_domain: TrustDomainId,
        security_class: SecurityClass,
        governance_station_id: DidCoreId,
        initial_join_rule: JoinRule,
        initial_history_access: HistoryAccess,
        initial_discoverability: Discoverability,
        founding_device_descriptor: Option<FoundingDeviceDescriptor>,
        initial_resolution: Option<arkret_models_identity::ResolutionCommitment>,
    ) -> Result<Self> {
        let value = Self {
            schema: SchemaId::REALM_GENESIS_V1.to_owned(),
            purpose,
            genesis_salt,
            founding_device_descriptor,
            initial_resolution,
            trust_domain,
            security_class,
            governance_station_id,
            initial_join_rule,
            initial_history_access,
            initial_encryption_backup_strategy: EncryptionBackupStrategy::EpochContentRoots,
            initial_discoverability,
            source_realm_id: None,
            encryption_mode: None,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<()> {
        let private = self.purpose == RealmPurpose::Sidecar;
        if private != self.source_realm_id.is_some()
            || private != self.encryption_mode.is_some()
            || (private
                && (self.initial_join_rule != JoinRule::Closed
                    || self.initial_history_access != HistoryAccess::SinceJoin
                    || self.initial_discoverability != Discoverability::InviteOnly))
        {
            return Err(WireError::Protocol(
                "schema_violation: invalid Sidecar genesis policy".into(),
            ));
        }
        let identity_control = matches!(
            self.purpose,
            RealmPurpose::PrincipalControl | RealmPurpose::AgentControl
        );
        if self.schema != SchemaId::REALM_GENESIS_V1
            || identity_control != self.initial_resolution.is_some()
            || (self.purpose != RealmPurpose::PrincipalControl
                && self.founding_device_descriptor.is_some())
        {
            return Err(WireError::Protocol(
                "schema_violation: invalid Realm genesis identity branch".to_owned(),
            ));
        }
        if let Some(descriptor) = &self.founding_device_descriptor {
            descriptor.validate()?;
        }
        if let Some(resolution) = &self.initial_resolution
            && (resolution.method_history_head.is_empty()
                || resolution.version_id.is_empty()
                || project_did_to_core_id(&resolution.did).is_err())
        {
            return Err(WireError::Protocol(
                "schema_violation: invalid initial identity resolution".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Shared discriminator used by the payload and its typed-current selector.
pub use arkret_wire::RealmOrganizationRelationship;

#[cfg(test)]
mod media_service_tests;

include!("generated/realm_contracts.rs");

pub use arkret_wire::RealmGhostId;

mod profile;
pub use profile::*;
