//! MLS event payloads under governance-Station commit finality.

pub use arkret_models_crypto::MlsCommitPayload;
use arkret_models_crypto::{MlsGovernanceBindingPayload, MlsKeyPackageState};
pub use arkret_wire::MlsCommitSubmission;
use arkret_wire::{
    ActorId, Base64UrlString, BlobRef, DeviceId, DidCoreId, DidUrl, EndpointId, ErrorCode, EventId,
    EventKind, Hash, MlsGroupId, MlsWelcomeDelivery, NonEmptyString, ObjectRef, Result, ScopeRef,
    WireError,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Closed client-local carrier for the immutable pre-Genesis governance
/// proposal. This is not a wire endpoint body and deliberately has no partial
/// form: missing members fail decoding before MLS semantics run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsGenesisBindingProposalCarrier {
    event_kind: EventKind,
    proposal_kind: String,
    sender_actor_id: ActorId,
    target_scope: ScopeRef,
    proposed_group_genesis_binding: MlsGovernanceBindingPayload,
}

impl MlsGenesisBindingProposalCarrier {
    pub const PROPOSAL_KIND: &'static str = "group_genesis_binding";

    pub fn new(
        sender_actor_id: ActorId,
        target_scope: ScopeRef,
        proposed_group_genesis_binding: MlsGovernanceBindingPayload,
    ) -> Self {
        Self {
            event_kind: EventKind::MlsGenesis,
            proposal_kind: Self::PROPOSAL_KIND.to_owned(),
            sender_actor_id,
            target_scope,
            proposed_group_genesis_binding,
        }
    }

    /// Decode the closed formal carrier. Missing or unknown members are
    /// reported as `schema_violation`; no partial carrier is constructed.
    pub fn from_json_slice(encoded: &[u8]) -> Result<Self> {
        serde_json::from_slice(encoded).map_err(|error| WireError::ProtocolCode {
            code: ErrorCode::SchemaViolation,
            message: format!("MLS Genesis binding proposal violates its closed schema: {error}"),
        })
    }

    pub const fn event_kind(&self) -> &EventKind {
        &self.event_kind
    }

    pub fn proposal_kind(&self) -> &str {
        &self.proposal_kind
    }

    pub fn sender_actor_id(&self) -> &ActorId {
        &self.sender_actor_id
    }

    pub fn target_scope(&self) -> &ScopeRef {
        &self.target_scope
    }

    pub fn proposed_group_genesis_binding(&self) -> &MlsGovernanceBindingPayload {
        &self.proposed_group_genesis_binding
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum MlsCommitFailureStage {
    WelcomeDecrypt,
    TranscriptVerify,
    GovernanceBinding,
    GroupStateUpdate,
    KeypackageClaim,
    UnsupportedCipherSuite,
    StorageFailure,
    UnknownEpoch,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum MlsProposalType {
    Add,
    Update,
    Remove,
    Psk,
    Reinit,
    GroupContextExtensions,
    AppCustom,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MlsGenesisEpoch;

impl Serialize for MlsGenesisEpoch {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        arkret_canonical::serde_helpers::uint64_decimal::serialize(&0, serializer)
    }
}

impl<'de> Deserialize<'de> for MlsGenesisEpoch {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = arkret_canonical::serde_helpers::uint64_decimal::deserialize(deserializer)?;
        Self::try_from(value).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for MlsGenesisEpoch {
    fn to_schema(_: &mut salvo_oapi::Components) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        salvo_oapi::schema::Object::new()
            .schema_type(salvo_oapi::schema::BasicType::String)
            .enum_values(["0"])
            .into()
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ComposeSchema for MlsGenesisEpoch {
    fn compose(
        components: &mut salvo_oapi::Components,
        _: Vec<salvo_oapi::RefOr<salvo_oapi::schema::Schema>>,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        <Self as salvo_oapi::ToSchema>::to_schema(components)
    }
}

impl TryFrom<u64> for MlsGenesisEpoch {
    type Error = &'static str;

    fn try_from(value: u64) -> std::result::Result<Self, Self::Error> {
        (value == 0)
            .then_some(Self)
            .ok_or("MLS genesis epoch must be 0")
    }
}

impl From<MlsGenesisEpoch> for u64 {
    fn from(_: MlsGenesisEpoch) -> Self {
        0
    }
}

/// `ak.mls.genesis` payload. Group ordering starts when the containing Event is
/// accepted into the scope's independent Realm/Sidecar commit stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsGenesisPayload {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub encryption_backup_strategy: Option<arkret_wire::EncryptionBackupStrategy>,
    pub cipher_suite: NonEmptyString,
    pub group_info_ref: BlobRef,
    pub ratchet_tree_ref: BlobRef,
    pub creator_leaf_authority: MlsGenesisCreatorLeafAuthority,
    pub governance_binding: MlsGovernanceBindingPayload,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
}

impl MlsGenesisPayload {
    pub fn validate(&self) -> Result<()> {
        self.creator_leaf_authority.validate()?;
        self.governance_binding.validate()?;
        if (self.encryption_backup_strategy.is_some()
            && self.effective_scope().sidecar_id().is_none())
            || self.governance_binding.previous_epoch() != 0
            || self.governance_binding.next_epoch() != 0
            || self.governance_binding.base_group_state_ref().is_some()
        {
            return Err(WireError::Protocol(
                "MLS Genesis must use the epoch-zero governance binding".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn effective_scope(&self) -> &ScopeRef {
        self.governance_binding.effective_scope()
    }

    pub fn mls_group_id(&self) -> Result<MlsGroupId> {
        self.governance_binding.mls_group_id()
    }
}

/// Producer-signed binding of the sole epoch-0 RFC leaf to its historical
/// endpoint authorization. The Event signer and MLS leaf keys may differ.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsGenesisCreatorLeafAuthority {
    pub leaf_signature_key_base64url: Base64UrlString,
    pub endpoint: EndpointId,
    pub authorization_event_ref: EventId,
}

impl MlsGenesisCreatorLeafAuthority {
    pub fn validate(&self) -> Result<()> {
        let key = arkret_canonical::base64url::base64url_decode(
            self.leaf_signature_key_base64url.as_str(),
        )
        .map_err(|_| WireError::Protocol("MLS creator leaf key is not base64url".to_owned()))?;
        if key.len() != 32
            || arkret_canonical::base64url::base64url_encode(&key)
                != self.leaf_signature_key_base64url.as_str()
        {
            return Err(WireError::Protocol(
                "MLS creator leaf key must be canonical Ed25519 public key bytes".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsCommitFailedPayload {
    pub effective_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    pub commit_ref: EventId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome_ref: Option<EventId>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub epoch: u64,
    pub failure_stage: MlsCommitFailureStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub failed_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsEpochRange {
    pub first_epoch: u64,
    pub last_epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsKeypackagePayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keypackage_id: Option<NonEmptyString>,
    pub principal_id: DidCoreId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_verification_method: Option<DidUrl>,
    pub keypackage_ref: ObjectRef,
    pub keypackage_digest: Hash,
    pub cipher_suites: Vec<String>,
    pub state: MlsKeyPackageState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intended_scope: Option<ScopeRef>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsProposalPayload {
    pub mls_group_id: MlsGroupId,
    pub base_epoch: u64,
    pub proposal_type: MlsProposalType,
    pub proposal_bytes_b64: String,
    pub proposal_digest: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_actor_id: Option<ActorId>,
    pub governance_binding: MlsGovernanceBindingPayload,
}

// Keep the transport artifacts discoverable from the payload namespace.
pub type MlsWelcomeArtifact = MlsWelcomeDelivery;
pub type MlsWelcomeEndpoint = EndpointId;
