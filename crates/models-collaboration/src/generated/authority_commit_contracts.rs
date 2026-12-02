// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/authority-commit-operations.schema.json
// sha256=28931a539bdee61fae2179b0973566971f6bf68e174859d0479506382b58d28b
//
// Input: schemas/common-ids.schema.json
// sha256=dadc47194ca411baa38f3a7f44ae8115bec7cbcd98e68a2fffd389fdfc039713
//
// Input: schemas/keypackage-operations.schema.json
// sha256=c9d7f4b82d64a65d0f0d91cd9076c16a34773c1d9e6fc859fc376cc4bac2c5a7
//
// Input: schemas/account-operations.schema.json
// sha256=694f553340eeccd86deab4c0bb637d741e62e4babab325d516ffa30352ceb03d
//
// Bindings: tools/closed-model-bindings.json
// sha256=a81c3d05027e5b5a499bd1ff1b03c9a8e56f47f5e3654a2b67f878a15d98a8e8

/// Counterpart: `authority-commit-operations.schema.json#/$defs/mls_group_state_material`.
/// Raw public material of one forwarded MLS Genesis or Commit
/// (`authority-commit-operations.schema.json#/$defs/mls_group_state_material`).
/// The signed Event refs are the only digest carrier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsGroupStateMaterial {
    pub group_info_base64url: String,
    pub ratchet_tree_base64url: String,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/account_device_historical_signer_fact`.
/// Immutable authorization source, with no target Commit coordinate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeviceHistoricalSignerFact {
    pub event_id: EventId,
    #[serde(deserialize_with = "deserialize_signing_account_actor")]
    pub actor: ActorId,
    pub device_id: arkret_wire::DeviceId,
    pub verification_method: DidUrl,
    pub key: ResolvedSignerKey,
    #[serde(with = "arkret_wire::serde_helpers::canonical_timestamp")]
    pub accepted_at: DateTime<Utc>,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/historical_producer_signer_fact_entry`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalProducerSignerFactEntry {
    pub target: arkret_wire::CommittedEventRef,
    pub producer_signer_fact: HistoricalProducerSignerFact,
}

/// Counterpart: `authority-commit-operations.schema.json#/$defs/peer_stream_scan_response_body`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerStreamScanResponseBody {
    pub committed_events: Vec<arkret_wire::CommittedEventView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub readable_floor: Option<arkret_wire::ReadableFloor>,
    pub truncated: bool,
    pub producer_signer_facts: Vec<HistoricalProducerSignerFactEntry>,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/realm_authority_handoff_request_body`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityRealmAuthorityHandoffRequestBody {
    pub handoff: RealmAuthorityHandoff,
    pub final_stream_heads: Vec<CommitStreamHead>,
    pub snapshot: RealmStateSnapshot,
    pub authority_bundle: RealmAuthorityBundle,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub historical_signer_facts: Option<Vec<HistoricalProducerSignerFactEntry>>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pcr_private_state: Option<PcrPrivateHandoffManifest>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub management_private_state: Option<ManagementPrivateHandoffManifest>,
}

/// Counterpart: `authority-commit-operations.schema.json#/$defs/committed_event_submission`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommittedEventSubmission {
    pub event_submission: EventAdmissionSubmission,
    pub source_commit: RealmCommit,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub genesis_event_ref: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub welcomes: Option<Vec<MlsWelcomeDelivery>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub producer_signer_fact: Option<HistoricalProducerSignerFact>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub join_admission_receipt_digest: Option<Hash>,
}

/// Counterpart: `authority-commit-operations.schema.json#/$defs/pcr_private_handoff_manifest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PcrPrivateHandoffManifest {
    pub realm_id: RealmId,
    pub holder_account_id: arkret_wire::AccountId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub effective_stream_head: CommitStreamHead,
    pub nonce: String,
    pub state_digest: Hash,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/management_private_handoff_manifest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementPrivateHandoffManifest {
    pub realm_id: RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub final_stream_heads_digest: Hash,
    pub nonce: String,
    pub state_digest: Hash,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/realm_device_historical_signer_fact/properties/
/// kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmDeviceHistoricalSignerFactKind {
    #[serde(rename = "realm_device")]
    RealmDevice,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/realm_device_historical_signer_fact`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmDeviceHistoricalSignerFact {
    pub kind: RealmDeviceHistoricalSignerFactKind,
    pub event_id: EventId,
    pub actor_id: ActorId,
    pub verification_method: DidUrl,
    pub public_key_base64url: arkret_wire::Base64UrlString,
    #[serde(with = "arkret_wire::serde_helpers::canonical_timestamp")]
    pub accepted_at: DateTime<Utc>,
    pub device_id: arkret_wire::DeviceId,
    pub authorization_event_id: EventId,
    pub authorized_generation_ref: u64,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/realm_control_historical_signer_fact/properties/
/// kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmControlHistoricalSignerFactKind {
    #[serde(rename = "realm_control")]
    RealmControl,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/realm_control_historical_signer_fact`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmControlHistoricalSignerFact {
    pub kind: RealmControlHistoricalSignerFactKind,
    pub event_id: EventId,
    pub actor_id: ActorId,
    pub verification_method: DidUrl,
    pub public_key_base64url: arkret_wire::Base64UrlString,
    #[serde(with = "arkret_wire::serde_helpers::canonical_timestamp")]
    pub accepted_at: DateTime<Utc>,
    pub control_event_ref: arkret_wire::CommittedEventRef,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/realm_recovery_service_historical_signer_fact/
/// properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmRecoveryServiceHistoricalSignerFactKind {
    #[serde(rename = "realm_recovery_service")]
    RealmRecoveryService,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/realm_recovery_service_historical_signer_fact`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmRecoveryServiceHistoricalSignerFact {
    pub kind: RealmRecoveryServiceHistoricalSignerFactKind,
    pub event_id: EventId,
    pub actor_id: ActorId,
    pub target_actor_id: ActorId,
    pub verification_method: DidUrl,
    pub public_key_base64url: arkret_wire::Base64UrlString,
    #[serde(with = "arkret_wire::serde_helpers::canonical_timestamp")]
    pub accepted_at: DateTime<Utc>,
    pub applet_id: arkret_wire::AppletId,
    pub registration_epoch: Hash,
    pub registration_ref: arkret_wire::CommittedEventRef,
    pub manager_ref: arkret_wire::CommittedEventRef,
    pub recovery_ref: arkret_wire::CommittedEventRef,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/agent_runtime_historical_signer_fact/properties/
/// kind`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AgentRuntimeHistoricalSignerFactKind {
    #[serde(rename = "agent_runtime")]
    AgentRuntime,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/agent_runtime_historical_signer_fact`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeHistoricalSignerFact {
    pub kind: AgentRuntimeHistoricalSignerFactKind,
    pub event_ref: EventId,
    pub actor_id: ActorId,
    pub verification_method: DidUrl,
    pub public_key_base64url: String,
    pub authorization_event_ref: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub accepted_at: DateTime<Utc>,
}
