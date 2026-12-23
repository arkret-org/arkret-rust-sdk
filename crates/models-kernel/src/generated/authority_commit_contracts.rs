// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/authority-commit-operations.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/decimal-integers.schema.json
// Input: schemas/endpoint-auth-bundle.schema.json
// Input: schemas/keypackage-operations.schema.json
// Input: schemas/realm-authority-bundle.schema.json
// Input: schemas/realm-authority-handoff.schema.json
// Input: schemas/realm-state-snapshot.schema.json
// Input: schemas/service-operation-dtos.schema.json
// Input: schemas/signer-key-operations.schema.json
// Input: schemas/stream-commit.schema.json
// Input: schemas/string-profiles.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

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
    pub accepted_at: Timestamp,
    #[serde(rename = "endpoint_bundle_id")]
    pub endpoint_bundle_id: arkret_wire::EndpointAuthBundleId,
}

/// Counterpart:
/// `authority-commit-operations.schema.json#/$defs/peer_stream_scan_response_body/oneOf/0`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerStreamScanResponseBody {
    pub committed_events: Vec<arkret_wire::CommittedEventView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub readable_floor: Option<arkret_wire::ReadableFloor>,
    pub truncated: bool,
    pub producer_signer_facts: Vec<HistoricalProducerSignerFact>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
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
    pub private_state: PrivateHandoffManifest,
}

/// Counterpart: `authority-commit-operations.schema.json#/$defs/committed_event_submission`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommittedEventSubmission {
    pub event_submission: EventAdmissionSubmission,
    pub source_commit: StreamCommit,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "genesis_event_id")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub genesis_event_ref: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub welcomes: Option<Vec<MlsWelcomeDelivery>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_signer_fact: Option<HistoricalProducerSignerFact>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub join_grant: Option<Box<arkret_wire::MlsJoinKeypackageGrant>>,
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
    pub accepted_at: Timestamp,
    pub device_id: arkret_wire::DeviceId,
    pub authorization_event_id: EventId,
    pub authorized_device_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub applet_admission: Option<arkret_wire::AppletAdmission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub ghost_binding: Option<arkret_wire::GhostBinding>,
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
    pub accepted_at: Timestamp,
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
    pub accepted_at: Timestamp,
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
    #[serde(rename = "event_id")]
    pub event_ref: EventId,
    pub actor_id: ActorId,
    pub verification_method: DidUrl,
    pub public_key_base64url: String,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    #[serde(rename = "endpoint_bundle_id")]
    pub endpoint_bundle_id: arkret_wire::EndpointAuthBundleId,
}

/// Counterpart: `authority-commit-operations.schema.json#/$defs/private_handoff_manifest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateHandoffManifest {
    pub realm_id: RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub final_stream_heads_digest: Hash,
    pub nonce: String,
    pub state_digest: Hash,
}
