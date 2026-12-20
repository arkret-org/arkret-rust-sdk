// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/authority-commit-operations.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/content-encryption.schema.json
// Input: schemas/current-state.schema.json
// Input: schemas/decimal-integers.schema.json
// Input: schemas/event-envelope.schema.json
// Input: schemas/event-payload.schema.json
// Input: schemas/key-backup.schema.json
// Input: schemas/keypackage-operations.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `content-encryption.schema.json#/$defs/root_context`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRootContext {
    pub effective_scope: arkret_wire::ScopeRef,
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub epoch: u64,
    #[serde(rename = "group_state_event_id")]
    pub group_state_ref: arkret_wire::EventId,
    pub cipher_suite: String,
    #[serde(rename = "encryption_backup_policy")]
    pub encryption_backup_strategy: arkret_wire::EncryptionBackupStrategy,
    #[serde(rename = "backup_strategy_event_id")]
    pub backup_strategy_ref: arkret_wire::EventId,
}

/// Counterpart: `content-encryption.schema.json#/$defs/endpoint`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentEndpoint {
    pub actor_id: arkret_wire::ActorId,
    pub endpoint: arkret_wire::EndpointId,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: arkret_wire::EventId,
    pub signature_key_base64url: String,
}

/// Counterpart: `content-encryption.schema.json#/$defs/content_context/properties/purpose`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentPurpose {
    #[serde(rename = "event_body")]
    EventBody,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/content_context/properties/encryption_algorithm`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentEncryptionAlgorithm {
    #[serde(rename = "aes128_gcm")]
    Aes128Gcm,
}

/// Counterpart: `content-encryption.schema.json#/$defs/content_context`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentKdfContext {
    pub root_ref: arkret_wire::Hash,
    pub purpose: ContentPurpose,
    #[serde(rename = "encryption_profile")]
    pub encryption_scheme: arkret_wire::EncryptedPayloadScheme,
    pub encryption_algorithm: ContentEncryptionAlgorithm,
    pub producer: ContentEndpoint,
    pub content_key_salt: String,
}

/// Counterpart: `content-encryption.schema.json#/$defs/content_epoch_root/properties/item_kind`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentRootItemKind {
    #[serde(rename = "content_epoch_root")]
    ContentEpochRoot,
}

/// Counterpart: `content-encryption.schema.json#/$defs/content_epoch_root`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRootBackupEntry {
    pub item_kind: ContentRootItemKind,
    #[serde(deserialize_with = "arkret_wire::deserialize_secret_storage_identifier")]
    pub secret_id: String,
    pub root_context: ContentRootContext,
    pub root_ref: arkret_wire::Hash,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub root_base64url: ContentRootSecret,
}

/// Counterpart: `content-encryption.schema.json#/$defs/key_selector`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum HistoryKeySelector {
    #[serde(rename = "content_key")]
    ContentKey {
        #[serde(rename = "source_event_id")]
        source_event_ref: arkret_wire::EventId,
        content_path: String,
    },
    #[serde(rename = "epoch_root")]
    EpochRoot {
        root_context: ContentRootContext,
        root_ref: arkret_wire::Hash,
        closed_epoch_cut: arkret_wire::CommittedEventRef,
    },
}

/// Counterpart: `content-encryption.schema.json#/$defs/current_list_title`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentListTitle {
    pub space_id: arkret_wire::SpaceId,
    pub board_space_id: arkret_wire::SpaceId,
    pub revision: arkret_wire::CurrentRevision,
    pub metadata_digest: arkret_wire::Hash,
    pub title: String,
}

/// Counterpart: `content-encryption.schema.json#/$defs/history_grant/properties/entries/items`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryGrantEntry {
    pub selector: HistoryKeySelector,
    pub sealed_key_base64url: String,
}

/// Counterpart: `content-encryption.schema.json#/$defs/history_grant`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryGrant {
    pub recipient: ContentEndpoint,
    pub recipient_hpke_key_base64url: String,
    #[serde(rename = "recipient_key_event_id")]
    pub recipient_key_event_ref: arkret_wire::EventId,
    pub history_cut: arkret_wire::CommittedEventRef,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    pub entries: Vec<HistoryGrantEntry>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub sealed_list_titles_base64url: Option<String>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_binding`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryBinding {
    pub replacement: ContentEndpoint,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: arkret_wire::EventId,
    #[serde(rename = "base_group_state_event_id")]
    pub base_group_state_ref: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub expected_epoch: u64,
    pub inventory_digest: arkret_wire::Hash,
}

/// Counterpart: `content-encryption.schema.json#/$defs/history_recovery/properties/state`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentRecoveryState {
    #[serde(rename = "pending")]
    Pending,
    #[serde(rename = "ready")]
    Ready,
}

/// Counterpart: `content-encryption.schema.json#/$defs/history_recovery`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryCheckpoint {
    pub state: ContentRecoveryState,
    pub pcr_cut: arkret_wire::CommittedEventRef,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub restored_event_count: u64,
    pub inventory_blob_ref: arkret_wire::BlobRef,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cleanup_blob_ref: Option<arkret_wire::BlobRef>,
    pub replacement: ContentEndpoint,
}

/// Counterpart: `content-encryption.schema.json#/$defs/protection`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentProtection {
    pub root_refs: Vec<arkret_wire::Hash>,
    pub blob_refs: Vec<arkret_wire::BlobRef>,
    #[serde(rename = "backup_ids")]
    pub backup_refs: Vec<arkret_wire::BackupId>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_preparation/properties/state`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentRecoveryPreparationState {
    #[serde(rename = "pending")]
    Pending,
    #[serde(rename = "prepared")]
    Prepared,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_preparation`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryPreparation {
    pub state: ContentRecoveryPreparationState,
    pub replacement: ContentEndpoint,
    pub pcr_cut: arkret_wire::CommittedEventRef,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub inventory_blob_ref: Option<arkret_wire::BlobRef>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/history_request`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryRequest {
    pub recipient: ContentEndpoint,
    pub recipient_hpke_key_base64url: String,
    pub history_cut: arkret_wire::CommittedEventRef,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_list_space_ids: Option<Vec<arkret_wire::SpaceId>>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/history_backup_access`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentHistoryBackupAccess {
    pub source: arkret_wire::CommittedEventRef,
    pub root_refs: Vec<arkret_wire::Hash>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_inventory_entry`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryInventoryEntry {
    pub effective_scope: arkret_wire::ScopeRef,
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: arkret_wire::EventId,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_inventory`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryInventory {
    pub actor_id: arkret_wire::ActorId,
    pub replacement: ContentEndpoint,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: arkret_wire::EventId,
    pub pcr_cut: arkret_wire::CommittedEventRef,
    pub entries: Vec<ContentRecoveryInventoryEntry>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/scope_retirement_proof`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", deny_unknown_fields)]
pub enum ContentScopeRetirementProof {
    #[serde(rename = "removed")]
    Removed {
        replacement: ContentEndpoint,
        inventory_digest: arkret_wire::Hash,
        inventory_entry_digest: arkret_wire::Hash,
        request_digest: arkret_wire::Hash,
        effective_scope: arkret_wire::ScopeRef,
        #[serde(rename = "genesis_event_id")]
        genesis_event_ref: arkret_wire::EventId,
        governance_station_id: arkret_wire::DidCoreId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        governance_generation: u64,
        scope_cut: arkret_wire::CommittedEventRef,
        #[serde(rename = "group_state_event_id")]
        group_state_ref: arkret_wire::EventId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        epoch: u64,
        nonce_base64url: String,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        attested_at: arkret_canonical::Timestamp,
        verification_method: arkret_wire::DidUrl,
        remaining_old_leaf_count: u32,
        signature: crate::artifacts_keys::KeyOperationSignature,
    },
    #[serde(rename = "terminated")]
    Terminated {
        replacement: ContentEndpoint,
        inventory_digest: arkret_wire::Hash,
        inventory_entry_digest: arkret_wire::Hash,
        request_digest: arkret_wire::Hash,
        effective_scope: arkret_wire::ScopeRef,
        #[serde(rename = "genesis_event_id")]
        genesis_event_ref: arkret_wire::EventId,
        governance_station_id: arkret_wire::DidCoreId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        governance_generation: u64,
        scope_cut: arkret_wire::CommittedEventRef,
        #[serde(rename = "group_state_event_id")]
        group_state_ref: arkret_wire::EventId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        epoch: u64,
        nonce_base64url: String,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        attested_at: arkret_canonical::Timestamp,
        verification_method: arkret_wire::DidUrl,
        terminal_source_digest: arkret_wire::Hash,
        signature: crate::artifacts_keys::KeyOperationSignature,
    },
}

/// Counterpart: `content-encryption.schema.json#/$defs/cleanup_inventory`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentCleanupInventory {
    pub inventory_digest: arkret_wire::Hash,
    pub scope_cleanups: Vec<ContentScopeCleanup>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_source_attestation`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoverySourceAttestation {
    #[serde(rename = "event_id")]
    pub event_ref: arkret_wire::EventId,
    pub replacement: ContentEndpoint,
    pub effective_scope: arkret_wire::ScopeRef,
    #[serde(rename = "base_group_state_event_id")]
    pub base_group_state_ref: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub previous_epoch: u64,
    pub inventory_digest: arkret_wire::Hash,
    pub verification_method: arkret_wire::DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    pub signature: crate::artifacts_keys::KeyOperationSignature,
}

/// Counterpart: `content-encryption.schema.json#/$defs/backup_source_attestation`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentBackupSourceAttestation {
    #[serde(rename = "event_id")]
    pub event_ref: arkret_wire::EventId,
    pub producer_verification_method: arkret_wire::DidUrl,
    pub producer_signature: String,
    pub producer: ContentEndpoint,
    pub effective_scope: arkret_wire::ScopeRef,
    pub destination_service_id: arkret_wire::DidCoreId,
    pub protections_digest: arkret_wire::Hash,
    pub verification_method: arkret_wire::DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    pub signature: crate::artifacts_keys::KeyOperationSignature,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryScopeCleanupRequestBody {
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: arkret_wire::EventId,
    pub inventory_digest: arkret_wire::Hash,
    pub effective_scope: arkret_wire::ScopeRef,
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: arkret_wire::EventId,
    pub nonce_base64url: String,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_authorization/properties/
/// superseded_endpoints/items`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentSupersededEndpoint {
    pub endpoint: arkret_wire::EndpointId,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: arkret_wire::EventId,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_authorization`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryScopeCleanupAuthorization {
    pub replacement: ContentEndpoint,
    pub inventory_digest: arkret_wire::Hash,
    pub inventory_entry: ContentRecoveryInventoryEntry,
    pub destination_service_id: arkret_wire::DidCoreId,
    #[serde(rename = "predecessor_authorization_event_ids")]
    pub predecessor_authorization_event_refs: Vec<arkret_wire::EventId>,
    pub superseded_endpoints: Vec<ContentSupersededEndpoint>,
    pub nonce_base64url: String,
    pub delivery_challenge_base64url: String,
    pub verification_method: arkret_wire::DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    pub signature: crate::artifacts_keys::KeyOperationSignature,
}

/// Counterpart: `content-encryption.schema.json#/$defs/scope_cleanup/oneOf/1`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRetiredScopeCleanup {
    pub retirement_proof: ContentScopeRetirementProof,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_response_body/oneOf/0/properties/
/// state`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentScopeCleanupPendingState {
    #[serde(rename = "pending")]
    Pending,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_response_body/oneOf/0`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryScopeCleanupPending {
    pub state: ContentScopeCleanupPendingState,
}

/// Counterpart: `content-encryption.schema.json#/$defs/scope_retirement_delivery_attestation`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentScopeRetirementDeliveryAttestation {
    pub request_digest: arkret_wire::Hash,
    pub authorization_digest: arkret_wire::Hash,
    pub proof_digest: arkret_wire::Hash,
    pub recipient_service_id: arkret_wire::DidCoreId,
    pub governance_station_id: arkret_wire::DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub governance_generation: u64,
    pub nonce_base64url: String,
    pub delivery_challenge_base64url: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    pub verification_method: arkret_wire::DidUrl,
    pub signature: crate::artifacts_keys::KeyOperationSignature,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_response_body/oneOf/1`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryScopeCleanupRetired {
    pub cleanup: ContentRetiredScopeCleanup,
    pub delivery_attestation: ContentScopeRetirementDeliveryAttestation,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
#[serde(untagged)]
pub enum ContentRecoveryScopeCleanupResponseBody {
    Pending(ContentRecoveryScopeCleanupPending),
    Retired(ContentRecoveryScopeCleanupRetired),
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_delivery/oneOf/1`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryScopeCleanupSelfRetired {
    pub cleanup: ContentRetiredScopeCleanup,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_delivery`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
#[serde(untagged)]
pub enum ContentRecoveryScopeCleanupSelfDelivery {
    Pending(crate::content_history::ContentRecoveryScopeCleanupPending),
    Retired(ContentRecoveryScopeCleanupSelfRetired),
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body/properties/
/// attestor_signing_key`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentScopeRetirementSigningKey {
    pub proof_digest: arkret_wire::Hash,
    pub verification_method: arkret_wire::DidUrl,
    pub public_key_base64url: arkret_wire::Base64UrlString,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryScopeCleanupSelfResponseBody {
    pub delivery: ContentRecoveryScopeCleanupSelfDelivery,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestor_signing_key: Option<ContentScopeRetirementSigningKey>,
}
