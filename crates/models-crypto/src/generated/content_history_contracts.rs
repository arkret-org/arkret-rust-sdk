// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/content-encryption.schema.json
// sha256=057eb16d3ec5f319b4dcf86b2112d11ea5b9527195ba1f47722fce78022da6d2
//
// Input: schemas/event-payload.schema.json
// sha256=d1232103456208ca3b21c58cbd7e511b93e3f0f51fd5ae66ee941f0aab9863fe
//
// Input: schemas/common-ids.schema.json
// sha256=ae6baf950ed498eca1dd09dead1981d034269b2a6621d17e38826870ecf86bc3
//
// Input: schemas/decimal-integers.schema.json
// sha256=7ea09c46f777e010c72a1fd069b7fbefc7d66924e7b3ad5a5961ce9914858987
//
// Input: schemas/mls-welcome-delivery.schema.json
// sha256=734acbd160b1f7cf05a971cfc53a81a83990704c8e3d144c8fd7796767b57394
//
// Input: schemas/authority-commit-operations.schema.json
// sha256=647a8276cba95209386429d58b5b50eb8865b827ff58a48e692d11d880aeb534
//
// Input: schemas/event-envelope.schema.json
// sha256=47ce51f19df56afbaa916b3009d81c8eb2d12e537d363431e99f39615c7716d9
//
// Input: schemas/current-state.schema.json
// sha256=7d52399bc70b7a30f255333d895459b102ff31177e44aa3bf50fd677d2e8676f
//
// Input: schemas/time.schema.json
// sha256=7d4e6b177c7028caef664ddbb893c09cef4ffab791f19fbff1d7d710a2104a61
//
// Input: schemas/key-backup.schema.json
// sha256=d430800f265129f58204788431b7db26ce08f2583fc434534d48037d7a5f4db2
//
// Input: schemas/keypackage-operations.schema.json
// sha256=58680d0e90e3a60459703ee9ab31c27a9537f3aa32792f68100b2cede3eb1f4c
//
// Bindings: tools/closed-model-bindings.json
// sha256=9eaea0878b0b9830c9388a40c86886d508a2dcec27b5d8620fdf8f48f7200333

/// Counterpart: `content-encryption.schema.json#/$defs/root_context`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRootContext {
    pub effective_scope: arkret_wire::ScopeRef,
    pub genesis_event_ref: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub epoch: u64,
    pub group_state_ref: arkret_wire::EventId,
    pub cipher_suite: String,
    pub encryption_backup_strategy: arkret_wire::EncryptionBackupStrategy,
    pub backup_strategy_ref: arkret_wire::EventId,
}

/// Counterpart: `content-encryption.schema.json#/$defs/endpoint`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentEndpoint {
    pub actor_id: arkret_wire::ActorId,
    pub endpoint: arkret_wire::MlsWelcomeRecipientEndpoint,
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
pub struct ContentContext {
    pub root_context: ContentRootContext,
    pub root_ref: arkret_wire::Hash,
    pub purpose: ContentPurpose,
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

/// Counterpart: `content-encryption.schema.json#/$defs/coverage_entry`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentCoverageEntry {
    pub source: arkret_wire::CommittedEventRef,
    pub root_refs: Vec<arkret_wire::Hash>,
    pub blob_refs: Vec<arkret_wire::BlobRef>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/coverage`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentCoveragePage {
    pub effective_scope: arkret_wire::ScopeRef,
    pub genesis_event_ref: arkret_wire::EventId,
    pub cut: arkret_wire::CommittedEventRef,
    pub entries: Vec<ContentCoverageEntry>,
    pub backup_refs: Vec<arkret_wire::BackupId>,
    #[serde(deserialize_with = "crate::content_history::required_nullable")]
    pub previous_page_digest: Option<arkret_wire::Hash>,
    pub page_digest: arkret_wire::Hash,
}

/// Counterpart: `content-encryption.schema.json#/$defs/key_selector`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum HistoryKeySelector {
    #[serde(rename = "content_key")]
    ContentKey {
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
    pub recipient_key_event_ref: arkret_wire::EventId,
    pub history_cut: arkret_wire::CommittedEventRef,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: chrono::DateTime<chrono::Utc>,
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
    pub authorization_event_ref: arkret_wire::EventId,
    pub base_group_state_ref: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub expected_epoch: u64,
    pub inventory_digest: arkret_wire::Hash,
}

/// Counterpart: `content-encryption.schema.json#/$defs/custody`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentHistoryCustody {
    pub custodian_actor_id: arkret_wire::ActorId,
    pub recovery_policy_ref: crate::RecoveryPolicyRef,
    pub recipient_key_ref: arkret_wire::DidUrl,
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
    pub coverage_head_digest: arkret_wire::Hash,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub restored_event_count: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cleanup_inventory_digest: Option<arkret_wire::Hash>,
    pub cleanup_completed: bool,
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub agent_delivery: Option<AgentRecoveryDelivery>,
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
    pub expires_at: chrono::DateTime<chrono::Utc>,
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

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_inventory_entry/properties/old_leaves/items`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryOldLeaf {
    pub leaf_index: u32,
    pub endpoint: ContentEndpoint,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_inventory_entry`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryInventoryEntry {
    pub effective_scope: arkret_wire::ScopeRef,
    pub genesis_event_ref: arkret_wire::EventId,
    pub base_group_state_ref: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub epoch: u64,
    pub old_leaves: Vec<ContentRecoveryOldLeaf>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_inventory`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryInventory {
    pub actor_id: arkret_wire::ActorId,
    pub replacement: ContentEndpoint,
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
        genesis_event_ref: arkret_wire::EventId,
        governance_station_id: arkret_wire::DidCoreId,
        governance_generation: u64,
        scope_cut: arkret_wire::CommittedEventRef,
        group_state_ref: arkret_wire::EventId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        epoch: u64,
        nonce_base64url: String,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        attested_at: chrono::DateTime<chrono::Utc>,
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
        genesis_event_ref: arkret_wire::EventId,
        governance_station_id: arkret_wire::DidCoreId,
        governance_generation: u64,
        scope_cut: arkret_wire::CommittedEventRef,
        group_state_ref: arkret_wire::EventId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        epoch: u64,
        nonce_base64url: String,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        attested_at: chrono::DateTime<chrono::Utc>,
        verification_method: arkret_wire::DidUrl,
        terminal_source_digest: arkret_wire::Hash,
        signature: crate::artifacts_keys::KeyOperationSignature,
    },
}

/// Counterpart: `content-encryption.schema.json#/$defs/scope_cleanup`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", deny_unknown_fields)]
pub enum ContentScopeCleanup {
    #[serde(rename = "rekeyed")]
    Rekeyed {
        effective_scope: arkret_wire::ScopeRef,
        genesis_event_ref: arkret_wire::EventId,
        winning_commit: arkret_wire::CommittedEventRef,
        remaining_old_leaf_count: u32,
        root_refs: Vec<arkret_wire::Hash>,
        backup_refs: Vec<arkret_wire::BackupId>,
    },
    #[serde(rename = "removed")]
    Removed {
        effective_scope: arkret_wire::ScopeRef,
        genesis_event_ref: arkret_wire::EventId,
        retirement_proof: ContentScopeRetirementProof,
    },
    #[serde(rename = "terminated")]
    Terminated {
        effective_scope: arkret_wire::ScopeRef,
        genesis_event_ref: arkret_wire::EventId,
        retirement_proof: ContentScopeRetirementProof,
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
    pub event_ref: arkret_wire::EventId,
    pub replacement: ContentEndpoint,
    pub effective_scope: arkret_wire::ScopeRef,
    pub base_group_state_ref: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub previous_epoch: u64,
    pub inventory_digest: arkret_wire::Hash,
    pub verification_method: arkret_wire::DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: chrono::DateTime<chrono::Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub signature: crate::artifacts_keys::KeyOperationSignature,
}

/// Counterpart: `content-encryption.schema.json#/$defs/backup_source_attestation`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentBackupSourceAttestation {
    pub event_ref: arkret_wire::EventId,
    pub event_original_digest: arkret_wire::Hash,
    pub producer: ContentEndpoint,
    pub effective_scope: arkret_wire::ScopeRef,
    pub destination_service_id: arkret_wire::DidCoreId,
    pub protections_digest: arkret_wire::Hash,
    pub verification_method: arkret_wire::DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: chrono::DateTime<chrono::Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub signature: crate::artifacts_keys::KeyOperationSignature,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryScopeCleanupRequestBody {
    pub authorization_event_ref: arkret_wire::EventId,
    pub inventory_digest: arkret_wire::Hash,
    pub effective_scope: arkret_wire::ScopeRef,
    pub genesis_event_ref: arkret_wire::EventId,
    pub nonce_base64url: String,
    pub delivery_challenge_base64url: String,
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
    pub predecessor_authorization_event_refs: Vec<arkret_wire::EventId>,
    pub nonce_base64url: String,
    pub delivery_challenge_base64url: String,
    pub verification_method: arkret_wire::DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: chrono::DateTime<chrono::Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub signature: crate::artifacts_keys::KeyOperationSignature,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_response_body/oneOf/1/properties/
/// cleanup/properties/state`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentScopeRetirementState {
    #[serde(rename = "removed")]
    Removed,
    #[serde(rename = "terminated")]
    Terminated,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_response_body/oneOf/1/properties/
/// cleanup`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRetiredScopeCleanup {
    pub state: ContentScopeRetirementState,
    pub effective_scope: arkret_wire::ScopeRef,
    pub genesis_event_ref: arkret_wire::EventId,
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
    pub governance_generation: u64,
    pub nonce_base64url: String,
    pub delivery_challenge_base64url: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: chrono::DateTime<chrono::Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: chrono::DateTime<chrono::Utc>,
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

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body/properties/
/// delivery_signing_key`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentScopeRetirementDeliverySigningKey {
    pub delivery_digest: arkret_wire::Hash,
    pub verification_method: arkret_wire::DidUrl,
    pub public_key_base64url: arkret_wire::Base64UrlString,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryScopeCleanupSelfResponseBody {
    pub delivery: ContentRecoveryScopeCleanupResponseBody,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestor_signing_key: Option<ContentScopeRetirementSigningKey>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_signing_key: Option<ContentScopeRetirementDeliverySigningKey>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/agent_recovery_delivery`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRecoveryDelivery {
    pub custodian_commit: arkret_wire::CommittedEventRef,
    pub sealed_manifest_ref: arkret_wire::BlobRef,
}

/// Counterpart: `content-encryption.schema.json#/$defs/sealed_manifest_write`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedManifestWrite {
    pub sealed_bytes_base64url: arkret_wire::Base64UrlString,
}

/// Counterpart: `content-encryption.schema.json#/$defs/sealed_manifest_address`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedManifestAddress {
    pub sealed_manifest_ref: arkret_wire::BlobRef,
}

/// Counterpart: `content-encryption.schema.json#/$defs/agent_custodian_recovery`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCustodianRecovery {
    pub replacement: ContentEndpoint,
    pub pcr_cut: arkret_wire::CommittedEventRef,
    pub coverage_head_digest: arkret_wire::Hash,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub verified_event_count: u64,
    pub sealed_manifest_ref: arkret_wire::BlobRef,
}

/// Counterpart: `content-encryption.schema.json#/$defs/agent_runtime_recovery`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeRecovery {
    pub state: ContentRecoveryState,
    pub pcr_cut: arkret_wire::CommittedEventRef,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub restored_event_count: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cleanup_inventory_digest: Option<arkret_wire::Hash>,
    pub cleanup_completed: bool,
    pub inventory_blob_ref: arkret_wire::BlobRef,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cleanup_blob_ref: Option<arkret_wire::BlobRef>,
    pub replacement: ContentEndpoint,
    pub custodian_commit: arkret_wire::CommittedEventRef,
}
