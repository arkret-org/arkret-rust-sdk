// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/agent-operations.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/content-encryption.schema.json
// Input: schemas/keys-operations.schema.json
// Input: schemas/recovery-policy.schema.json
// Input: schemas/string-profiles.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `keys-operations.schema.json#/$defs/keys_backups_list_query`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum KeysBackupsListParameters {
    Account(crate::KeyBackupsListQuery),
    Sidecar(SidecarBackupPrepareQuery),
    SidecarCapture(SidecarCapturePrepareQuery),
}

/// Counterpart: `keys-operations.schema.json#/$defs/sidecar_backup_series_context_response_body`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SidecarBackupSeriesContextResponseBody {
    pub realm_id: arkret_wire::RealmId,
    pub root_context: arkret_wire::ContentRootContext,
    pub series_id: arkret_wire::BackupSeriesId,
    pub series_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub supersedes_id: Option<arkret_wire::BackupId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub supersedes_digest: Option<arkret_wire::Hash>,
    pub recovery_policy_ref: crate::RecoveryPolicyRef,
    pub backup_hpke: crate::RecoveryKeyAgreementEntry,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_epoch_covered_backup: Option<SidecarCurrentEpochCoveredBackup>,
}

/// Counterpart: `keys-operations.schema.json#/$defs/sidecar_capture_series_context_response_body`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SidecarCaptureSeriesContextResponseBody {
    pub realm_id: arkret_wire::RealmId,
    #[serde(rename = "start_event_id")]
    pub start_event_ref: arkret_wire::EventId,
    pub series_id: arkret_wire::BackupSeriesId,
    pub series_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub supersedes_id: Option<arkret_wire::BackupId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub supersedes_digest: Option<arkret_wire::Hash>,
    pub recovery_policy_ref: crate::RecoveryPolicyRef,
    pub backup_hpke: crate::RecoveryKeyAgreementEntry,
}
