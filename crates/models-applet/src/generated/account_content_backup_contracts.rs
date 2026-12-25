// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/common-ids.schema.json
// Input: schemas/key-backup.schema.json
// Input: schemas/keys-operations.schema.json
// Input: schemas/signer-key-operations.schema.json
// Input: schemas/string-profiles.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `keys-operations.schema.json#/$defs/keys_backups_list_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum KeysBackupsListResponseBody {
    Account(arkret_models_crypto::KeysBackupsPage),
    Sidecar(arkret_models_crypto::account_content_backup::SidecarBackupSeriesContextResponseBody),
    SidecarCapture(
        arkret_models_crypto::account_content_backup::SidecarCaptureSeriesContextResponseBody,
    ),
}

/// Counterpart: `keys-operations.schema.json#/$defs/sidecar_deposit_backup_unlock_response_body`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SidecarDepositBackupUnlockResponseBody {
    pub backup: arkret_models_crypto::KeyBackup,
    pub deposit_signer_key: DepositSignerKey,
}

/// Counterpart: `keys-operations.schema.json#/$defs/keys_backups_unlock_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self")]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
#[serde(untagged)]
pub enum KeysBackupsUnlockResponseBody {
    Account(arkret_models_crypto::KeyBackup),
    Sidecar(SidecarDepositBackupUnlockResponseBody),
}

/// Counterpart: `keys-operations.schema.json#/$defs/deposit_signer_key`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct DepositSignerKey {
    pub backup_id: arkret_wire::BackupId,
    pub agent_account_id: arkret_wire::AccountId,
    #[serde(rename = "agent_authorization_event_id")]
    pub agent_authorization_event_ref: arkret_wire::EventId,
    pub agent_authorization_commit_id: arkret_wire::StreamCommitId,
    pub verification_method: arkret_wire::DidUrl,
    pub public_key_base64url: arkret_wire::Base64UrlString,
}
