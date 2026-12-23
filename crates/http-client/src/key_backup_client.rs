//! Convenience wrapper for encrypted key-backup operations.

use arkret_models_applet::{KeysBackupsUnlockResponseBody, SidecarDepositBackupUnlockResponseBody};
use arkret_models_crypto::{
    KeyBackup, KeyBackupsListQuery, KeysBackupsDeleteChallenge, KeysBackupsDeleteRequestBody,
    KeysBackupsIssueDeleteChallengeRequestBody, KeysBackupsIssueUnlockChallengeRequestBody,
    KeysBackupsPage, KeysBackupsReplaceResponseBody, KeysBackupsUnlockChallenge,
    KeysBackupsUnlockRequestBody,
};
use arkret_wire::BackupId;

/// Verify the original Agent packet with the immutable signer record supplied
/// by the owner's authenticated Station. The caller matches the unlock request
/// and the intended content or capture coordinates before use.
pub fn verify_sidecar_deposit(response: &SidecarDepositBackupUnlockResponseBody) -> Result<()> {
    response.validate()?;
    let backup = &response.backup;
    let signer = &response.deposit_signer_key;
    let bytes = arkret_canonical::base64url_decode(signer.public_key_base64url.as_str())?;
    arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
        &backup.signing_payload_bytes()?,
        backup.signature_proof.signature.as_str(),
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw { bytes },
    )
    .map_err(|err| crate::Error::Protocol(err.to_string()))
}

use crate::{Client, Result};

#[derive(Clone, Debug)]
pub struct KeyBackupClient {
    client: Client,
}

impl KeyBackupClient {
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub async fn put_key_backup(
        &self,
        record: &KeyBackup,
    ) -> Result<KeysBackupsReplaceResponseBody> {
        self.put_key_backup_unit(record, None).await
    }
    pub async fn put_key_backup_unit(
        &self,
        record: &KeyBackup,
        initial_active_series_event: Option<arkret_wire::Event>,
    ) -> Result<KeysBackupsReplaceResponseBody> {
        let digest = arkret_canonical::canonical_sha256(&(record, &initial_active_series_event))?;
        let idempotency_key = format!("arkret-key-backup-{}", digest.trim_start_matches("sha256:"));
        self.client
            .put_key_backup_unit(
                &record.backup_id,
                record,
                initial_active_series_event,
                &idempotency_key,
            )
            .await
    }

    pub async fn unlock_key_backup(
        &self,
        backup_id: &BackupId,
        request: &KeysBackupsUnlockRequestBody,
    ) -> Result<KeyBackup> {
        let record = self.client.unlock_key_backup(backup_id, request).await?;
        record.validate()?;
        Ok(record)
    }

    pub async fn unlock_key_backup_response(
        &self,
        backup_id: &BackupId,
        request: &KeysBackupsUnlockRequestBody,
    ) -> Result<KeysBackupsUnlockResponseBody> {
        self.client
            .unlock_key_backup_response(backup_id, request)
            .await
    }

    pub async fn issue_unlock_challenge(
        &self,
        backup_id: &BackupId,
        request: &KeysBackupsIssueUnlockChallengeRequestBody,
    ) -> Result<KeysBackupsUnlockChallenge> {
        self.client
            .issue_key_backup_unlock_challenge(backup_id, request)
            .await
    }

    pub async fn list_key_backups(&self, query: &KeyBackupsListQuery) -> Result<KeysBackupsPage> {
        self.client.list_key_backups(query).await
    }

    pub async fn issue_delete_challenge(
        &self,
        backup_id: &BackupId,
        request: &KeysBackupsIssueDeleteChallengeRequestBody,
    ) -> Result<KeysBackupsDeleteChallenge> {
        self.client
            .issue_key_backup_delete_challenge(backup_id, request)
            .await
    }

    pub async fn delete_key_backup(
        &self,
        backup_id: &BackupId,
        request: &KeysBackupsDeleteRequestBody,
    ) -> Result<()> {
        self.client.delete_key_backup(backup_id, request).await
    }
}
