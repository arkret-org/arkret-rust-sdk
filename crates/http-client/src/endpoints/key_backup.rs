//! Encrypted key-backup endpoint methods.

use arkret_models_applet::KeysBackupsUnlockResponseBody;
use arkret_models_crypto::{
    KeyBackup, KeyBackupsListQuery, KeysBackupsDeleteChallenge, KeysBackupsDeleteRequestBody,
    KeysBackupsIssueDeleteChallengeRequestBody, KeysBackupsIssueUnlockChallengeRequestBody,
    KeysBackupsPage, KeysBackupsReplaceResponseBody, KeysBackupsUnlockChallenge,
    KeysBackupsUnlockRequestBody,
};
use arkret_wire::{BackupId, ServiceOperationId as Operation};

use crate::request::bind;
use crate::{Client, Result, reject_path_segment};

impl Client {
    fn require_backup_manager_transport(&self) -> Result<()> {
        if self.service_signature_identity.is_none()
            || self.auth.is_some()
            || self.managed_device_signature_identity.is_some()
        {
            return Err(crate::Error::Protocol(
                "native archive reads require the actual manager Service signature transport"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Manager-only archive DTOs. The caller validates full immutable sources
    /// and the all-page manifest; this raw response is not a verified capability.
    pub async fn realm_actor_backup_archive_inventory(
        &self,
        query: &arkret_models_crypto::RealmActorArchiveInventoryQuery,
    ) -> Result<arkret_models_applet::RealmActorArchiveInventoryPage> {
        self.require_backup_manager_transport()?;
        let pairs = arkret_models_crypto::KeysBackupsListParameters::Manager(query.clone())
            .to_query_pairs()?;
        let value: arkret_models_applet::RealmActorArchiveInventoryPage = self
            .send_json(
                self.operation_request(Operation::SelfKeysBackupReadListV1)?
                    .query(&pairs),
            )
            .await?;
        if value.realm_actor_id != query.realm_actor_id
            || value.entries.len() > 200
            || value.has_more != value.next_cursor.is_some()
            || arkret_canonical::canonical_json_bytes(&value)?.len() > 4_194_304
        {
            return Err(crate::Error::Protocol(
                "archive inventory response changed its actor or page boundary".into(),
            ));
        }
        Ok(value)
    }

    pub async fn issue_realm_actor_archive_unlock_challenge(
        &self,
        backup_id: &BackupId,
        request: &arkret_models_crypto::RealmActorBackupIssueUnlockChallengeRequestBody,
    ) -> Result<arkret_models_crypto::RealmActorBackupUnlockChallenge> {
        self.require_backup_manager_transport()?;
        request.validate()?;
        if request.kind
            != arkret_models_crypto::RealmActorBackupUnlockChallengeKind::RealmActorManager
        {
            return Err(crate::Error::Protocol(
                "manager cannot borrow a Device head intent".into(),
            ));
        }
        let value: arkret_models_crypto::RealmActorBackupUnlockChallenge = self
            .send_operation(
                bind(
                    Operation::SelfKeysBackupUnlockChallengeCommandIssueV1,
                    backup_id,
                )?,
                request,
            )
            .await?;
        value.validate_for_native_request(request, backup_id)?;
        if value.audience.as_str() != self.base_url.origin().ascii_serialization() {
            return Err(crate::Error::Protocol(
                "native archive challenge changed its service origin".into(),
            ));
        }
        Ok(value)
    }

    pub async fn unlock_realm_actor_archive_backup(
        &self,
        proof: &arkret_models_crypto::RealmActorManagerKeyBackupUnlockProof,
    ) -> Result<arkret_models_applet::RealmActorArchiveUnlockResponseBody> {
        self.require_backup_manager_transport()?;
        proof.validate()?;
        let request = KeysBackupsUnlockRequestBody {
            proof: arkret_models_crypto::KeyBackupUnlockProof::Manager(proof.clone()),
        };
        let value: arkret_models_applet::RealmActorArchiveUnlockResponseBody = self
            .send_operation(
                bind(Operation::SelfKeysBackupCommandUnlockV1, &proof.backup_id)?,
                &request,
            )
            .await?;
        value.backup.validate()?;
        value.backup.validate_ciphertext_digest()?;
        if value.backup.backup_id != proof.backup_id
            || value.native_source.admission.envelope_digest != proof.envelope_digest
            || arkret_canonical::canonical_sha256(&value.backup)? != proof.envelope_digest.as_str()
            || value.backup.series_id != proof.series_id
            || value.backup.ciphertext_digest != proof.ciphertext_digest
            || value.backup.actor_id.as_realm_actor_id() != Some(&proof.realm_actor_id)
        {
            return Err(crate::Error::Protocol(
                "archive unlock returned another immutable packet".into(),
            ));
        }
        Ok(value)
    }

    /// Request approval on the configured Account Authority using the same
    /// issuer credential and DPoP signer that will submit the Event.
    pub async fn issue_recovery_policy_approval(
        &self,
        request: &arkret_wire::recovery_policy_approval::RecoveryPolicyApprovalRequestBody,
    ) -> Result<arkret_wire::recovery_policy_approval::RecoveryPolicyApproval> {
        request.validate()?;
        let approval: arkret_wire::recovery_policy_approval::RecoveryPolicyApproval = self
            .send_operation(
                Operation::GateAccountRecoveryPolicyApprovalCommandIssueV1,
                request,
            )
            .await?;
        if approval.core.target != *request {
            return Err(crate::Error::Protocol(
                "Account Authority approved another Event".into(),
            ));
        }
        Ok(approval)
    }

    pub async fn submit_recovery_policy(
        &self,
        request: &arkret_identity::VerifiedSubmission<arkret_wire::EventAdmissionSubmission>,
    ) -> Result<arkret_wire::StreamCommit> {
        let wire = request.wire();
        let target =
            arkret_wire::recovery_policy_approval::RecoveryPolicyApprovalRequestBody::for_event(
                &wire.event,
            )?;
        if wire
            .recovery_policy_approval
            .as_ref()
            .is_none_or(|approval| approval.core.target != target)
        {
            return Err(crate::Error::Protocol(
                "recovery policy requires approval for the exact Event".into(),
            ));
        }
        match self.submit_event(request).await? {
            arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } => Ok(commit),
            arkret_wire::AuthoritySubmitResponseBody::Rejected { reason_code, .. } => Err(
                crate::Error::Protocol(format!("recovery policy Event refused: {reason_code}")),
            ),
        }
    }

    pub async fn create_recovery_session(
        &self,
        request: &arkret_models_crypto::RecoverySessionCreateRequestBody,
    ) -> Result<arkret_models_crypto::RecoverySession> {
        self.send_operation(Operation::SelfRecoverySessionCommandCreateV1, request)
            .await
    }

    pub async fn submit_recovery_proof(
        &self,
        session_id: &str,
        request: &arkret_models_crypto::RecoverySessionProofSubmitRequestBody,
    ) -> Result<arkret_models_crypto::RecoverySessionProofSubmitResponseBody> {
        reject_path_segment(session_id)?;
        request.proof.validate_shape()?;
        self.send_operation(
            bind(
                Operation::SelfRecoverySessionProofCommandSubmitV1,
                session_id,
            )?,
            request,
        )
        .await
    }

    pub async fn put_key_backup(
        &self,
        backup_id: &BackupId,
        record: &KeyBackup,
        idempotency_key: &str,
    ) -> Result<KeysBackupsReplaceResponseBody> {
        self.put_key_backup_unit(backup_id, record, None, idempotency_key)
            .await
    }
    pub async fn put_key_backup_unit(
        &self,
        backup_id: &BackupId,
        record: &KeyBackup,
        initial_active_series_event: Option<arkret_wire::Event>,
        idempotency_key: &str,
    ) -> Result<KeysBackupsReplaceResponseBody> {
        reject_path_segment(backup_id.as_str())?;
        let mut upload = record.upload_for_path(backup_id)?;
        upload.initial_active_series_event = initial_active_series_event;
        self.send_operation_with_options(
            bind(
                Operation::SelfKeysBackupResourceReplaceV1,
                backup_id.as_str(),
            )?,
            &upload,
            &crate::ClientRequestOptions::new().idempotency_key(idempotency_key),
        )
        .await
    }

    pub async fn issue_key_backup_unlock_challenge(
        &self,
        backup_id: &BackupId,
        request: &KeysBackupsIssueUnlockChallengeRequestBody,
    ) -> Result<KeysBackupsUnlockChallenge> {
        reject_path_segment(backup_id.as_str())?;
        request.validate()?;
        let challenge: KeysBackupsUnlockChallenge = self
            .send_operation(
                bind(
                    Operation::SelfKeysBackupUnlockChallengeCommandIssueV1,
                    backup_id.as_str(),
                )?,
                request,
            )
            .await?;
        challenge.validate_for_request(request, backup_id)?;
        challenge.validate_at(arkret_canonical::Timestamp::now())?;
        if challenge.audience.as_str() != self.base_url.origin().ascii_serialization() {
            return Err(crate::Error::Protocol(
                "backup unlock challenge changed its service origin".into(),
            ));
        }
        Ok(challenge)
    }

    pub async fn unlock_key_backup(
        &self,
        backup_id: &BackupId,
        request: &KeysBackupsUnlockRequestBody,
    ) -> Result<KeyBackup> {
        match self.unlock_key_backup_response(backup_id, request).await? {
            KeysBackupsUnlockResponseBody::Account(packet) => Ok(packet),
            KeysBackupsUnlockResponseBody::Sidecar(response) => Ok(response.backup),
            _ => Err(crate::Error::Protocol(
                "Account unlock returned a native packet".into(),
            )),
        }
    }
    pub async fn unlock_key_backup_response(
        &self,
        backup_id: &BackupId,
        request: &KeysBackupsUnlockRequestBody,
    ) -> Result<KeysBackupsUnlockResponseBody> {
        reject_path_segment(backup_id.as_str())?;
        let proof = request.proof.account_proof()?;
        proof.validate()?;
        if proof.backup_id != *backup_id {
            return Err(crate::Error::Protocol(
                "backup unlock path/proof identity differs".into(),
            ));
        }
        let response: KeysBackupsUnlockResponseBody = self
            .send_operation(
                bind(Operation::SelfKeysBackupCommandUnlockV1, backup_id.as_str())?,
                request,
            )
            .await?;
        let record = match &response {
            KeysBackupsUnlockResponseBody::Account(packet) => packet,
            KeysBackupsUnlockResponseBody::Sidecar(deposit) => &deposit.backup,
            _ => {
                return Err(crate::Error::Protocol(
                    "Account unlock returned a native packet".into(),
                ));
            }
        };
        record.validate()?;
        record.validate_ciphertext_digest()?;
        let expected_actor = arkret_wire::ActorId::account(proof.account_id.clone());
        if record.backup_id != *backup_id
            || record.backup_id != proof.backup_id
            || record.series_id != proof.series_id
            || record.ciphertext_digest != proof.ciphertext_digest
            || record.actor_id != expected_actor
        {
            return Err(crate::Error::Protocol(
                "backup unlock returned another immutable object/context".into(),
            ));
        }
        if let KeysBackupsUnlockResponseBody::Sidecar(deposit) = &response {
            if deposit.backup.actor_id.as_account_id() != Some(&proof.account_id) {
                return Err(crate::Error::Protocol(
                    "Sidecar unlock requires the owner".into(),
                ));
            }
            crate::verify_sidecar_deposit(deposit)?;
        }
        Ok(response)
    }

    pub async fn list_key_backups(&self, query: &KeyBackupsListQuery) -> Result<KeysBackupsPage> {
        let builder = self
            .operation_request(Operation::SelfKeysBackupReadListV1)?
            .query(query);
        self.send_json(builder).await
    }

    pub async fn issue_key_backup_delete_challenge(
        &self,
        backup_id: &BackupId,
        request: &KeysBackupsIssueDeleteChallengeRequestBody,
    ) -> Result<KeysBackupsDeleteChallenge> {
        reject_path_segment(backup_id.as_str())?;
        request.validate()?;
        let challenge: KeysBackupsDeleteChallenge = self
            .send_operation(
                bind(
                    Operation::SelfKeysBackupDeleteChallengeCommandIssueV1,
                    backup_id.as_str(),
                )?,
                request,
            )
            .await?;
        challenge.validate_for_request(request, backup_id)?;
        challenge.validate_at(arkret_canonical::Timestamp::now())?;
        if challenge.audience.as_str() != self.base_url.origin().ascii_serialization() {
            return Err(crate::Error::Protocol(
                "backup delete challenge changed its service origin".into(),
            ));
        }
        Ok(challenge)
    }

    pub async fn delete_key_backup(
        &self,
        backup_id: &BackupId,
        request: &KeysBackupsDeleteRequestBody,
    ) -> Result<()> {
        reject_path_segment(backup_id.as_str())?;
        request.validate()?;
        let builder = self.canonical_json_body(
            self.operation_request(bind(
                Operation::SelfKeysBackupCommandEraseV1,
                backup_id.as_str(),
            )?)?,
            request,
        )?;
        let response = self.send_response(builder).await?;
        if response.status() != reqwest::StatusCode::NO_CONTENT {
            return Err(crate::Error::Protocol(
                "backup delete success must use its registered HTTP 204 status".into(),
            ));
        }
        if !crate::client_internals::read_body_limited(response, 1024)
            .await?
            .is_empty()
        {
            return Err(crate::Error::Protocol(
                "backup delete success must have no entity body".into(),
            ));
        }
        Ok(())
    }
}
