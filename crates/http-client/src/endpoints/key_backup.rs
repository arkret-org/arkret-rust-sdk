//! Encrypted key-backup endpoint methods.

use arkret_models_applet::KeysBackupsUnlockResponseBody;
use arkret_models_crypto::{
    KeyBackup, KeyBackupsListQuery, KeysBackupsDeleteChallenge, KeysBackupsEraseRequestBody,
    KeysBackupsIssueDeleteChallengeRequestBody, KeysBackupsIssueUnlockChallengeRequestBody,
    KeysBackupsPage, KeysBackupsReplaceResponseBody, KeysBackupsUnlockChallenge,
    KeysBackupsUnlockRequestBody,
};
use arkret_wire::{BackupId, ServiceOperationId as Operation};

use crate::request::bind;
use crate::{Client, Result, reject_path_segment};

impl Client {
    pub async fn recovery_policy_status(
        &self,
        account: &arkret_wire::AccountId,
        pcr: &arkret_wire::RealmId,
    ) -> Result<arkret_models_crypto::RecoveryPolicyStatusView> {
        let builder = self
            .operation_request(Operation::SelfRecoveryPolicyResourceGetV1)?
            .query(&[("principal_id", account.principal_id.as_str())]);
        let status: arkret_models_crypto::RecoveryPolicyStatusView =
            self.send_json(builder).await?;
        status.validate_for_pcr(account, pcr)?;
        Ok(status)
    }

    pub async fn recovery_session(
        &self,
        session_id: &arkret_wire::RecoverySessionId,
    ) -> Result<arkret_models_crypto::RecoverySession> {
        let session: arkret_models_crypto::RecoverySession = self
            .get_operation(bind(
                Operation::SelfRecoverySessionResourceGetV1,
                session_id,
            )?)
            .await?;
        session.validate_shape()?;
        if &session.recovery_session_id != session_id {
            return Err(crate::Error::Protocol(
                "recovery session identity mismatch".into(),
            ));
        }
        Ok(session)
    }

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
        let pairs = arkret_models_crypto::KeysBackupsListParameters::Account(query.clone())
            .to_query_pairs()?;
        let builder = self
            .operation_request(Operation::SelfKeysBackupReadListV1)?
            .query(&pairs);
        let page: KeysBackupsPage = self.send_json(builder).await?;
        page.validate_for_query(query)?;
        Ok(page)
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

    pub async fn erase_key_backup(&self, request: &KeysBackupsEraseRequestBody) -> Result<()> {
        request.validate()?;
        let builder = self.canonical_json_body(
            self.operation_request(Operation::SelfKeysBackupCommandEraseV1)?,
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
