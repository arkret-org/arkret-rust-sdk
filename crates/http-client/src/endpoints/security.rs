//! Durable security transaction and recovery-authority endpoint methods.

use arkret_identity::VerifiedSubmission;
use arkret_models_crypto::{
    RecoveryTransactionCompletion, SecurityTransaction, SecurityTransactionCreateRequestBody,
    SecurityTransactionCreateResponseBody,
};
use arkret_models_identity::{
    IssueRecoveryCompletionGrantResponseBody, RecoveryCompletionGrantRequestBody,
};
use arkret_wire::{ServiceOperationId as Operation, TransactionId};

use crate::request::bind;
use crate::{Client, Error, Result, reject_path_segment};

impl Client {
    /// Request a short-lived approval from the authenticated Account Authority gate.
    pub async fn issue_device_revoke_approval(
        &self,
        request: &arkret_models_crypto::DeviceRevokeApprovalRequestBody,
    ) -> Result<arkret_models_crypto::DeviceRevokeApproval> {
        request.account_id.validate()?;
        let approval: arkret_models_crypto::DeviceRevokeApproval = self
            .send_operation(
                Operation::GateAccountDeviceRevokeApprovalCommandIssueV1,
                request,
            )
            .await?;
        approval.validate_structural()?;
        if approval.account_id != request.account_id
            || approval.revoke_event_id != request.revoke_event_id
            || approval.device_generation != request.device_generation
            || approval.authorizing_device_id != request.authorizing_device_id
        {
            return Err(Error::Protocol(
                "device revoke approval binding mismatch".into(),
            ));
        }
        Ok(approval)
    }

    pub async fn create_security_transaction(
        &self,
        request: &VerifiedSubmission<SecurityTransactionCreateRequestBody>,
    ) -> Result<SecurityTransaction> {
        let wire_outcome: SecurityTransactionCreateResponseBody = self
            .send_operation(Operation::SelfSecurityTransactionCommandCreateV1, request)
            .await?;
        let outcome = match (&**request, wire_outcome) {
            (
                SecurityTransactionCreateRequestBody::Recovery(sent),
                SecurityTransactionCreateResponseBody::Recovery(projected),
            ) => {
                let accepted = RecoveryTransactionCompletion {
                    transaction_id: projected.transaction_id,
                    kind: projected.kind,
                    account_id: projected.account_id,
                    created_at: projected.created_at,
                    recovery_receipt: sent.recovery_receipt.clone(),
                    completion_attestation: projected.completion_attestation,
                };
                accepted.validate_for_request(sent)?;
                SecurityTransaction::Recovery(accepted)
            }
        };
        outcome.validate_structural()?;
        let request_transaction_id = request.transaction_id();
        if outcome.transaction_id() != request_transaction_id {
            return Err(Error::Protocol(
                "security transaction create response changed transaction_id".to_owned(),
            ));
        }
        Ok(outcome)
    }

    pub async fn get_security_transaction(
        &self,
        transaction_id: &TransactionId,
    ) -> Result<SecurityTransaction> {
        reject_path_segment(transaction_id.as_str())?;
        let path = bind(
            Operation::SelfSecurityTransactionResourceGetV1,
            transaction_id.as_str(),
        )?;
        let outcome: SecurityTransaction = self.get_operation(path).await?;
        outcome.validate_structural()?;
        if outcome.transaction_id() != transaction_id {
            return Err(Error::Protocol(
                "security transaction resource response changed transaction_id".to_owned(),
            ));
        }
        Ok(outcome)
    }

    pub async fn issue_recovery_completion_grant(
        &self,
        request: &RecoveryCompletionGrantRequestBody,
    ) -> Result<IssueRecoveryCompletionGrantResponseBody> {
        request.validate_structural()?;
        // Scope the signed body digest to this operation. The transport invokes
        // this callback again for every fresh proof without changing the body.
        let mut bound = self.clone();
        let Some(crate::Auth::Dpop(auth)) = &mut bound.auth else {
            return Err(Error::Protocol(
                "recovery completion requires handoff DPoP".into(),
            ));
        };
        if auth.access_token().is_none() {
            return Err(Error::Protocol(
                "recovery completion requires a handoff".into(),
            ));
        }
        let proof = auth.proof.clone();
        let digest = request.canonical_request_digest()?;
        auth.proof = std::sync::Arc::new(move |attempt| {
            proof(attempt.canonical_request_digest(digest.clone()))
        });
        let outcome: IssueRecoveryCompletionGrantResponseBody = bound
            .send_operation(
                Operation::GateAccountRecoveryCompletionGrantCommandIssueV1,
                request,
            )
            .await?;
        if outcome.transaction_id != request.transaction_id
            || outcome.issued_session.account_id
                != request.accepted_device_possession_proof.account_id
            || outcome.issued_session.device_id.as_ref()
                != Some(&request.accepted_device_possession_proof.device_id)
            || outcome.issued_session.session_public_key
                != request.initial_session.session_public_key
            || outcome.issued_session.audience_id != request.initial_session.audience_id
        {
            return Err(Error::Protocol(
                "recovery completion grant response changed transaction binding".to_owned(),
            ));
        }
        Ok(outcome)
    }
}
