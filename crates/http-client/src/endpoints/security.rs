//! Durable security transaction and recovery-authority endpoint methods.

use arkret_identity::VerifiedSubmission;
use arkret_models_crypto::{
    RecoveryTransactionCompletion, SecurityTransaction, SecurityTransactionContinueRequestBody,
    SecurityTransactionCreateRequestBody, SecurityTransactionCreateResponseBody,
};
use arkret_models_identity::{
    IssueRecoveryCompletionGrantResponseBody, RecoveryCompletionGrantRequestBody,
};
use arkret_wire::{ServiceOperationId as Operation, TransactionId};

use crate::request::bind;
use crate::{Client, Error, Result, reject_path_segment};

impl Client {
    /// Request a short-lived approval from the authenticated Account Authority gate.
    pub async fn issue_security_rotation_approval(
        &self,
        request: &arkret_models_crypto::SecurityRotationApprovalRequestBody,
    ) -> Result<arkret_models_crypto::SecurityRotationAaApproval> {
        request
            .validate(arkret_canonical::Timestamp::now())
            .map_err(Error::Protocol)?;
        let approval = self
            .send_operation(
                Operation::GateAccountSecurityRotationApprovalCommandIssueV1,
                request,
            )
            .await?;
        request.validate_response(&approval)?;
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
            (
                SecurityTransactionCreateRequestBody::SecurityRotation(_),
                SecurityTransactionCreateResponseBody::SecurityRotation(accepted),
            ) => SecurityTransaction::SecurityRotation(accepted.into_transaction_for(request)?),
            _ => {
                return Err(Error::Protocol(
                    "security transaction create response changed kind".into(),
                ));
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

    pub async fn continue_security_transaction(
        &self,
        transaction_id: &TransactionId,
        request: &SecurityTransactionContinueRequestBody,
    ) -> Result<SecurityTransaction> {
        reject_path_segment(transaction_id.as_str())?;
        let approval = &request.aa_rotation_approval;
        approval.validate_structural()?;
        if &approval.transaction_id!=transaction_id || approval.purpose!=arkret_models_crypto::SecurityRotationAaApprovalPurpose::SecurityRotationContinueIrreversiblePrefix {
            return Err(Error::Protocol("continuation requires approval for the requested transaction".into()));
        }
        let path = bind(
            Operation::SelfSecurityTransactionCommandContinueV1,
            transaction_id.as_str(),
        )?;
        let outcome: SecurityTransaction = self.send_operation(path, request).await?;
        outcome.validate_structural()?;
        if !matches!(&outcome, SecurityTransaction::SecurityRotation(resource) if resource.prepared_plan_digest == approval.prepared_plan_digest && resource.account_id==approval.account_id && resource.authorizing_device_id==approval.authorizing_device_id)
            || outcome.transaction_id() != transaction_id
        {
            return Err(Error::Protocol(
                "security transaction continue response changed transaction_id".to_owned(),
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
        let digest = request.canonical_request_digest.clone();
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
