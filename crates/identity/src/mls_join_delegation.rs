//! Verification for G-escrowed pre-signed MLS join timeout compensation
//! (`ak.mls_join_timeout_compensation.v1`) and governor-signed claim terminal
//! disposal receipts (`ak.mls_join_claim_terminal_receipt.v1`).
use arkret_canonical::Timestamp;
use arkret_signatures::{PublicKeyMaterial, verify_ed25519_raw_transcript_signature};
use arkret_wire::{
    EventAdmissionSubmission, MlsJoinClaimTerminalReceipt, MlsJoinTimeoutCompensation, WireError,
};

/// Verify the joiner/committer device signature and window on a G-escrowed
/// `MlsJoinTimeoutCompensation` carried by an `EventAdmissionSubmission`.
pub fn verify_mls_join_delegation_author(
    submission: &EventAdmissionSubmission,
    author_key: &[u8; 32],
    now: Timestamp,
) -> Result<(), WireError> {
    if submission.mls_join_timeout_compensation.is_none() {
        return Err(WireError::Protocol(
            "missing escrowed timeout compensation".into(),
        ));
    }
    verify_reserved_membership_author(submission, author_key, now)
}

/// Verify the original Human author and the live, single-use reservation.
/// Before the join Commit exists the receipt alone binds this submission.
/// Any attached compensation must also verify under the original author key.
pub fn verify_reserved_membership_author(
    submission: &EventAdmissionSubmission,
    author_key: &[u8; 32],
    now: Timestamp,
) -> Result<(), WireError> {
    submission.validate()?;
    let required = || {
        WireError::Protocol(
            "reserved membership requires its one-use receipt and device author".into(),
        )
    };
    let receipt = submission
        .mls_join_admission_receipt
        .as_deref()
        .ok_or_else(required)?;
    if receipt.reservation.post_join_claim_max_count != Some(1) {
        return Err(required());
    }
    let event = &submission.event;
    let producer = event.account_device_producer()?.ok_or_else(required)?;
    let proof = event.producer_proof.as_ref().ok_or_else(required)?;
    if !proof
        .verification_method
        .binds_device(&producer.account_id.principal_id, &producer.device_id)
        || event.actor_id.as_account_id() != Some(&producer.account_id)
        || now < receipt.receipt.issued_at
        || now >= receipt.reservation.expires_at
    {
        return Err(WireError::Protocol(
            "reserved membership differs from the original author or reservation window".into(),
        ));
    }
    let key = PublicKeyMaterial::Ed25519Raw {
        bytes: author_key.to_vec(),
    };
    crate::VerifiedProducerEvent::verify(
        event.clone(),
        &crate::ProducerVerificationContext {
            actor: event.actor_id.clone(),
            verification_method: proof.verification_method.clone(),
            public_key: key,
            digest_suite: event.event_id.digest_suite_code().digest_suite(),
        },
    )
    .map_err(|e| WireError::Protocol(e.to_string()))?;
    if let Some(compensation) = submission.mls_join_timeout_compensation.as_deref() {
        compensation.verify_post_join_claim(
            receipt,
            &compensation.join_commit_id,
            submission
                .post_join_claim_attestation
                .as_deref()
                .ok_or_else(required)?,
            now,
        )?;
        verify_mls_join_timeout_compensation_signature(compensation, author_key)?;
    }
    Ok(())
}

/// Verify a standalone `MlsJoinTimeoutCompensation` signature against the
/// resolved author Ed25519 verifying key.
pub fn verify_mls_join_timeout_compensation_signature(
    compensation: &MlsJoinTimeoutCompensation,
    author_key: &[u8; 32],
) -> Result<(), WireError> {
    let key = PublicKeyMaterial::Ed25519Raw {
        bytes: author_key.to_vec(),
    };
    verify_ed25519_raw_transcript_signature(
        &compensation.signing_bytes()?,
        compensation.signature.as_str(),
        &key,
    )
    .map_err(|e| WireError::Protocol(e.to_string()))
}

/// Verify a `G -> C` `MlsJoinClaimTerminalReceipt` signature against the
/// current governor Station's resolved assertionMethod key.
pub fn verify_mls_join_claim_terminal_receipt(
    receipt: &MlsJoinClaimTerminalReceipt,
    governor_history: &arkret_models_identity::AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    receipt.validate_shape()?;
    let document = crate::service_resolution_evidence::authenticated_service_document_at(
        governor_history,
        &receipt.governor_service_id,
        receipt.created_at,
    )
    .map_err(|e| WireError::Protocol(e.to_string()))?;
    crate::validate_verification_method_relationship(
        &document,
        &receipt.verification_method,
        &document.id,
        crate::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|e| WireError::Protocol(e.to_string()))?;
    let verifying_key = crate::jws::resolve_ed25519_pubkey_from_document(
        &document,
        receipt.verification_method.as_str(),
    )
    .map_err(|e| WireError::Protocol(e.to_string()))?;
    let key = PublicKeyMaterial::Ed25519Raw {
        bytes: verifying_key.to_bytes().to_vec(),
    };
    verify_ed25519_raw_transcript_signature(
        &receipt.signing_bytes()?,
        receipt.signature.as_str(),
        &key,
    )
    .map_err(|e| WireError::Protocol(e.to_string()))
}
