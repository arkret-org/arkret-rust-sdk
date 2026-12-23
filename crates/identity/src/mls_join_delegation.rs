//! Verification of membership grants and governor terminal receipts.
use arkret_canonical::Timestamp;
use arkret_signatures::{PublicKeyMaterial, verify_ed25519_raw_transcript_signature};
use arkret_wire::{EventAdmissionSubmission, MlsJoinClaimTerminalReceipt, WireError};

/// Verify the original Human author and the live, single-use grant.
/// Before the join Commit exists the signed grant binds this submission.
pub fn verify_membership_grant_author(
    submission: &EventAdmissionSubmission,
    author_key: &[u8; 32],
    now: Timestamp,
) -> Result<(), WireError> {
    submission.validate()?;
    let required = || {
        WireError::Protocol("membership grant requires its one-use grant and device author".into())
    };
    let grant = submission
        .mls_join_keypackage_grant
        .as_deref()
        .ok_or_else(required)?;
    if grant.post_join_claim_max_count != 1 {
        return Err(required());
    }
    let event = &submission.event;
    let producer = event.account_device_producer()?.ok_or_else(required)?;
    let proof = event.producer_proof.as_ref().ok_or_else(required)?;
    if !proof
        .verification_method
        .binds_device(&producer.account_id.principal_id, &producer.device_id)
        || event.actor_id.as_account_id() != Some(&producer.account_id)
        || grant.target.verification_method != proof.verification_method
        || !matches!(&grant.target.endpoint, arkret_wire::EndpointId::Device { device_id } if device_id == &producer.device_id)
        || grant.validate_live_at(now).is_err()
    {
        return Err(WireError::Protocol(
            "membership grant differs from the original author or grant window".into(),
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
    verify_ed25519_raw_transcript_signature(
        &grant.signing_bytes()?,
        grant.signature.signature.as_str(),
        &PublicKeyMaterial::Ed25519Raw {
            bytes: author_key.to_vec(),
        },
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
