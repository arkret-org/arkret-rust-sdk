use arkret_models_crypto::{
    KeyPackageClaimTerminalReceipt, KeyPackageConsumeReceipt, PeerKeyPackageClaimReceipt,
    peer_keypackage_claim_receipt_signing_bytes,
};
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_wire::WireError;

/// Verify a terminal claim result at its actual issuance coordinate. The
/// caller establishes the expected issuer from the fixed Account Station or
/// verified Realm governance tenure; signed original service bindings remain
/// unchanged through a handoff.
pub fn verify_peer_keypackage_terminal_receipt_signature(
    receipt: &KeyPackageClaimTerminalReceipt,
    expected_issuer: &arkret_wire::DidCoreId,
    resolution: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    receipt
        .validate_shape()
        .map_err(|e| WireError::Protocol(e.to_string()))?;
    if resolution.service_kind != "station" {
        return Err(WireError::Protocol(
            "terminal receipt signer is not a Station".into(),
        ));
    }
    let document = arkret_identity::authenticated_service_document_at(
        resolution,
        expected_issuer,
        receipt.terminal_at,
    )
    .map_err(|e| WireError::Protocol(e.to_string()))?;
    let method = arkret_wire::DidUrl::new(receipt.signature.kid.as_str())
        .map_err(|e| WireError::Protocol(e.into()))?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        &method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|e| WireError::Protocol(e.to_string()))?;
    let key = arkret_identity::public_key_material_from_document(&document, &method)
        .map_err(|e| WireError::Protocol(e.to_string()))?
        .ed25519_bytes()
        .map_err(|e| WireError::Protocol(e.to_string()))?;
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &key,
        method.as_str(),
        &receipt.canonical_signing_bytes()?,
        &receipt.signature,
    )
    .map_err(|e| WireError::Protocol(e.to_string()))
}

/// Verify a destination Station's KeyPackage claim receipt against
/// the exact service key that was effective when the receipt was issued.
///
/// The authenticated resolution, rather than a key asserted by the receipt or
/// by service describe, is the authority for historical key selection.
pub fn verify_peer_keypackage_claim_receipt_signature(
    receipt: &PeerKeyPackageClaimReceipt,
    authenticated_resolution: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    verify_claim_station_signature(
        authenticated_resolution, &receipt.destination_id, receipt.claimed_at,
        &receipt.signature, &peer_keypackage_claim_receipt_signing_bytes(receipt)?,
    )
}

/// Verify H's original per-package proof against an independently selected issuer
/// and its method-native history. The lookup is entirely local to the supplied evidence.
pub fn verify_keypackage_claim_attestation(
    proof: &arkret_models_crypto::KeyPackageClaimAttestation,
    expected_issuer: &arkret_wire::DidCoreId,
    resolution: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    proof.validate_shape()?;
    if &proof.issuer_station_id != expected_issuer {
        return Err(WireError::Protocol("claim proof differs from the recipient authority".into()));
    }
    verify_claim_station_signature(resolution, expected_issuer, proof.claimed_at,
        &proof.signature, &proof.signing_bytes()?)
}

/// Verify the batch signature and every independent issuer signature before saving an outcome.
pub fn verify_keypackage_claim_outcome(
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
    resolution: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    outcome.validate_shape().map_err(|e| WireError::Protocol(e.to_string()))?;
    verify_peer_keypackage_claim_receipt_signature(&outcome.claim_receipt, resolution)?;
    for record in &outcome.claims {
        verify_keypackage_claim_attestation(&record.claim_attestation, &outcome.claim_receipt.destination_id, resolution)?;
    }
    Ok(())
}

/// Authenticate the grant against the fresh local discovery result for this in-flight query.
pub fn verify_first_join_claim_grant(
    query: &arkret_models_crypto::MlsFirstJoinClaimRequestBody,
    grant: &arkret_models_crypto::MlsFirstJoinClaimGrant,
    authority: &arkret_identity::VerifiedRealmAuthority,
    resolution: &AuthenticatedServiceResolution,
) -> Result<chrono::DateTime<chrono::Utc>, WireError> {
    query.claim.validate_shape().map_err(|error| WireError::Protocol(error.to_string()))?;
    let evidence = query.claim.first_join_evidence.as_ref()
        .ok_or_else(|| WireError::Protocol("grant has no first-join intent".into()))?;
    let asserted_until = authority.current_assertion_expires_at()
        .ok_or_else(|| WireError::Protocol("grant requires fresh verified governance discovery".into()))?;
    let limit = arkret_models_crypto::MlsFirstJoinClaimGrant::issuance_deadline(
        grant.checked_at, &query.claim, None)?;
    if grant.request_id != query.request_id
        || grant.request_digest.as_str() != arkret_canonical::canonical_sha256(&query.claim)?
        || authority.realm_id() != &evidence.reservation.realm_id
        || authority.current_generation() != evidence.reservation.governance_generation
        || authority.current_service_id() != &grant.issuer_station_id
        || grant.expires_at > limit || grant.expires_at <= grant.checked_at
    {
        return Err(WireError::Protocol("grant differs from the current governance and first-join request".into()));
    }
    verify_claim_station_signature(resolution, authority.current_service_id(), grant.checked_at,
        &grant.signature, &grant.signing_bytes()?)?;
    Ok(grant.expires_at.min(asserted_until))
}

fn verify_claim_station_signature(
    resolution: &AuthenticatedServiceResolution, issuer: &arkret_wire::DidCoreId,
    at: chrono::DateTime<chrono::Utc>, signature: &arkret_models_crypto::KeyOperationSignature,
    signing_bytes: &[u8],
) -> Result<(), WireError> {
    if resolution.service_kind != "station" || &resolution.service_id != issuer {
        return Err(WireError::Protocol("claim signature lacks its issuer Station history".into()));
    }
    let document = arkret_identity::authenticated_service_document_at(
        resolution, issuer, at,
    )
    .map_err(|error| WireError::Protocol(error.to_string()))?;
    let verification_method = arkret_wire::DidUrl::new(signature.kid.as_str().to_owned())
        .map_err(|error| WireError::Protocol(error.to_owned()))?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        &verification_method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| WireError::Protocol(error.to_string()))?;
    let public_key =
        arkret_identity::public_key_material_from_document(&document, &verification_method)
            .map_err(|error| WireError::Protocol(error.to_string()))?
            .ed25519_bytes()
            .map_err(|error| WireError::Protocol(error.to_string()))?;
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &public_key,
        verification_method.as_str(),
        signing_bytes,
        signature,
    )
    .map_err(|error| WireError::Protocol(error.to_string()))
}

/// Verify the exact terminal receipt under the Station key effective at its
/// original consumption coordinate. Callers additionally bind the request
/// digest and the complete nested durable receipt to their frozen command.
/// For a Realm recipient, `expected_issuer` comes from the verified accepting
/// governance tenure. The nested recipient_id remains the original claim
/// issuer and is not the consume signer after a governance handoff.
pub fn verify_peer_keypackage_consume_receipt_signature(
    receipt: &KeyPackageConsumeReceipt,
    expected_issuer: &arkret_wire::DidCoreId,
    authenticated_resolution: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    if authenticated_resolution.service_kind != "station" {
        return Err(WireError::Protocol(
            "consume receipt signer is not a Station".into(),
        ));
    }
    receipt
        .validate_shape()
        .map_err(|error| WireError::Protocol(error.into()))?;
    if !matches!(
        &receipt.recipient_durable_receipt.recipient,
        arkret_models_crypto::RecipientMlsDurableSigner::RealmDevice { .. }
    ) && expected_issuer != &receipt.recipient_durable_receipt.recipient_id
    {
        return Err(WireError::Protocol(
            "ordinary recipient consume signer differs from its fixed Station".into(),
        ));
    }
    let document = arkret_identity::authenticated_service_document_at(
        authenticated_resolution,
        expected_issuer,
        receipt.consumed_at,
    )
    .map_err(|error| WireError::Protocol(error.to_string()))?;
    let method = arkret_wire::DidUrl::new(receipt.signature.kid.as_str().to_owned())
        .map_err(|error| WireError::Protocol(error.to_owned()))?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        &method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| WireError::Protocol(error.to_string()))?;
    let key = arkret_identity::public_key_material_from_document(&document, &method)
        .map_err(|error| WireError::Protocol(error.to_string()))?
        .ed25519_bytes()
        .map_err(|error| WireError::Protocol(error.to_string()))?;
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &key,
        method.as_str(),
        &receipt.canonical_signing_bytes()?,
        &receipt.signature,
    )
    .map_err(|error| WireError::Protocol(error.to_string()))
}
