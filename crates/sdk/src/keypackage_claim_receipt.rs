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
        authenticated_resolution,
        &receipt.destination_id,
        receipt.claimed_at,
        &receipt.signature,
        &peer_keypackage_claim_receipt_signing_bytes(receipt)?,
    )
}

/// Verify C's signature on the original admission receipt using its authenticated history.
pub fn verify_mls_join_receipt_signature(
    receipt: &arkret_wire::MlsJoinAdmissionReceipt,
    authenticated_resolution: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    let r = &receipt.commitment.reservation;
    if receipt.issued_at < r.issued_at
        || receipt.issued_at >= r.expires_at
        || r.committer
            .actor_id
            .as_account_id()
            .is_none_or(|a| a.station_id != r.issuer_station_id)
    {
        return Err(WireError::Protocol(
            "receipt differs from its committer or reservation window".into(),
        ));
    }
    verify_claim_station_signature(
        authenticated_resolution,
        &r.issuer_station_id,
        receipt.issued_at,
        &receipt.signature,
        &receipt.signing_bytes()?,
    )
}

/// Authenticate the response to one still-live reservation check and the target's original
/// signature.
pub fn verify_mls_join_device_check(
    request: &arkret_models_crypto::PeerKeysQueryRequestBody,
    response: &arkret_models_crypto::PeerKeysQueryResponseBody,
    history: &AuthenticatedServiceResolution,
    received_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), WireError> {
    response.validate_for_request(request)?;
    let arkret_models_crypto::PeerKeysRelationshipBasis::MlsJoinReservation { reservation } =
        &request.relationship_basis
    else {
        return Err(WireError::Protocol(
            "expected reservation-scoped key lookup".into(),
        ));
    };
    let check = response
        .reservation_check
        .as_ref()
        .ok_or_else(|| WireError::Protocol("missing device check".into()))?;
    if check.checked_at < reservation.issued_at
        || check.checked_at >= reservation.expires_at
        || received_at >= reservation.expires_at
    {
        return Err(WireError::Protocol("reservation check expired".into()));
    }
    verify_claim_station_signature(
        history,
        request.destination_station_id()?,
        check.checked_at,
        &check.signature,
        &check.signing_bytes()?,
    )?;
    let key: [u8; 32] = arkret_canonical::base64url_decode(check.public_key_base64url.as_str())?
        .try_into()
        .map_err(|_| WireError::Protocol("invalid target public key".into()))?;
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &key,
        reservation.target.verification_method.as_str(),
        &reservation.signing_bytes()?,
        &reservation.signature,
    )
    .map_err(|e| WireError::Protocol(e.to_string()))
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
        return Err(WireError::Protocol(
            "claim proof differs from the recipient authority".into(),
        ));
    }
    verify_claim_station_signature(
        resolution,
        expected_issuer,
        proof.claimed_at,
        &proof.signature,
        &proof.signing_bytes()?,
    )
}

/// Verify the batch signature and every independent issuer signature before saving an outcome.
pub fn verify_keypackage_claim_outcome(
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
    resolution: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    outcome
        .validate_shape()
        .map_err(|e| WireError::Protocol(e.to_string()))?;
    verify_peer_keypackage_claim_receipt_signature(&outcome.claim_receipt, resolution)?;
    for record in &outcome.claims {
        verify_keypackage_claim_attestation(
            &record.claim_attestation,
            &outcome.claim_receipt.destination_id,
            resolution,
        )?;
    }
    Ok(())
}

/// Authenticate H at issuance and compare with this endpoint's exact retained publication.
pub fn verify_keypackage_disposal(
    proof: &arkret_wire::KeyPackageDisposalProof,
    issuer: &arkret_wire::DidCoreId,
    owner: &arkret_wire::MlsJoinSigner,
    keypackage_ref: &arkret_wire::NonEmptyString,
    history: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    if &proof.issuer_station_id != issuer
        || &proof.owner != owner
        || &proof.keypackage_ref != keypackage_ref
    {
        return Err(WireError::Protocol(
            "disposal proof differs from the original publication".into(),
        ));
    }
    verify_claim_station_signature(
        history,
        issuer,
        proof.issued_at,
        &proof.signature,
        &proof.signing_bytes()?,
    )
}

/// Verify a GC result against the retained H original and an independently verified Realm chain.
pub fn verify_mls_claim_finality(
    proof: &arkret_wire::MlsClaimFinalityProof,
    original: &arkret_wire::KeyPackageClaimAttestation,
    authority: &arkret_identity::VerifiedRealmAuthority,
    history: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    original.validate_shape()?;
    if proof.claim_attestation != *original
        || Some(authority.realm_id()) != original.intended_scope.as_realm_scope()
        || !authority.authorizes_generation_issuer_at(
            &proof.governance_station_id,
            proof.governance_generation,
            proof.checked_at,
        )
        || (proof.commit_event_ref.is_none() && proof.checked_at < original.expires_at)
    {
        return Err(WireError::Protocol(
            "claim finality differs from the retained claim, cutoff or governance tenure".into(),
        ));
    }
    verify_claim_station_signature(
        history,
        &proof.governance_station_id,
        proof.checked_at,
        &proof.signature,
        &proof.signing_bytes()?,
    )
}

fn verify_claim_station_signature(
    resolution: &AuthenticatedServiceResolution,
    issuer: &arkret_wire::DidCoreId,
    at: chrono::DateTime<chrono::Utc>,
    signature: &arkret_models_crypto::KeyOperationSignature,
    signing_bytes: &[u8],
) -> Result<(), WireError> {
    if resolution.service_kind != "station" || &resolution.service_id != issuer {
        return Err(WireError::Protocol(
            "claim signature lacks its issuer Station history".into(),
        ));
    }
    let document = arkret_identity::authenticated_service_document_at(resolution, issuer, at)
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
    verified_keypackage_consume_signing_key(receipt, expected_issuer, authenticated_resolution)
        .map(|_| ())
}

/// Validate the complete original against authenticated Station history and
/// return precisely the assertion method and Ed25519 key used to verify it.
/// The caller must independently establish the accepting Station and tenure,
/// as for [verify_peer_keypackage_consume_receipt_signature].
pub fn verified_keypackage_consume_signing_key(
    receipt: &KeyPackageConsumeReceipt,
    expected_issuer: &arkret_wire::DidCoreId,
    authenticated_resolution: &AuthenticatedServiceResolution,
) -> Result<arkret_models_crypto::KeyPackageConsumeSigningKey, WireError> {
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
    .map_err(|error| WireError::Protocol(error.to_string()))?;
    let public_key_base64url =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(key))
            .map_err(|error| WireError::Protocol(error.to_string()))?;
    Ok(arkret_models_crypto::KeyPackageConsumeSigningKey {
        verification_method: method,
        public_key_base64url,
    })
}
