//! Pure original-signature checks for the existing recovery cleanup carriers.
//! Native episode, scope, inventory and monotonic-fence admission remain with
//! the owning Stations; successful cryptography never substitutes those facts.

use arkret_canonical::Timestamp;
use arkret_models_crypto::{
    ContentRecoveryScopeCleanupResponseBody, ContentRecoveryScopeCleanupSelfResponseBody,
    ContentScopeRetirementProof, ContentScopeRetirementSigningKey, KeyOperationSignature,
};
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_models_kernel::content_history::ContentRecoveryScopeCleanupInline;
use arkret_wire::{DidCoreId, DidUrl, Hash};

use crate::{IdentityError, Result, VerifiedRealmAuthority};

fn invalid(detail: impl std::fmt::Display) -> IdentityError {
    arkret_wire::WireError::ProtocolCode {
        code: arkret_wire::ErrorCode::SignatureInvalid,
        message: format!("scope cleanup {detail}"),
    }
    .into()
}

/// Verify the original owning Station signature independently of the Event producer.
pub fn verify_mls_recovery_source(
    source: &arkret_models_kernel::content_history::ContentRecoverySource,
) -> Result<()> {
    let attestation = &source.attestation;
    let account = attestation
        .replacement
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("recovery source has no Account"))?;
    verify_signature(
        &source.origin_resolution,
        &account.station_id,
        attestation.attested_at,
        &attestation.verification_method,
        &attestation.signature,
        &source.signing_payload_bytes().map_err(invalid)?,
    )?;
    Ok(())
}

fn verify_signature(
    resolution: &AuthenticatedServiceResolution,
    owner: &DidCoreId,
    at: Timestamp,
    method: &DidUrl,
    signature: &KeyOperationSignature,
    input: &[u8],
) -> Result<[u8; 32]> {
    if resolution.service_kind != "station"
        || &resolution.service_id != owner
        || signature.kid.as_str() != method.as_str()
    {
        return Err(invalid("original Station or method differs"));
    }
    let document =
        crate::authenticated_service_document_at(resolution, owner, at).map_err(invalid)?;
    let service: arkret_models_identity::service_identity::ServiceDidDocument =
        serde_json::from_value(serde_json::to_value(&document).map_err(invalid)?)
            .map_err(invalid)?;
    service
        .validate_service_kind(&arkret_wire::ServiceKind::Station)
        .map_err(invalid)?;
    crate::validate_verification_method_relationship(
        &document,
        method,
        &document.id,
        crate::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(invalid)?;
    let key = crate::public_key_material_from_document(&document, method)
        .map_err(invalid)?
        .ed25519_bytes()
        .map_err(invalid)?;
    if !arkret_signatures::proof::verify_detached_ed25519_signature(
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: key.to_vec(),
        },
        input,
        signature.signature.as_str(),
    ) {
        return Err(invalid("original Ed25519 signature differs"));
    }
    Ok(key)
}

/// Check original H history/signature and the actual authenticated transport
/// roles. The caller repeats the source window after native lock waits.
pub fn verify_content_recovery_scope_cleanup_source(
    source: &ContentRecoveryScopeCleanupInline,
    authenticated_source: &DidCoreId,
    destination: &DidCoreId,
    now: Timestamp,
) -> Result<()> {
    source.validate().map_err(invalid)?;
    verify_content_recovery_scope_cleanup_finalize(
        &source.finalize(),
        authenticated_source,
        destination,
        now,
    )
}

/// Verify a confirmation before consulting an already qualified durable census.
pub fn verify_content_recovery_scope_cleanup_finalize(
    source: &arkret_models_kernel::content_history::ContentRecoveryScopeCleanupFinalize,
    authenticated_source: &DidCoreId,
    destination: &DidCoreId,
    now: Timestamp,
) -> Result<()> {
    source.validate().map_err(invalid)?;
    let attestation = &source.attestation;
    let account = attestation
        .replacement
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("source has no full Account"))?;
    if &account.station_id != authenticated_source
        || &attestation.destination_service_id != destination
        || !arkret_wire::ProtocolTimeToleranceScenario::ContentCleanup.accepts_window(
            attestation.attested_at,
            attestation.expires_at,
            now,
        )
    {
        return Err(invalid(
            "transport role, destination or source window differs",
        ));
    }
    verify_signature(
        &source.origin_resolution,
        authenticated_source,
        attestation.attested_at,
        &attestation.verification_method,
        &attestation.signature,
        &attestation.signing_bytes().map_err(invalid)?,
    )?;
    Ok(())
}

/// Verify the original historical proof separately from the current delivery.
/// Current governance must come from the caller's independently verified fresh
/// authority bundle. This proves signatures, not actual native import/erasure.
pub fn verify_content_scope_cleanup_delivery(
    response: &ContentRecoveryScopeCleanupResponseBody,
    source: &ContentRecoveryScopeCleanupInline,
    original_resolution: Option<&AuthenticatedServiceResolution>,
    delivery_resolution: Option<&AuthenticatedServiceResolution>,
    authority: &VerifiedRealmAuthority,
    now: Timestamp,
) -> Result<ContentRecoveryScopeCleanupSelfResponseBody> {
    if source
        .attestation
        .inventory_entry
        .effective_scope
        .realm_id()
        != Some(authority.realm_id())
        || authority
            .current_assertion_expires_at()
            .is_none_or(|expires| expires <= now)
    {
        return Err(invalid("delivery has no fresh exact Realm authority"));
    }
    verify_delivery(
        response,
        source,
        original_resolution,
        delivery_resolution,
        authority.current_service_id(),
        now,
        |service, generation, at| {
            authority.authority_service_at(generation) == Some(service)
                && authority.authorizes_generation_issuer_at(service, generation, at)
        },
        authority.current_generation(),
    )
}

/// Verify a private Sidecar retirement at its fixed local home. The source
/// project's authority and successor history never govern this stream.
pub fn verify_private_content_scope_cleanup_delivery(
    response: &ContentRecoveryScopeCleanupResponseBody,
    source: &ContentRecoveryScopeCleanupInline,
    original_resolution: Option<&AuthenticatedServiceResolution>,
    delivery_resolution: Option<&AuthenticatedServiceResolution>,
    home: &DidCoreId,
    now: Timestamp,
) -> Result<ContentRecoveryScopeCleanupSelfResponseBody> {
    if !matches!(
        source.attestation.inventory_entry.effective_scope,
        arkret_wire::ScopeRef::Realm { .. }
    ) || source
        .attestation
        .replacement
        .actor_id
        .as_account_id()
        .is_none_or(|a| &a.station_id != home)
        || matches!(response,ContentRecoveryScopeCleanupResponseBody::Retired(retired) if matches!(retired.cleanup.retirement_proof,ContentScopeRetirementProof::Terminated{..}))
    {
        return Err(invalid(
            "private recovery requires its home and an independent removal",
        ));
    }
    verify_delivery(
        response,
        source,
        original_resolution,
        delivery_resolution,
        home,
        now,
        |service, generation, _| service == home && generation == 0,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_delivery(
    response: &ContentRecoveryScopeCleanupResponseBody,
    source: &ContentRecoveryScopeCleanupInline,
    original_resolution: Option<&AuthenticatedServiceResolution>,
    delivery_resolution: Option<&AuthenticatedServiceResolution>,
    current: &DidCoreId,
    now: Timestamp,
    authorized: impl Fn(&DidCoreId, u64, Timestamp) -> bool,
    generation: u64,
) -> Result<ContentRecoveryScopeCleanupSelfResponseBody> {
    let account = source
        .attestation
        .replacement
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("source has no full Account"))?;
    verify_content_recovery_scope_cleanup_source(source, &account.station_id, current, now)?;
    response
        .validate_for_source(&source.attestation)
        .map_err(invalid)?;
    let ContentRecoveryScopeCleanupResponseBody::Retired(result) = response else {
        return Ok(ContentRecoveryScopeCleanupSelfResponseBody {
            delivery: response.try_into().map_err(invalid)?,
            attestor_signing_key: None,
        });
    };
    let proof = &result.cleanup.retirement_proof;
    let (ContentScopeRetirementProof::Removed {
        governance_station_id,
        governance_generation,
        attested_at,
        verification_method,
        ..
    }
    | ContentScopeRetirementProof::Terminated {
        governance_station_id,
        governance_generation,
        attested_at,
        verification_method,
        ..
    }) = proof;
    if !authorized(governance_station_id, *governance_generation, *attested_at)
        || !arkret_wire::ProtocolTimeToleranceScenario::ContentRetirement
            .accepts_at(*attested_at, now)
    {
        return Err(invalid(
            "original proof is outside its historical governing tenure",
        ));
    }
    let (ContentScopeRetirementProof::Removed { signature, .. }
    | ContentScopeRetirementProof::Terminated { signature, .. }) = proof;
    let original_key = verify_signature(
        original_resolution.ok_or_else(|| invalid("original proof Service history is absent"))?,
        governance_station_id,
        *attested_at,
        verification_method,
        signature,
        &proof.signing_bytes().map_err(invalid)?,
    )?;
    let delivery = &result.delivery_attestation;
    if &delivery.governance_station_id != current
        || delivery.governance_generation != generation
        || !authorized(
            &delivery.governance_station_id,
            delivery.governance_generation,
            delivery.attested_at,
        )
        || !arkret_wire::ProtocolTimeToleranceScenario::ContentDelivery.accepts_window(
            delivery.attested_at,
            delivery.expires_at,
            now,
        )
    {
        return Err(invalid("delivery is not live current governance"));
    }
    let _delivery_key = verify_signature(
        delivery_resolution.ok_or_else(|| invalid("current delivery Service history is absent"))?,
        &delivery.governance_station_id,
        delivery.attested_at,
        &delivery.verification_method,
        &delivery.signature,
        &delivery.signing_bytes().map_err(invalid)?,
    )?;
    Ok(ContentRecoveryScopeCleanupSelfResponseBody {
        delivery: response.try_into().map_err(invalid)?,
        attestor_signing_key: Some(ContentScopeRetirementSigningKey {
            proof_digest: Hash::new(arkret_canonical::canonical_sha256(proof)?)?,
            verification_method: verification_method.clone(),
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(original_key),
            )
            .map_err(invalid)?,
        }),
    })
}

#[cfg(test)]
#[path = "content_scope_cleanup/source_tests.rs"]
mod source_tests;

#[cfg(test)]
pub(crate) fn original_cleanup_source_for_delivery_test(
    at: Timestamp,
) -> ContentRecoveryScopeCleanupInline {
    source_tests::original_source_at(Some(at))
}
