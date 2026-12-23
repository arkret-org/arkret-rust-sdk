//! Complete method-native verification for retained service signer evidence.

use arkret_canonical::Timestamp;
use arkret_models_identity::{
    AuthenticatedServiceResolution, DidBindingEvidenceKind, DidBindingEvidenceReceipt,
    DidBindingMethodProof, DidBindingMethodProofKind, DidBindingWitness, PublicPrincipalResolution,
    ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence, ServiceMethodState,
    ServiceResolutionProjection, W3cDidDocument,
};
use arkret_wire::{Did, DidCoreId, Hash, WireError, project_did_to_core_id};
use serde_json::Value;

use crate::{
    DidKeyResolver, DidResolver as _, IdentityError, Result,
    verify_did_webvh_v1_chain_and_witness_records,
};

/// Verify the recipient Station's acceptance against authenticated method
/// history, independently of the HTTPS origin. Callers resolve the current
/// Station route first. Only the scanning client has the original token.
pub fn verify_principal_locator(
    locator: &arkret_models_kernel::governance::invite_addressing::PrincipalLocator,
    expected: &arkret_wire::AccountId,
    resolution: &AuthenticatedServiceResolution,
    token: Option<&str>,
    now: Timestamp,
) -> Result<()> {
    use arkret_models_kernel::governance::invite_addressing::PrincipalLocatorProofPurpose;
    let invalid = || IdentityError::Protocol("invalid principal locator acceptance".into());
    locator.validate_minimal().map_err(wire)?;
    if &locator.account_id != expected
        || !arkret_wire::ProtocolTimeToleranceScenario::PrincipalLocator
            .accepts_at(locator.issued_at, now)
        || now >= locator.expires_at
        || resolution.service_kind != "station"
        || resolution.service_id != expected.station_id || token.is_some_and(|t| {
        arkret_models_kernel::governance::invite_addressing::InviteLocatorResolveRequestBody::new(t)
            .validate_minimal()
            .is_err()
            || arkret_canonical::sha256_digest(t.as_bytes()) != locator.locator_ref_digest.as_str()
    }) {
        return Err(invalid());
    }
    verify_authenticated_service_resolution_history(resolution, &expected.station_id, now)?;
    for entry in &locator.proofs {
        let proof = &entry.proof;
        if entry.proof_purpose != PrincipalLocatorProofPurpose::RecipientServiceAcceptance
            || proof.proof_purpose.is_some()
            || proof.created_at < locator.issued_at
            || !arkret_wire::ProtocolTimeToleranceScenario::LocatorProof
                .accepts_at(proof.created_at, now)
            || proof.created_at >= locator.expires_at
        {
            return Err(invalid());
        }
        let document =
            authenticated_service_document_at(resolution, &expected.station_id, proof.created_at)?;
        crate::validate_verification_method_relationship(
            &document,
            &proof.verification_method,
            &document.id,
            crate::DidVerificationRelationship::AssertionMethod,
        )
        .map_err(|_| invalid())?;
        let key = crate::resolve_verification_method_key_from_document(
            &document,
            proof.verification_method.as_str(),
        )
        .map_err(|_| invalid())?;
        let transcript = locator.proof_signing_bytes(proof).map_err(wire)?;
        arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
            &transcript,
            proof.signature.as_deref().ok_or_else(invalid)?,
            &key.public_key,
        )
        .map_err(|_| invalid())?;
    }
    Ok(())
}

/// Build and verify the complete retained WebVH resolution closure served by
/// the open service-resolution operation.
pub fn build_authenticated_webvh_service_resolution(
    service_id: DidCoreId,
    service_kind: String,
    normalized_did_document: W3cDidDocument,
    log_entries: Vec<Value>,
    witness_records: Vec<Value>,
    now: Timestamp,
) -> Result<AuthenticatedServiceResolution> {
    let method_history_evidence = build_webvh_method_history_evidence(
        &normalized_did_document,
        log_entries,
        witness_records,
    )?;
    let resolution = AuthenticatedServiceResolution {
        service_id,
        service_kind,
        method_history_evidence,
        normalized_did_document: normalized_did_document.try_into()?,
    };
    let expected_service_id = resolution.service_id.clone();
    verify_authenticated_service_resolution_history(&resolution, &expected_service_id, now)?;
    Ok(resolution)
}

/// Project the existing complete WebVH evidence carrier from method-native
/// originals. This projection is not current authorization: callers must
/// verify the history and independently establish their current source.
pub fn build_webvh_method_history_evidence(
    normalized_did_document: &W3cDidDocument,
    log_entries: Vec<Value>,
    witness_records: Vec<Value>,
) -> Result<ResolutionMethodHistoryEvidence> {
    if normalized_did_document.id.method() != "webvh" {
        return Err(IdentityError::Protocol(
            "WebVH service resolution builder received a different DID method or document"
                .to_owned(),
        ));
    }
    let first_version = version_id(log_entries.first().ok_or_else(|| {
        IdentityError::Protocol("WebVH signer evidence has no log entries".to_owned())
    })?)?;
    let last_version = version_id(
        log_entries
            .last()
            .expect("non-empty WebVH log checked above"),
    )?;
    let first_history_head = history_head(
        log_entries
            .first()
            .expect("non-empty WebVH log checked above"),
    )?;
    let last_history_head = history_head(
        log_entries
            .last()
            .expect("non-empty WebVH log checked above"),
    )?;
    let verified = verify_did_webvh_v1_chain_and_witness_records(
        &normalized_did_document.id,
        &log_entries,
        &witness_records,
    )
    .map_err(|e| IdentityError::Protocol(e.to_string()))?;
    let witnesses = terminal_witnesses(&verified)?;
    let witness_proofs_digest = Hash::new(arkret_canonical::canonical_sha256(&witness_records)?)
        .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    let document_digest = crate::document_canonical_digest(normalized_did_document)
        .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    let evidence = ResolutionMethodHistoryEvidence::WebvhLog {
        boundary: ResolutionMethodEvidenceBoundary {
            from_method_history_head: first_history_head,
            from_version_id: first_version,
            to_method_history_head: last_history_head.clone(),
            to_version_id: last_version,
        },
        evidence: DidBindingEvidenceReceipt {
            kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
            method: "webvh".to_owned(),
            document_digest,
            method_proofs: vec![DidBindingMethodProof {
                kind: DidBindingMethodProofKind::WebvhLog,
                history_head: last_history_head,
                witnesses,
                witness_proofs_digest,
            }],
        },
        log_entries,
        witness_records,
    };
    evidence.validate_shape().map_err(wire)?;
    Ok(evidence)
}

/// Build immutable service history directly from the did:key identifier.
/// No resolver projection or caller-supplied document becomes a trust root.
pub fn build_authenticated_did_key_service_resolution(
    service_id: DidCoreId,
    service_kind: String,
    did: Did,
    now: Timestamp,
) -> Result<AuthenticatedServiceResolution> {
    if did.method() != "key" {
        return Err(IdentityError::Protocol(
            "immutable service expansion requires did:key".to_owned(),
        ));
    }
    let document = DidKeyResolver::new().resolve_did(&did)?.document;
    let head = arkret_canonical::sha256_digest(did.as_str().as_bytes());
    let version = format!(
        "synthetic-did-sha256:{}",
        head.trim_start_matches("sha256:")
    );
    let resolution = AuthenticatedServiceResolution {
        service_id,
        service_kind,
        method_history_evidence: ResolutionMethodHistoryEvidence::DidKeyExpansion {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: head.clone(),
                from_version_id: version.clone(),
                to_method_history_head: head,
                to_version_id: version,
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "key".to_owned(),
                document_digest: arkret_models_identity::normalized_did_document_digest(&document)
                    .map_err(wire)?,
                method_proofs: Vec::new(),
            },
        },
        normalized_did_document: document.try_into()?,
    };
    verify_authenticated_service_resolution_history(&resolution, &resolution.service_id, now)?;
    Ok(resolution)
}

/// Build current no-history evidence from a DID document independently verified by the adapter.
pub fn build_authenticated_did_web_service_resolution(
    service_id: DidCoreId,
    service_kind: String,
    normalized_did_document: W3cDidDocument,
    now: Timestamp,
) -> Result<AuthenticatedServiceResolution> {
    if normalized_did_document.id.method() != "web" {
        return Err(IdentityError::Protocol(
            "did:web service resolution requires a did:web document".to_owned(),
        ));
    }
    let digest = arkret_models_identity::normalized_did_document_digest(&normalized_did_document)
        .map_err(wire)?;
    let version = format!(
        "synthetic-jcs-sha256:{}",
        digest.as_str().trim_start_matches("sha256:")
    );
    let resolution = AuthenticatedServiceResolution {
        service_id,
        service_kind,
        method_history_evidence: ResolutionMethodHistoryEvidence::DidWebDocument {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: digest.to_string(),
                from_version_id: version.clone(),
                to_method_history_head: digest.to_string(),
                to_version_id: version,
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "web".to_owned(),
                document_digest: digest,
                method_proofs: Vec::new(),
            },
        },
        normalized_did_document: normalized_did_document.try_into()?,
    };
    resolution
        .validate_shape(&resolution.service_id, now)
        .map_err(wire)?;
    Ok(resolution)
}

/// Verify a retained service resolution without consulting a current DID
/// resolver. WebVH consumes the complete retained log and witness records;
/// did:key is reconstructed from the identifier; mutable did:web is rejected.
pub fn verify_authenticated_service_resolution_history(
    resolution: &AuthenticatedServiceResolution,
    expected_service_id: &DidCoreId,
    now: Timestamp,
) -> Result<()> {
    verified_service_history(resolution, expected_service_id, now).map(|_| ())
}

fn verified_service_history(
    resolution: &AuthenticatedServiceResolution,
    expected_service_id: &DidCoreId,
    now: Timestamp,
) -> Result<Option<crate::VerifiedDidWebvhLog>> {
    resolution
        .validate_shape(expected_service_id, now)
        .map_err(wire)?;
    let did = &resolution.normalized_did_document.id;
    if resolution.service_kind == "station" && did.method() != "webvh" {
        return Err(IdentityError::Protocol(
            "Station history requires did:webvh".to_owned(),
        ));
    }
    let coordinates = resolution.method_history_evidence.boundary();
    match &resolution.method_history_evidence {
        ResolutionMethodHistoryEvidence::WebvhLog {
            boundary,
            evidence,
            log_entries,
            witness_records,
            ..
        } => {
            return verify_account_webvh_log(
                did,
                &resolution.normalized_did_document,
                boundary,
                evidence,
                log_entries,
                witness_records,
                (
                    &coordinates.to_method_history_head,
                    &coordinates.to_version_id,
                ),
            )
            .map(Some);
        }
        ResolutionMethodHistoryEvidence::DidKeyExpansion { boundary, .. } => {
            let expected_head = arkret_canonical::sha256_digest(did.as_str().as_bytes());
            let expected_version = format!(
                "synthetic-did-sha256:{}",
                expected_head.trim_start_matches("sha256:")
            );
            if did.method() != "key"
                || boundary.from_method_history_head != boundary.to_method_history_head
                || boundary.from_version_id != boundary.to_version_id
                || boundary.to_method_history_head != expected_head
                || boundary.to_version_id != expected_version
            {
                return Err(IdentityError::Protocol(
                    "did:key service resolution boundary mismatch".to_owned(),
                ));
            }
            let expected = DidKeyResolver::new().resolve_did(did)?.document;
            require_same_document(&expected, &resolution.normalized_did_document)?;
        }
        ResolutionMethodHistoryEvidence::DidWebDocument { .. } => {
            return Err(IdentityError::Protocol(
                "mutable did:web cannot be retained as historical service signer evidence"
                    .to_owned(),
            ));
        }
    }
    Ok(None)
}

/// Verify the complete public principal-resolution closure and return the
/// accepted projection.
///
/// The Station resolution authenticates the projection attester. The
/// separately resolved principal document and the response's method-history
/// evidence authenticate the projected DID and its exact method head.
/// Callers must not persist `resolution_projection` before this function
/// succeeds.
pub fn verify_public_principal_resolution_history(
    resolution: &PublicPrincipalResolution,
    station_resolution: &AuthenticatedServiceResolution,
    principal_document: &W3cDidDocument,
    now: Timestamp,
) -> Result<arkret_models_identity::PrincipalResolutionProjection> {
    verify_authenticated_service_resolution_history(
        station_resolution,
        &resolution.account_id.station_id,
        now,
    )?;
    let station_document = authenticated_service_document_at(
        station_resolution,
        &resolution.account_id.station_id,
        resolution.projection_attestation.attestation.issued_at,
    )?;
    arkret_signatures::service_resolution::verify_public_principal_resolution(
        resolution,
        &station_document,
        now,
    )
    .map_err(wire)?;

    let projection = &resolution.resolution_projection;
    if project_did_to_core_id(&projection.did)
        .map_err(|error| WireError::Protocol(error.to_string()))?
        != resolution.account_id.principal_id
        || principal_document.id != projection.did
        || projection.updated_at > resolution.projection_attestation.attestation.issued_at
    {
        return Err(WireError::Protocol(
            "principal resolution projection does not bind its identity document".to_owned(),
        )
        .into());
    }
    let evidence = &resolution.method_history_evidence;
    evidence.validate_shape().map_err(wire)?;
    let boundary = evidence.boundary();
    if boundary.from_method_history_head != projection.method_history_head
        || boundary.to_method_history_head != projection.method_history_head
        || boundary.from_version_id != projection.version_id
        || boundary.to_version_id != projection.version_id
    {
        return Err(WireError::Protocol(
            "principal resolution method-history boundary differs from the projection".to_owned(),
        )
        .into());
    }
    let document_digest = crate::document_canonical_digest(principal_document)
        .map_err(|error| WireError::Protocol(error.to_string()))?;
    if evidence.evidence().document_digest != document_digest {
        return Err(WireError::Protocol(
            "principal resolution evidence binds a different DID document".to_owned(),
        )
        .into());
    }

    match evidence {
        ResolutionMethodHistoryEvidence::WebvhLog {
            evidence,
            log_entries,
            witness_records,
            ..
        } => {
            let first = log_entries.first().ok_or_else(|| {
                WireError::Protocol("principal WebVH resolution has no log entries".to_owned())
            })?;
            let complete_boundary = ResolutionMethodEvidenceBoundary {
                from_method_history_head: history_head(first)?,
                from_version_id: version_id(first)?,
                to_method_history_head: projection.method_history_head.clone(),
                to_version_id: projection.version_id.clone(),
            };
            verify_webvh_history(
                &projection.did,
                principal_document,
                &complete_boundary,
                evidence,
                log_entries,
                witness_records,
                (&projection.method_history_head, &projection.version_id),
            )?;
        }
        ResolutionMethodHistoryEvidence::DidKeyExpansion { .. } => {
            if projection.did.method() != "key" {
                return Err(WireError::Protocol(
                    "did:key evidence was supplied for another DID method".to_owned(),
                )
                .into());
            }
            let expected = DidKeyResolver::new().resolve_did(&projection.did)?.document;
            require_same_document(&expected, principal_document)?;
            verify_synthetic_projection_coordinates(
                projection,
                &Hash::new(arkret_canonical::sha256_digest(
                    projection.did.as_str().as_bytes(),
                ))
                .map_err(|error| WireError::Protocol(error.to_string()))?,
                "synthetic-did-sha256:",
            )?;
        }
        ResolutionMethodHistoryEvidence::DidWebDocument { .. } => {
            if projection.did.method() != "web" {
                return Err(WireError::Protocol(
                    "did:web evidence was supplied for another DID method".to_owned(),
                )
                .into());
            }
            verify_synthetic_projection_coordinates(
                projection,
                &document_digest,
                "synthetic-jcs-sha256:",
            )?;
        }
    }
    Ok(projection.clone())
}

/// Verify a public principal resolution whose method evidence is sufficient to
/// reconstruct the current document without another network lookup.
///
/// `did:webvh` carries its complete log and `did:key` is self-certifying.
/// Mutable `did:web` deliberately requires the caller to obtain the current
/// document independently and use [`verify_public_principal_resolution_history`].
pub fn verify_embedded_public_principal_resolution_history(
    resolution: &PublicPrincipalResolution,
    station_resolution: &AuthenticatedServiceResolution,
    now: Timestamp,
) -> Result<(
    arkret_models_identity::PrincipalResolutionProjection,
    W3cDidDocument,
)> {
    let projection = &resolution.resolution_projection;
    let document = match &resolution.method_history_evidence {
        ResolutionMethodHistoryEvidence::WebvhLog {
            log_entries,
            witness_records,
            ..
        } => {
            let verified = verify_did_webvh_v1_chain_and_witness_records(
                &projection.did,
                log_entries,
                witness_records,
            )
            .map_err(|error| WireError::Protocol(error.to_string()))?;
            serde_json::from_value(verified.log.head_state).map_err(|error| {
                WireError::Protocol(format!("invalid principal WebVH head document: {error}"))
            })?
        }
        ResolutionMethodHistoryEvidence::DidKeyExpansion { .. } => {
            DidKeyResolver::new().resolve_did(&projection.did)?.document
        }
        ResolutionMethodHistoryEvidence::DidWebDocument { .. } => {
            return Err(WireError::Protocol(
                "did:web public resolution requires an independently fetched current document"
                    .to_owned(),
            )
            .into());
        }
    };
    let projection =
        verify_public_principal_resolution_history(resolution, station_resolution, &document, now)?;
    Ok((projection, document))
}

#[cfg(test)]
mod immutable_service_history_tests {
    use super::*;

    #[test]
    fn immutable_service_expansion_selects_only_its_actual_identifier_key() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[147; 32]);
        let multibase =
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
        let did = Did::new(format!("did:key:{multibase}")).unwrap();
        let service = project_did_to_core_id(&did).unwrap();
        let at = "2026-10-18T00:00:00Z".parse().unwrap();
        let resolution = build_authenticated_did_key_service_resolution(
            service.clone(),
            "applet_service".to_owned(),
            did.clone(),
            at,
        )
        .unwrap();
        let mut station = resolution.clone();
        station.service_kind = "station".to_owned();
        assert!(verify_authenticated_service_resolution_history(&station, &service, at).is_err());
        let historical = authenticated_service_document_at(&resolution, &service, at).unwrap();
        let method = arkret_wire::DidUrl::new(format!("{did}#{multibase}")).unwrap();
        let material = crate::public_key_material_from_document(&historical, &method).unwrap();
        assert_eq!(
            material.ed25519_bytes().unwrap(),
            *key.verifying_key().as_bytes()
        );
        let other = Did::new(format!(
            "did:key:{}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                ed25519_dalek::SigningKey::from_bytes(&[148; 32])
                    .verifying_key()
                    .as_bytes()
            )
        ))
        .unwrap();
        assert!(
            build_authenticated_did_key_service_resolution(
                project_did_to_core_id(&other).unwrap(),
                "applet_service".to_owned(),
                did,
                at,
            )
            .is_err()
        );
        assert!(
            build_authenticated_did_key_service_resolution(
                service,
                "applet_service".to_owned(),
                Did::new("did:web:mutable.arkret.org").unwrap(),
                at,
            )
            .is_err()
        );
    }
}

mod history;
pub use history::*;
mod station;
pub use station::VerifiedStationHistory;
