//! Principal projection attestation signing and verification.

use arkret_canonical::Timestamp;
use arkret_models_identity::{
    PrincipalResolutionProjectionAttestation, PrincipalResolutionProjectionAttestationCore,
    PublicPrincipalResolution, W3cDidDocument,
};
use arkret_wire::{Did, DidCoreId, DidUrl, ProtocolSignature};
use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::{Ed25519DetachedJwsVerifier, PublicKeyMaterial, sign_ed25519_detached_jws};

/// Sign the Station projection attestation that makes the public
/// resolution surface verifiable without disclosing any PCR material.
pub fn sign_principal_resolution_projection_attestation(
    core: PrincipalResolutionProjectionAttestationCore,
    verification_method: DidUrl,
    signing_key: &SigningKey,
) -> arkret_wire::Result<PrincipalResolutionProjectionAttestation> {
    if core.issued_at >= core.expires_at {
        return Err(arkret_wire::WireError::Protocol(
            "projection attestation is not a positive validity window".to_owned(),
        ));
    }
    let mut attestation = PrincipalResolutionProjectionAttestation {
        proof: placeholder_proof(verification_method, core.issued_at)?,
        attestation: core,
    };
    let jws = sign_ed25519_detached_jws(signing_key, &attestation.proof_signing_bytes()?)
        .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))?;
    attestation.proof.signature = jws
        .split_once("..")
        .map(|(_, sig)| sig.to_owned())
        .ok_or_else(|| arkret_wire::WireError::Protocol("expected detached JWS".into()))?;
    Ok(attestation)
}

/// Verify a public principal resolution end to end.
///
/// The response halves are cross-bound first, then the attestation is checked
/// against the serving Station's own DID Document: an attestation that
/// verifies under some other key is not evidence about this account.
pub fn verify_public_principal_resolution(
    resolution: &PublicPrincipalResolution,
    station_document: &W3cDidDocument,
    now: Timestamp,
) -> arkret_wire::Result<VerifyingKey> {
    resolution.validate_attestation_binding()?;
    verify_full_to_core_binding(&station_document.id, &resolution.account_id.station_id)?;
    let attestation = &resolution.projection_attestation;
    if attestation.proof.created_at != attestation.attestation.issued_at {
        return Err(arkret_wire::WireError::Protocol(
            "projection attestation proof timestamp mismatch".to_owned(),
        ));
    }
    if now >= attestation.attestation.expires_at {
        return Err(arkret_wire::WireError::Protocol(
            "projection attestation is expired".to_owned(),
        ));
    }
    let evidence_digest = arkret_wire::Hash::new(arkret_canonical::canonical_sha256(
        &resolution.method_history_evidence,
    )?)?;
    if attestation.attestation.method_history_evidence_digest != evidence_digest {
        return Err(arkret_wire::WireError::Protocol(
            "projection attestation does not bind the supplied method history evidence".to_owned(),
        ));
    }
    verify_document_signature(
        station_document,
        &attestation.proof,
        &attestation.proof_signing_bytes()?,
        "invalid principal resolution projection attestation proof",
    )
}

pub fn verify_full_to_core_binding(
    did: &Did,
    expected_service_id: &DidCoreId,
) -> arkret_wire::Result<()> {
    let projected = arkret_wire::project_did_to_core_id(did)?;
    if &projected != expected_service_id {
        return Err(arkret_wire::WireError::Protocol(
            "did does not project to expected service core id".to_owned(),
        ));
    }
    Ok(())
}

/// Verify an object-family payload binding using an already accepted CURRENT
/// service DID document. This does not resolve or establish that document's trust.
pub fn verify_service_payload_proof(
    expected_service_id: &DidCoreId,
    document: &W3cDidDocument,
    proof: &arkret_wire::PayloadProof,
    binding_bytes: &[u8],
) -> arkret_wire::Result<VerifyingKey> {
    verify_full_to_core_binding(&document.id, expected_service_id)?;
    proof.validate_production()?;
    let prefix = format!("{}#", document.id);
    if !proof
        .verification_method
        .as_str()
        .strip_prefix(&prefix)
        .is_some_and(|fragment| !fragment.is_empty() && !fragment.contains(['/', '?', '#']))
    {
        return Err(arkret_wire::WireError::Protocol(
            "payload proof controller differs from current service DID".into(),
        ));
    }
    let effective_jws = proof.effective_detached_jws()?;
    verify_document_detached_jws(
        document,
        &proof.verification_method,
        &effective_jws,
        binding_bytes,
        "invalid service payload proof",
    )
}

fn placeholder_proof(
    verification_method: DidUrl,
    created_at: Timestamp,
) -> arkret_wire::Result<ProtocolSignature> {
    Ok(ProtocolSignature {
        verification_method,
        created_at,
        signature: "A".repeat(86),
    })
}

fn verify_document_signature(
    document: &W3cDidDocument,
    proof: &ProtocolSignature,
    signing_bytes: &[u8],
    invalid_message: &str,
) -> arkret_wire::Result<VerifyingKey> {
    let effective_jws = proof.effective_detached_jws()?;
    verify_document_detached_jws(
        document,
        &proof.verification_method,
        &effective_jws,
        signing_bytes,
        invalid_message,
    )
}

/// MIMI directory proofs sign the complete canonical binding directly.
pub fn verify_provider_directory_signature(
    expected: &DidCoreId,
    document: &W3cDidDocument,
    method: &DidUrl,
    signature: &str,
    bytes: &[u8],
) -> arkret_wire::Result<()> {
    verify_full_to_core_binding(&document.id, expected)?;
    if !method.as_str().starts_with(&format!("{}#", document.id)) {
        return Err(arkret_wire::WireError::Protocol(
            "unexpected directory signer".into(),
        ));
    }
    require_assertion_method(document, method)?;
    let value = lookup_key_material(document, method)?;
    crate::proof::verify_ed25519_raw_transcript_signature(
        bytes,
        signature,
        &PublicKeyMaterial::Ed25519Multibase { value },
    )
    .map_err(|e| arkret_wire::WireError::Protocol(e.to_string()))
}

fn verify_document_detached_jws(
    document: &W3cDidDocument,
    verification_method: &DidUrl,
    detached_jws: &str,
    signing_bytes: &[u8],
    invalid_message: &str,
) -> arkret_wire::Result<VerifyingKey> {
    require_assertion_method(document, verification_method)?;
    let material = lookup_key_material(document, verification_method)?;
    let bytes = PublicKeyMaterial::Ed25519Multibase { value: material }
        .ed25519_bytes()
        .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))?;
    let key = VerifyingKey::from_bytes(&bytes)
        .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))?;
    Ed25519DetachedJwsVerifier::new()
        .verify_detached_jws(
            detached_jws,
            signing_bytes,
            &PublicKeyMaterial::Ed25519Raw {
                bytes: key.to_bytes().to_vec(),
            },
        )
        .map_err(|_| arkret_wire::WireError::Protocol(invalid_message.to_owned()))?;
    Ok(key)
}

fn lookup_key_material(document: &W3cDidDocument, method: &DidUrl) -> arkret_wire::Result<String> {
    let full = method.as_str();
    let fragment = full
        .split_once('#')
        .map(|(_, fragment)| format!("#{fragment}"));
    document
        .verification_methods
        .get(full)
        .or_else(|| {
            fragment
                .as_ref()
                .and_then(|key| document.verification_methods.get(key))
        })
        .or_else(|| {
            fragment.as_deref().and_then(|key| {
                document
                    .verification_methods
                    .get(key.trim_start_matches('#'))
            })
        })
        .cloned()
        .ok_or_else(|| {
            arkret_wire::WireError::Protocol(
                "service resolution proof key is absent from DID document".to_owned(),
            )
        })
}

fn require_assertion_method(document: &W3cDidDocument, method: &DidUrl) -> arkret_wire::Result<()> {
    let methods = document
        .raw_properties
        .get("assertionMethod")
        .and_then(serde_json::Value::as_array)
        .or_else(|| {
            document
                .raw_properties
                .get("assertion_methods")
                .and_then(serde_json::Value::as_array)
        });
    let Some(methods) = methods else {
        return Err(arkret_wire::WireError::Protocol(
            "service DID document has no assertionMethod relationship".to_owned(),
        ));
    };
    let full = method.as_str();
    let relative = full
        .split_once('#')
        .map(|(_, fragment)| format!("#{fragment}"));
    if !methods
        .iter()
        .filter_map(|item| {
            item.as_str().or_else(|| {
                item.get("verification_method")
                    .or_else(|| item.get("id"))
                    .and_then(serde_json::Value::as_str)
            })
        })
        .any(|item| item == full || relative.as_deref().is_some_and(|relative| item == relative))
    {
        return Err(arkret_wire::WireError::Protocol(
            "service resolution proof key is not an assertionMethod".to_owned(),
        ));
    }
    Ok(())
}
