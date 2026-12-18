//! Historical Station signature verification against authenticated DID evidence.

use arkret_models_identity::{AuthenticatedServiceResolution, W3cDidDocument};
use arkret_wire::{DidCoreId, DidUrl, WireError};

pub fn verify_station_signature(
    station_id: &DidCoreId,
    signed_at: chrono::DateTime<chrono::Utc>,
    signature: &arkret_models_crypto::KeyOperationSignature,
    signing_bytes: &[u8],
    resolution: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    if &resolution.service_id != station_id {
        return Err(WireError::Protocol(
            "Station signature resolution belongs to another Station".to_owned(),
        ));
    }
    if resolution.service_kind != "station" {
        return Err(WireError::Protocol(
            "Station signature resolution is not a Station".to_owned(),
        ));
    }
    let document = crate::authenticated_service_document_at(resolution, station_id, signed_at)
        .map_err(|error| WireError::Protocol(error.to_string()))?;
    verify_station_signature_in_document(signature, signing_bytes, &document)
}

pub fn verify_station_signature_in_document(
    signature: &arkret_models_crypto::KeyOperationSignature,
    signing_bytes: &[u8],
    document: &W3cDidDocument,
) -> Result<(), WireError> {
    let verification_method = DidUrl::new(signature.kid.as_str().to_owned())
        .map_err(|error| WireError::Protocol(error.to_owned()))?;
    crate::validate_verification_method_relationship(
        document,
        &verification_method,
        &document.id,
        crate::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| WireError::Protocol(error.to_string()))?;
    let public_key = crate::public_key_material_from_document(document, &verification_method)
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
