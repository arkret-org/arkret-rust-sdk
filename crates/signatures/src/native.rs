//! Native proof inputs, independent of external JOSE, MLS and DID method formats.

use arkret_canonical::{base64url_decode, base64url_encode};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::VerifyingKey;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey as P256Key};

use crate::VerifierError;

/// Full input validation before admission or trust of a native Ed25519 key.
/// This is a static eligibility check, not authorization or proof of possession.
pub fn native_ed25519_key(bytes: &[u8; 32]) -> Result<VerifyingKey, VerifierError> {
    let invalid = || VerifierError::Backend("signature_verification_failed".into());
    let point = CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or_else(invalid)?;
    if point.compress().as_bytes() != bytes || point.is_small_order() || !point.is_torsion_free() {
        return Err(invalid());
    }
    VerifyingKey::from_bytes(bytes).map_err(|_| invalid())
}

pub fn sign_native_ed25519(key: &ed25519_dalek::SigningKey, bytes: &[u8]) -> String {
    base64url_encode(key.sign(bytes).to_bytes())
}

fn es256_input(payload: &[u8]) -> Vec<u8> {
    [
        arkret_wire::ES256_DETACHED_JWS_HEADER.as_bytes(),
        b".",
        payload,
    ]
    .concat()
}

/// Use only for operations that explicitly authorize the ES256 branch.
pub fn sign_es256_detached_jws(
    key: &SigningKey,
    payload: &[u8],
) -> Result<String, crate::SignerError> {
    let signature: Signature = key
        .try_sign(&es256_input(payload))
        .map_err(|e| crate::SignerError::Backend(e.to_string()))?;
    Ok(format!(
        "{}..{}",
        arkret_wire::ES256_DETACHED_JWS_HEADER,
        base64url_encode(signature.normalize_s().to_bytes())
    ))
}

pub fn verify_es256_detached_jws(
    key: &P256Key,
    payload: &[u8],
    jws: &str,
) -> Result<(), VerifierError> {
    let invalid = || VerifierError::Backend("signature_verification_failed".into());
    let (header, encoded) = jws.split_once("..").ok_or_else(invalid)?;
    if header != arkret_wire::ES256_DETACHED_JWS_HEADER
        || !arkret_wire::is_raw_ed25519_signature(encoded)
    {
        return Err(VerifierError::Encoding("schema_violation".into()));
    }
    let bytes = base64url_decode(encoded).map_err(|_| invalid())?;
    let signature = Signature::from_slice(&bytes).map_err(|_| invalid())?;
    if signature.normalize_s() != signature {
        return Err(invalid());
    }
    key.verify(&es256_input(payload), &signature)
        .map_err(|_| invalid())
}

/// First failure for the carrier projection after validating the host schema.
/// The caller resolves the method and purpose at the applicable authorization cut.
/// Key decoding is deliberately deferred until after the purpose check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OfflineProofError {
    #[error("schema_violation")]
    SchemaViolation,
    #[error("unsupported_signature_algorithm")]
    UnsupportedSignatureAlgorithm,
    #[error("signature_carrier_mismatch")]
    SignatureCarrierMismatch,
    #[error("key_purpose_mismatch")]
    KeyPurposeMismatch,
    #[error("signature_verification_failed")]
    SignatureVerificationFailed,
}

/// Verify only a registered native proof. This does not grant any operation
/// permission. P-256 public keys use the SEC1 representation in this API.
pub fn verify_native_proof(
    signature: Option<&str>,
    jws: Option<&str>,
    algorithm: &str,
    key: &[u8],
    purpose_authorized: bool,
    transcript: &[u8],
) -> Result<(), OfflineProofError> {
    use OfflineProofError::*;
    let value =
        arkret_wire::native_signature_carrier(signature, jws).map_err(|_| SchemaViolation)?;
    if !matches!(algorithm, "Ed25519" | "ES256") {
        return Err(UnsupportedSignatureAlgorithm);
    }
    if signature.is_some() != (algorithm == "Ed25519") {
        return Err(SignatureCarrierMismatch);
    }
    if !purpose_authorized {
        return Err(KeyPurposeMismatch);
    }
    if algorithm == "Ed25519" {
        crate::verify_ed25519_raw_transcript_signature(
            transcript,
            &value,
            &crate::PublicKeyMaterial::Ed25519Raw {
                bytes: key.to_vec(),
            },
        )
    } else {
        let verifying = P256Key::from_sec1_bytes(key).map_err(|_| SignatureVerificationFailed)?;
        verify_es256_detached_jws(&verifying, transcript, &value)
    }
    .map_err(|_| SignatureVerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_independent_native_vectors() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/crypto-signature-fixture.json")
                .unwrap();
        for row in fixture["vectors"].as_array().unwrap() {
            let proof = &row["proof"];
            if proof.is_null() {
                continue;
            }
            let jwk = &row["did_document_fragment"]["publicKeyJwk"];
            let mut key = base64url_decode(jwk["x"].as_str().unwrap()).unwrap();
            let algorithm = if jwk["crv"] == "P-256" {
                key.insert(0, 4);
                key.extend(base64url_decode(jwk["y"].as_str().unwrap()).unwrap());
                "ES256"
            } else {
                "Ed25519"
            };
            let binding = arkret_canonical::canonical_json_bytes(&row["binding_object"]).unwrap();
            verify_native_proof(
                proof["signature"].as_str(),
                proof["jws"].as_str(),
                algorithm,
                &key,
                true,
                &binding,
            )
            .unwrap();
            assert!(
                verify_native_proof(
                    proof["signature"].as_str(),
                    proof["jws"].as_str(),
                    algorithm,
                    &key,
                    true,
                    b"other domain"
                )
                .is_err()
            );
        }
    }

    #[test]
    fn eligibility_does_not_preempt_purpose() {
        use OfflineProofError::*;
        let raw = "A".repeat(86);
        let check = |sig, alg: &str, purpose| {
            verify_native_proof(sig, None, alg, &[0; 32], purpose, b"binding")
        };
        assert_eq!(check(None, "unknown", false), Err(SchemaViolation));
        assert_eq!(
            check(Some(raw.as_str()), "unknown", false),
            Err(UnsupportedSignatureAlgorithm)
        );
        assert_eq!(
            check(Some(raw.as_str()), "ES256", false),
            Err(SignatureCarrierMismatch)
        );
        assert_eq!(
            check(Some(raw.as_str()), "Ed25519", false),
            Err(KeyPurposeMismatch)
        );
        assert_eq!(
            check(Some(raw.as_str()), "Ed25519", true),
            Err(SignatureVerificationFailed)
        );
    }
    #[test]
    fn full_native_qualification_and_unencoded_payload() {
        assert!(native_ed25519_key(&[0; 32]).is_err());
        assert!(native_ed25519_key(&[255; 32]).is_err());
        let public = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        assert_eq!(native_ed25519_key(&public.to_bytes()).unwrap(), public);
        let key = SigningKey::from_slice(&[5; 32]).unwrap();
        let message = b"binding.\xff";
        let jws = sign_es256_detached_jws(&key, message).unwrap();
        verify_es256_detached_jws(key.verifying_key(), message, &jws).unwrap();
        assert!(verify_es256_detached_jws(key.verifying_key(), b"changed", &jws).is_err());
        assert!(
            verify_es256_detached_jws(key.verifying_key(), message, &jws.replace("..", ".x."))
                .is_err()
        );
    }
}
