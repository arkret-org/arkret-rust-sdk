//! Canonical KeyPackage write signatures.

use arkret_models_crypto::{KeyOperationSignature, RecipientMlsDurableReceipt};
use arkret_wire::{Base64UrlString, NonEmptyString};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};

#[derive(Debug, thiserror::Error)]
pub enum KeyPackageSignatureError {
    #[error("invalid verification method: {0}")]
    InvalidVerificationMethod(String),
    #[error("canonical KeyPackage signing input failed: {0}")]
    Canonical(#[from] arkret_canonical::CanonicalError),
    #[error("invalid KeyPackage signature encoding")]
    InvalidSignatureEncoding,
    #[error("KeyPackage signature verification method mismatch")]
    VerificationMethodMismatch,
    #[error("unsupported KeyPackage signature algorithm")]
    UnsupportedAlgorithm,
    #[error("KeyPackage signature verification failed")]
    VerificationFailed,
}

pub type KeyPackageSignatureResult<T> = Result<T, KeyPackageSignatureError>;

pub fn keypackage_signature_from_bytes(
    verification_method: &str,
    signature: &[u8],
) -> KeyPackageSignatureResult<KeyOperationSignature> {
    let kid = NonEmptyString::new(verification_method.to_owned())
        .map_err(|error| KeyPackageSignatureError::InvalidVerificationMethod(error.to_owned()))?;
    Signature::from_slice(signature)
        .map_err(|_| KeyPackageSignatureError::InvalidSignatureEncoding)?;
    Ok(KeyOperationSignature {
        kid,
        signature_algorithm: None,
        signature: Base64UrlString::new(URL_SAFE_NO_PAD.encode(signature))
            .expect("Ed25519 signature base64url is valid"),
    })
}

pub fn sign_keypackage_signing_input(
    signing_seed: &[u8; 32],
    verification_method: &str,
    signing_input: &[u8],
) -> KeyPackageSignatureResult<KeyOperationSignature> {
    let signing_key = SigningKey::from_bytes(signing_seed);
    let signature = signing_key.sign(signing_input);
    keypackage_signature_from_bytes(verification_method, &signature.to_bytes())
}

pub fn verify_keypackage_signing_input(
    public_key: &[u8; 32],
    expected_verification_method: &str,
    signing_input: &[u8],
    signature: &KeyOperationSignature,
) -> KeyPackageSignatureResult<()> {
    if signature.kid.as_str() != expected_verification_method {
        return Err(KeyPackageSignatureError::VerificationMethodMismatch);
    }
    if signature
        .signature_algorithm
        .as_ref()
        .is_some_and(|algorithm| algorithm.as_str() != "Ed25519")
    {
        return Err(KeyPackageSignatureError::UnsupportedAlgorithm);
    }
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature.signature.as_str())
        .map_err(|_| KeyPackageSignatureError::InvalidSignatureEncoding)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| KeyPackageSignatureError::InvalidSignatureEncoding)?;
    let verifying_key = VerifyingKey::from_bytes(public_key)
        .map_err(|_| KeyPackageSignatureError::InvalidSignatureEncoding)?;
    verifying_key
        .verify(signing_input, &signature)
        .map_err(|_| KeyPackageSignatureError::VerificationFailed)
}

pub fn sign_keypackages_consume_request(
    unsigned: &RecipientMlsDurableReceipt,
    verification_method: &str,
    signing_seed: &[u8; 32],
) -> KeyPackageSignatureResult<KeyOperationSignature> {
    unsigned
        .validate_shape()
        .map_err(|reason| arkret_canonical::CanonicalError::Protocol(reason.to_owned()))?;
    if unsigned.signature.kid.as_str() != verification_method {
        return Err(KeyPackageSignatureError::VerificationMethodMismatch);
    }
    sign_keypackage_signing_input(
        signing_seed,
        verification_method,
        &unsigned.canonical_signing_bytes()?,
    )
}

#[cfg(test)]
mod tests;
