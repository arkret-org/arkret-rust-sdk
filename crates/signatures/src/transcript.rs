//! Ed25519 key custody. Protocol adapters construct the bytes before dispatch.
//! A handle identifies one immutable key version throughout its lifetime.
use std::future::Future;
use std::pin::Pin;

use crate::SignerError;

#[cfg(not(target_arch = "wasm32"))]
pub type SignatureFuture<'a> =
    Pin<Box<dyn Future<Output = Result<[u8; 64], SignerError>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type SignatureFuture<'a> = Pin<Box<dyn Future<Output = Result<[u8; 64], SignerError>> + 'a>>;

/// Hardware, browser and local providers sign exactly the given transcript.
/// Providers must not add JOSE framing or export secret key material.
pub trait TranscriptSigner {
    fn key_id(&self) -> &str;
    fn public_key(&self) -> [u8; 32];
    fn sign_transcript<'a>(&'a self, bytes: &'a [u8]) -> SignatureFuture<'a>;
}

/// Verify the result against the selected public key before attaching it.
/// This also catches a provider rotating a handle during a pending operation.
pub async fn sign_checked<S: TranscriptSigner + ?Sized>(
    key: &S,
    bytes: &[u8],
) -> Result<[u8; 64], SignerError> {
    let public = ed25519_dalek::VerifyingKey::from_bytes(&key.public_key())
        .map_err(|e| SignerError::Key(e.to_string()))?;
    let signature = key.sign_transcript(bytes).await?;
    public
        .verify_strict(bytes, &ed25519_dalek::Signature::from_bytes(&signature))
        .map_err(|e| SignerError::Backend(e.to_string()))?;
    Ok(signature)
}

/// Generic detached JWS over the canonical bytes of a non-Event object.
pub async fn sign_payload_with_provider<S: TranscriptSigner + ?Sized>(
    key: &S,
    canonical_bytes: &[u8],
) -> crate::Result<arkret_wire::PayloadSignature> {
    let verification_method = arkret_wire::DidUrl::new(key.key_id().to_owned())
        .map_err(|error| crate::Error::Protocol(error.to_owned()))?;
    let input = crate::proof::ed25519_jws::detached_signing_input(canonical_bytes);
    let signature = sign_checked(key, input.as_bytes()).await?;
    Ok(arkret_wire::PayloadSignature {
        verification_method,
        payload_digest: arkret_wire::Hash::new(arkret_canonical::sha256_digest(canonical_bytes))?,
        created_at: arkret_canonical::Timestamp::now(),
        jws: crate::proof::ed25519_detached_jws_from_signature(&signature, None)?,
    })
}
