//! Ed25519 backend for generic non-Event detached payload signatures.

use arkret_canonical::canonical;
use arkret_wire::{
    Did, DidUrl, Hash, PayloadSignature, PayloadSigner, Result as WireResult, WireError,
};
use ed25519_dalek::{Signer as _, SigningKey};

use crate::{Error, EventSigner, Result, SignerError};

pub struct Ed25519PayloadSigner {
    signing_key: SigningKey,
    did: Did,
    kid: DidUrl,
}

impl Ed25519PayloadSigner {
    pub fn new(signing_key: SigningKey, did: Did, verification_method_id: DidUrl) -> Self {
        Self {
            signing_key,
            did,
            kid: verification_method_id,
        }
    }

    pub fn from_did_key_seed(seed: [u8; 32], did: Did, verification_method_id: DidUrl) -> Self {
        Self::new(SigningKey::from_bytes(&seed), did, verification_method_id)
    }

    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signing_key.verifying_key()
    }
}

impl crate::TranscriptSigner for Ed25519PayloadSigner {
    fn key_id(&self) -> &str {
        self.kid.as_str()
    }
    fn public_key(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }
    fn sign_transcript<'a>(&'a self, bytes: &'a [u8]) -> crate::SignatureFuture<'a> {
        Box::pin(async move { Ok(self.signing_key.sign(bytes).to_bytes()) })
    }
}

impl PayloadSigner for Ed25519PayloadSigner {
    fn signer_did(&self) -> &Did {
        &self.did
    }

    fn verification_method_id(&self) -> &DidUrl {
        &self.kid
    }

    fn sign_raw(&self, bytes: &[u8]) -> WireResult<[u8; 64]> {
        Ok(self.signing_key.sign(bytes).to_bytes())
    }

    fn sign_payload(&self, canonical_bytes: &[u8]) -> WireResult<PayloadSignature> {
        let payload_digest = Hash::new(canonical::sha256_digest(canonical_bytes))
            .map_err(|error| WireError::Protocol(format!("invalid canonical hash: {error}")))?;
        Ok(PayloadSignature {
            verification_method: self.kid.clone(),
            payload_digest,
            created_at: arkret_canonical::Timestamp::now(),
            signature: crate::sign_native_ed25519(&self.signing_key, canonical_bytes),
        })
    }
}

impl EventSigner for Ed25519PayloadSigner {
    fn sign(&self, bytes: &[u8]) -> std::result::Result<Vec<u8>, SignerError> {
        Ok(self.signing_key.sign(bytes).to_bytes().to_vec())
    }

    fn sign_event_binding(&self, bytes: &[u8]) -> std::result::Result<Vec<u8>, SignerError> {
        Ok(self.signing_key.sign(bytes).to_bytes().to_vec())
    }

    fn algorithm(&self) -> &str {
        "Ed25519"
    }

    fn verification_method(&self) -> &str {
        self.kid.as_str()
    }
}

pub fn verify_ed25519_payload_signature(
    canonical_bytes: &[u8],
    signature: &PayloadSignature,
    verifying_key: &ed25519_dalek::VerifyingKey,
) -> Result<()> {
    let expected = canonical::sha256_digest(canonical_bytes);
    if signature.payload_digest.as_str() != expected {
        return Err(Error::Protocol(
            "payload_digest does not match canonical payload bytes".to_owned(),
        ));
    }
    crate::verify_ed25519_raw_transcript_signature(
        canonical_bytes,
        &signature.signature,
        &crate::PublicKeyMaterial::Ed25519Raw {
            bytes: verifying_key.to_bytes().to_vec(),
        },
    )?;
    Ok(())
}
