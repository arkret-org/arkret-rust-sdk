use arkret_canonical::base64url::{base64url_decode, base64url_encode};
use arkret_canonical::canonical;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};

/// SDK-canonical detached-JWS protected header (`{"alg":"Ed25519"}`).
///
/// This is the single header byte string shared by fixtures and services
/// for canonical payload signatures. It intentionally omits
/// `typ`; the default v1 proof profile does not declare one.
pub(super) const PROTECTED_HEADER_ED25519: &str = r#"{"alg":"Ed25519"}"#;

use super::{
    DetachedJwsProtectedHeader, EventSigner, EventVerifier, PublicKeyMaterial, SignerError,
    VerifierError,
};

/// Ed25519 signer for detached JWS payloads and raw Event bindings.
///
/// [EventSigner::sign] signs the JOSE input for a generic payload.
/// [EventSigner::sign_event_binding] signs canonical binding bytes directly.
pub struct Ed25519DetachedJwsSigner {
    signing_key: SigningKey,
    verification_method: String,
}

impl Ed25519DetachedJwsSigner {
    pub fn new(signing_key: SigningKey, verification_method: impl Into<String>) -> Self {
        Self {
            signing_key,
            verification_method: verification_method.into(),
        }
    }

    pub fn from_seed(seed: [u8; 32], verification_method: impl Into<String>) -> Self {
        Self::new(SigningKey::from_bytes(&seed), verification_method)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Sign a complete domain-separated transcript directly, with no JOSE header.
    pub fn sign_raw_base64url(&self, transcript: &[u8]) -> String {
        base64url_encode(ed25519_dalek::Signer::sign(&self.signing_key, transcript).to_bytes())
    }

    /// Produce a generic detached JWS over caller-supplied bytes.
    ///
    /// This primitive does not assemble an Arkret event [`arkret_wire::ProducerEventProof`].
    /// Event proofs must be created with [`crate::sign_event`], which signs the
    /// protocol proof-binding object rather than raw event bytes.
    pub fn sign_detached_jws(&self, bytes: &[u8]) -> String {
        detached_jws_over(&self.signing_key, bytes)
    }
}

impl crate::TranscriptSigner for Ed25519DetachedJwsSigner {
    fn key_id(&self) -> &str {
        &self.verification_method
    }
    fn public_key(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }
    fn sign_transcript<'a>(&'a self, bytes: &'a [u8]) -> crate::SignatureFuture<'a> {
        Box::pin(async move { Ok(self.signing_key.sign(bytes).to_bytes()) })
    }
}

impl EventSigner for Ed25519DetachedJwsSigner {
    fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>, SignerError> {
        let signing_input = detached_signing_input(bytes);
        Ok(self
            .signing_key
            .sign(signing_input.as_bytes())
            .to_bytes()
            .to_vec())
    }

    fn sign_event_binding(&self, bytes: &[u8]) -> std::result::Result<Vec<u8>, SignerError> {
        Ok(self.signing_key.sign(bytes).to_bytes().to_vec())
    }

    fn algorithm(&self) -> &str {
        "Ed25519"
    }

    fn verification_method(&self) -> &str {
        &self.verification_method
    }
}

/// Production Ed25519 [`EventVerifier`] understanding the same
/// RFC 7797 detached-JWS signing input.
#[derive(Default, Clone, Copy)]
pub struct Ed25519DetachedJwsVerifier;

/// Metadata extracted from a successfully verified detached JWS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDetachedJws {
    key_id: Option<String>,
}

impl VerifiedDetachedJws {
    /// Return the optional RFC 7515 `kid` protected-header value.
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }
}

impl Ed25519DetachedJwsVerifier {
    pub fn new() -> Self {
        Self
    }

    /// Verify a generic detached JWS whose signature covers exactly
    /// `canonical_bytes` (the JWS signing input is
    /// `b64u(header).b64u(canonical_bytes)`).
    ///
    /// This is a **generic** detached-JWS-over-payload primitive: the
    /// caller decides what `canonical_bytes` are. For Arkret **Event
    /// proofs**, the signed bytes are the canonical proof *binding
    /// object* (not the raw event bytes) — use the top-level
    /// [`super::verify_ed25519_event_proof`], which constructs that
    /// binding object from `proof` + `actor_id` per `encoding.md` §6.
    pub fn verify_detached_jws(
        &self,
        jws: &str,
        canonical_bytes: &[u8],
        public_key: &PublicKeyMaterial,
    ) -> Result<(), VerifierError> {
        self.verify_detached_jws_with_metadata(jws, canonical_bytes, public_key)
            .map(|_| ())
    }

    /// Parse the SDK-owned protected header and return its untrusted key id.
    ///
    /// This is the resolver seam for callers whose public key is selected by
    /// RFC 7515 `kid`. The returned value is not authenticated until the
    /// caller resolves that key and calls [`Self::verify_detached_jws`] or
    /// [`Self::verify_detached_jws_with_metadata`] over the same JWS.
    pub fn detached_jws_key_id(&self, jws: &str) -> Result<Option<String>, VerifierError> {
        let (_, header, _) = parse_detached_jws(jws)?;
        Ok(header.kid)
    }

    /// Verify a generic detached JWS and return validated protected-header
    /// metadata needed by protocol callers, such as the signing key id.
    pub fn verify_detached_jws_with_metadata(
        &self,
        jws: &str,
        canonical_bytes: &[u8],
        public_key: &PublicKeyMaterial,
    ) -> Result<VerifiedDetachedJws, VerifierError> {
        let (parts, header, sig_bytes) = parse_detached_jws(jws)?;
        let signing_input = format!("{}.{}", parts[0], base64url_encode(canonical_bytes));
        self.verify_signing_input(&signing_input, &sig_bytes, public_key)?;
        Ok(VerifiedDetachedJws { key_id: header.kid })
    }

    fn verify_signing_input(
        &self,
        signing_input: &str,
        signature: &[u8],
        public_key: &PublicKeyMaterial,
    ) -> Result<(), VerifierError> {
        let key_bytes = public_key
            .ed25519_bytes()
            .map_err(|err| VerifierError::UnsupportedKey(err.to_string()))?;
        let verifying = VerifyingKey::from_bytes(&key_bytes)
            .map_err(|err| VerifierError::UnsupportedKey(err.to_string()))?;
        if signature.len() != 64 {
            return Err(VerifierError::Encoding(format!(
                "Ed25519 signature must be 64 bytes, got {}",
                signature.len()
            )));
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(signature);
        let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);
        // `verify_strict` (ed25519-dalek's protocol-recommended path)
        // rejects signature malleability and small-order/non-canonical
        // R, matching `verify_ed25519_signing_input` so both detached-JWS
        // verifiers agree on validity (encoding.md §2.1 determinism).
        verifying
            .verify_strict(signing_input.as_bytes(), &signature)
            .map_err(|err| VerifierError::Backend(format!("Ed25519 verification failed: {err}")))?;
        Ok(())
    }
}

fn parse_detached_jws(
    jws: &str,
) -> Result<(Vec<&str>, DetachedJwsProtectedHeader, Vec<u8>), VerifierError> {
    let parts: Vec<&str> = jws.split('.').collect();
    if parts.len() != 3 || !parts[1].is_empty() {
        return Err(VerifierError::Encoding(
            "detached JWS must be header..signature with empty payload segment".to_owned(),
        ));
    }
    let header_bytes = base64url_decode(parts[0])
        .map_err(|err| VerifierError::Encoding(format!("invalid header base64: {err}")))?;
    let header: DetachedJwsProtectedHeader = canonical::from_canonical_json_slice(&header_bytes)
        .map_err(|err| VerifierError::Encoding(format!("invalid protected header: {err}")))?;
    if header.alg != "Ed25519" {
        return Err(VerifierError::Backend(format!(
            "Ed25519 verifier received non-Ed25519 protected alg '{}'",
            header.alg
        )));
    }
    if header.crit.is_some() {
        return Err(VerifierError::Encoding(
            "detached JWS declares unsupported `crit` extensions".to_owned(),
        ));
    }
    if let Some(typ) = header.typ.as_deref() {
        return Err(VerifierError::Encoding(format!(
            "unsupported detached JWS typ '{typ}'"
        )));
    }
    let signature = base64url_decode(parts[2])
        .map_err(|err| VerifierError::Encoding(format!("invalid signature base64: {err}")))?;
    if signature.len() != 64 {
        return Err(VerifierError::Encoding(format!(
            "Ed25519 signature must be 64 bytes, got {}",
            signature.len()
        )));
    }
    Ok((parts, header, signature))
}

impl EventVerifier for Ed25519DetachedJwsVerifier {
    fn verify(
        &self,
        bytes: &[u8],
        signature: &[u8],
        public_key: &PublicKeyMaterial,
    ) -> Result<(), VerifierError> {
        let signing_input = detached_signing_input(bytes);
        self.verify_signing_input(&signing_input, signature, public_key)
    }

    fn algorithm(&self) -> &str {
        "Ed25519"
    }
}

/// RFC 7797 unencoded-payload signing input: `b64url(header) "." b64url(payload)`.
///
/// We base64-encode the canonical bytes here (rather than passing
/// them in directly with `b64="false"`) because every Arkret SDK
/// that talks to this verifier today expects the standard JWS
/// shape. The detached form lives in the wire JWS — the middle
/// segment is stripped — but the signing-input stays
/// `header.payload`.
pub(crate) fn detached_signing_input(bytes: &[u8]) -> String {
    let header_b64 = base64url_encode(PROTECTED_HEADER_ED25519.as_bytes());
    format!("{header_b64}.{}", base64url_encode(bytes))
}

pub(crate) fn detached_jws_over(signing_key: &SigningKey, bytes: &[u8]) -> String {
    let signing_input = detached_signing_input(bytes);
    let signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = base64url_encode(signature.to_bytes());
    let header_b64 = base64url_encode(PROTECTED_HEADER_ED25519.as_bytes());
    format!("{header_b64}..{sig_b64}")
}
