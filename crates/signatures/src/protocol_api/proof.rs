//! Canonical proof builders, Event proof verification, and signing primitives.
//!
//! Single canonical JSON + detached JWS pipeline for signing Event
//! Envelopes, shared by `coauth`, `coland`, and `inkson`:
//! canonical-bytes computation, the `EventSigner` /
//! `EventVerifier` traits, the `PublicKeyMaterial` carrier, and a
//! generic `Ed25519DetachedJwsSigner` / `Ed25519DetachedJwsVerifier` primitives.
//! Arkret Event proofs are signed through [`crate::sign_event`], which constructs
//! the mandatory domain-separated proof binding object.
//!
//! ```
//! use arkret_signatures::proof::{EventProofBuilder, EventSigner};
//! use serde_json::json;
//!
//! # #[cfg(feature = "signer")]
//! # {
//! use arkret_signatures::proof::Ed25519DetachedJwsSigner;
//!
//! let signer = Ed25519DetachedJwsSigner::from_seed(
//!     [9u8; 32],
//!     "did:webvh:z6mkfixture:alice.example#key-1",
//! );
//! let builder = EventProofBuilder::new();
//! let bytes = builder.canonical_bytes(&json!({"b": 2, "a": 1})).unwrap();
//! let signature = signer.sign(&bytes).unwrap();
//! assert_eq!(signature.len(), 64);
//! # }
//! ```

use arkret_canonical::base64url::{base64url_decode, base64url_encode};
use arkret_canonical::canonical;
use arkret_wire::{DidUrl, Hash, PayloadProof, ProducerEventProof, SignalEnvelope};
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Wire-form public key material used by [`EventVerifier`] adapters.
///
/// Each variant declares the on-the-wire encoding so a verifier can
/// reject keys it does not understand. Production deployments today
/// only need `Ed25519Raw`; the multibase / JWK variants support DID document
/// resolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "encoding", rename_all = "snake_case")]
pub enum PublicKeyMaterial {
    /// Raw 32-byte Ed25519 verifying key (RFC 8032 §5.1.5).
    Ed25519Raw {
        #[serde(with = "key_bytes")]
        bytes: Vec<u8>,
    },
    /// `z<base58-btc(0xed 0x01 || key)>` Ed25519 multikey.
    Ed25519Multibase { value: String },
    /// JSON Web Key (`OKP` + `crv=Ed25519`). Accepted for resolver
    /// interop; consumed by parsing the embedded `x` parameter.
    Jwk { value: serde_json::Value },
}

impl PublicKeyMaterial {
    /// Decode the public key material into raw Ed25519 bytes.
    pub fn ed25519_bytes(&self) -> Result<[u8; 32]> {
        let raw = match self {
            Self::Ed25519Raw { bytes } => bytes.clone(),
            Self::Ed25519Multibase { value } => {
                arkret_canonical::decode_ed25519_multibase(value)?.to_vec()
            }
            Self::Jwk { value } => decode_jwk_ed25519(value)?,
        };
        if raw.len() != 32 {
            return Err(Error::Protocol(format!(
                "expected 32-byte Ed25519 verifying key, got {}",
                raw.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    }

    /// Digest of the normalized raw Ed25519 key bytes.
    ///
    /// Signal Agent sequence domains use this value so equivalent raw,
    /// multibase and JWK encodings cannot create different domains, while a
    /// real runtime key replacement necessarily creates a fresh domain.
    pub fn raw_ed25519_digest(&self) -> Result<Hash> {
        Hash::new(canonical::sha256_digest(self.ed25519_bytes()?)).map_err(Into::into)
    }
}

mod key_bytes {
    use arkret_canonical::{base64url_decode, base64url_encode};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64url_encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64url_decode(&s).map_err(serde::de::Error::custom)
    }
}

fn decode_jwk_ed25519(value: &serde_json::Value) -> Result<Vec<u8>> {
    let kty = value.get("kty").and_then(|v| v.as_str()).unwrap_or("");
    let crv = value.get("crv").and_then(|v| v.as_str()).unwrap_or("");
    if kty != "OKP" || crv != "Ed25519" {
        return Err(Error::Protocol(format!(
            "unsupported JWK for Ed25519: kty={kty:?} crv={crv:?}"
        )));
    }
    let x = value
        .get("x")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::Protocol("Ed25519 JWK missing 'x' parameter".to_owned()))?;
    Ok(base64url_decode(x)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DetachedJwsProtectedHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

/// Verify an Ed25519 detached-JWS [`ProducerEventProof`] against canonical event bytes,
/// the signing `actor_id`, and a resolver-supplied public key.
///
/// Per `encoding.md` §6 the verifier sequence is fixed:
///   1. use the shared Event digest preimage (omit `event_id` and `producer_proof`), canonicalize,
///      compute `event_digest`, and constant-time compare it to `proof.event_digest`
///      (`canonical_bytes` here is exactly those stripped canonical bytes);
///   2. construct the canonical **proof binding object** `{event_digest, actor_id,
///      verification_method, created_at, domain?, audience?}` and verify the detached JWS signs
///      *those* bytes — NOT the raw event bytes. `actor_id` is the Event envelope's `actor_id`
///      field.
///
/// This is intentionally not gated behind the `signer` feature: production
/// receivers need verification even when they never hold signing material.
pub fn verify_ed25519_detached_jws_proof(
    proof: &ProducerEventProof,
    canonical_bytes: &[u8],
    actor_id: &arkret_wire::ActorId,
    public_key: &PublicKeyMaterial,
) -> std::result::Result<(), VerifierError> {
    verify_ed25519_detached_jws_proof_with_digest_suite(
        proof,
        canonical_bytes,
        actor_id,
        public_key,
        arkret_canonical::DigestSuite::Sha256,
    )
}

/// Verify a detached Event proof with the trusted Realm digest suite.
///
/// The suite is explicit because an Event payload is not trusted until its
/// proof has verified. Callers must resolve it from accepted Realm state (or
/// the verified genesis authoring context), never infer it from the Event.
pub fn verify_ed25519_detached_jws_proof_with_digest_suite(
    proof: &ProducerEventProof,
    canonical_bytes: &[u8],
    actor_id: &arkret_wire::ActorId,
    public_key: &PublicKeyMaterial,
    digest_suite: arkret_canonical::DigestSuite,
) -> std::result::Result<(), VerifierError> {
    verify_ed25519_detached_jws_proof_inner(
        proof,
        canonical_bytes,
        actor_id,
        public_key,
        digest_suite,
    )
}

/// Verify the producer signature over an Event with its original author.
///
/// The caller resolves the public key for the actual signer and checks its
/// authority at the accepted cut. A delegated executor changes that lookup,
/// never the actor in the canonical proof binding.
pub fn verify_event_producer_proof(
    event: &arkret_wire::Event,
    public_key: &PublicKeyMaterial,
    digest_suite: arkret_canonical::DigestSuite,
) -> Result<()> {
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| Error::Protocol("missing Event producer proof".into()))?;
    let bytes = EventProofBuilder::new().envelope_bytes(event)?;
    verify_ed25519_detached_jws_proof_with_digest_suite(
        proof,
        &bytes,
        &event.actor_id,
        public_key,
        digest_suite,
    )?;
    Ok(())
}

/// Verify a non-Event detached payload proof over an object-family canonical
/// binding transcript. The owning model constructs `binding_bytes` with its
/// registered proof context and rejects a mismatched payload digest first.
pub fn verify_ed25519_detached_jws_payload_proof(
    proof: &PayloadProof,
    binding_bytes: &[u8],
    public_key: &PublicKeyMaterial,
) -> std::result::Result<(), VerifierError> {
    if binding_bytes.is_empty() {
        return Err(VerifierError::Encoding(
            "payload proof binding bytes must not be empty".to_owned(),
        ));
    }
    proof
        .validate_production()
        .map_err(|error| VerifierError::Binding(error.to_string()))?;
    let effective_jws = proof
        .effective_detached_jws()
        .map_err(|error| VerifierError::Binding(error.to_string()))?;
    verify_detached_jws_over(&effective_jws, binding_bytes, public_key)
}

/// Verify a raw base64url Ed25519 signature over an exact protocol transcript.
/// Object-family verifiers remain responsible for constructing and validating
/// that transcript before calling this primitive.
pub fn verify_ed25519_raw_transcript_signature(
    transcript: &[u8],
    signature_b64u: &str,
    public_key: &PublicKeyMaterial,
) -> std::result::Result<(), VerifierError> {
    if transcript.is_empty() {
        return Err(VerifierError::Encoding(
            "signature transcript must not be empty".to_owned(),
        ));
    }
    let key_bytes = public_key
        .ed25519_bytes()
        .map_err(|error| VerifierError::UnsupportedKey(error.to_string()))?;
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
        .map_err(|error| VerifierError::UnsupportedKey(error.to_string()))?;
    let signature_bytes = base64url_decode(signature_b64u)
        .map_err(|error| VerifierError::Encoding(error.to_string()))?;
    let signature = ed25519_dalek::Signature::from_slice(&signature_bytes)
        .map_err(|error| VerifierError::Encoding(error.to_string()))?;
    verifying
        .verify_strict(transcript, &signature)
        .map_err(|error| VerifierError::Backend(error.to_string()))
}

/// Verify a [`SignalEnvelope`] against the sending device's key.
///
/// A Signal proof is not an Event proof: its transcript names the sending
/// device and commits to `envelope_digest` (the envelope with `proof` removed),
/// so it cannot be verified by the Event path and a signature from one rail can
/// never be replayed on the other.
///
/// This checks the signature and the envelope's self-consistency only. The
/// caller still owes the admission checks that need accepted state: that
/// `verification_method` resolves, at `authority_commit_id`, to the active device signing
/// method authorized for `sender_device_id` under `sender_actor_id`; that the
/// device may send into this scope; and, for `moderation`, the corresponding
/// moderation action. `signal.md` §3 requires all four. In particular, no
/// fragment-to-device-id string equality may stand in for that lookup.
pub fn verify_ed25519_signal_proof(
    envelope: &SignalEnvelope,
    public_key: &PublicKeyMaterial,
) -> std::result::Result<(), VerifierError> {
    envelope
        .validate_structural()
        .map_err(|error| VerifierError::Binding(error.to_string()))?;
    let binding_bytes = envelope
        .proof_binding_bytes()
        .map_err(|err| VerifierError::Encoding(format!("signal proof binding object: {err}")))?;
    verify_ed25519_raw_transcript_signature(
        &binding_bytes,
        envelope.proof.signature.as_deref().ok_or_else(|| {
            VerifierError::Binding("Ed25519 Signal requires a raw signature".to_owned())
        })?,
        public_key,
    )
}

fn verify_ed25519_detached_jws_proof_inner(
    proof: &ProducerEventProof,
    canonical_bytes: &[u8],
    actor_id: &arkret_wire::ActorId,
    public_key: &PublicKeyMaterial,
    digest_suite: arkret_canonical::DigestSuite,
) -> std::result::Result<(), VerifierError> {
    if canonical_bytes.is_empty() {
        return Err(VerifierError::Encoding(
            "canonical bytes must not be empty".to_owned(),
        ));
    }
    let expected = Hash::new(canonical::digest(digest_suite, canonical_bytes))
        .map_err(|err| VerifierError::Encoding(format!("event digest: {err}")))?;
    let binding_bytes = proof
        .canonical_binding_bytes(&expected, actor_id)
        .map_err(|err| VerifierError::Encoding(format!("proof binding object: {err}")))?;
    let effective_jws = proof
        .effective_detached_jws()
        .map_err(|err| VerifierError::Binding(err.to_string()))?;

    verify_detached_jws_over(&effective_jws, &binding_bytes, public_key)
}

/// Shared detached-JWS tail: parse the protected header, reject every
/// extension this profile does not accept, and verify the signature over
/// `header.base64url(binding_bytes)`.
pub(crate) fn verify_detached_jws_over(
    jws: &str,
    binding_bytes: &[u8],
    public_key: &PublicKeyMaterial,
) -> std::result::Result<(), VerifierError> {
    let parts = validate_ed25519_detached_jws_shape(jws)?;
    let sig_bytes = base64url_decode(parts[2])
        .map_err(|err| VerifierError::Encoding(format!("invalid signature base64: {err}")))?;
    let signing_input = format!("{}.{}", parts[0], base64url_encode(binding_bytes));
    verify_ed25519_signing_input(&signing_input, &sig_bytes, public_key)
}

/// Validate the shared Arkret Ed25519 detached-JWS carrier profile without
/// verifying its signature. This is intended for structural admission checks;
/// cryptographic consumers must still call a verifier with the canonical
/// signing input and resolved public key.
pub fn validate_ed25519_detached_jws_shape(
    jws: &str,
) -> std::result::Result<Vec<&str>, VerifierError> {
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
    if header.kid.is_some() {
        return Err(VerifierError::Encoding(
            "event detached JWS must not duplicate the outer verification_method as `kid`"
                .to_owned(),
        ));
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
    let sig_bytes = base64url_decode(parts[2])
        .map_err(|err| VerifierError::Encoding(format!("invalid signature base64: {err}")))?;
    if sig_bytes.len() != 64 {
        return Err(VerifierError::Encoding(
            "Ed25519 signature must be 64 bytes".to_owned(),
        ));
    }
    Ok(parts)
}

/// Verify a raw detached Ed25519 signature over `message` with `public_key`.
///
/// Unlike [`verify_ed25519_detached_jws_proof`] (which reconstructs a JWS
/// signing input and a proof binding object), this is the bare primitive: the
/// signature is computed directly over `message` bytes. It is the verification
/// half used by device proof-of-possession verification, where the message is
/// the canonical, domain-separated device authorization input and the
/// signature is base64url(-no-pad).
///
/// Uses `ed25519-dalek` `verify_strict` (rejects malleable / non-canonical
/// signatures). Returns `false` on any decode or verification failure — it
/// never panics and never returns `true` for malformed material (fail-closed).
pub fn verify_detached_ed25519_signature(
    public_key: &PublicKeyMaterial,
    message: &[u8],
    signature_b64url: &str,
) -> bool {
    let Ok(key_bytes) = public_key.ed25519_bytes() else {
        return false;
    };
    let Ok(verifying) = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let Ok(raw) = base64url_decode(signature_b64url) else {
        return false;
    };
    if raw.len() != 64 {
        return false;
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&raw);
    let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);
    verifying.verify_strict(message, &signature).is_ok()
}

/// Produce the canonical Ed25519 detached-JWS wire form over payload bytes.
///
/// The signing input is `b64u({"alg":"Ed25519"}).b64u(canonical_bytes)` and
/// the serialized JWS carries an empty detached payload segment.
pub fn sign_ed25519_detached_jws(
    signing_key: &ed25519_dalek::SigningKey,
    canonical_bytes: &[u8],
) -> std::result::Result<String, SignerError> {
    if canonical_bytes.is_empty() {
        return Err(SignerError::Backend(
            "canonical bytes must not be empty".to_owned(),
        ));
    }
    Ok(ed25519_jws::detached_jws_over(signing_key, canonical_bytes))
}

fn verify_ed25519_signing_input(
    signing_input: &str,
    signature: &[u8],
    public_key: &PublicKeyMaterial,
) -> std::result::Result<(), VerifierError> {
    let key_bytes = public_key
        .ed25519_bytes()
        .map_err(|err| VerifierError::UnsupportedKey(err.to_string()))?;
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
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
    verifying
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|err| VerifierError::Backend(format!("Ed25519 verification failed: {err}")))
}

/// Error raised by [`EventSigner`] backends.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    #[error("signing failed: {0}")]
    Backend(String),
    #[error("invalid signing key: {0}")]
    Key(String),
}

impl From<SignerError> for Error {
    fn from(err: SignerError) -> Self {
        Error::Crypto(err.to_string())
    }
}

/// Error raised by [`EventVerifier`] backends.
#[derive(Debug, thiserror::Error)]
pub enum VerifierError {
    #[error("signature verification failed: {0}")]
    Backend(String),
    #[error("invalid signature encoding: {0}")]
    Encoding(String),
    #[error("verifier received unsupported public-key encoding: {0}")]
    UnsupportedKey(String),
    #[error("proof binding mismatch: {0}")]
    Binding(String),
}

impl From<VerifierError> for Error {
    fn from(err: VerifierError) -> Self {
        match err {
            VerifierError::Binding(msg) => Error::Protocol(msg),
            other => Error::Crypto(other.to_string()),
        }
    }
}

/// Builds Event Envelope canonical to-be-signed bytes from any payload.
///
/// `EventProofBuilder` is the single entry point that downstream
/// services (`coauth`, `coland`, `inkson`) call to derive the bytes
/// the signer puts under the signature. It threads the canonical
/// JSON encoder used everywhere else in the SDK so all services
/// produce byte-identical signing input.
#[derive(Clone, Debug, Default)]
pub struct EventProofBuilder;

impl EventProofBuilder {
    pub fn new() -> Self {
        Self
    }

    /// Encode `value` as canonical JSON bytes ready to be hashed and
    /// signed. The bytes are stable for any logically equal value.
    pub fn canonical_bytes<T: Serialize>(&self, value: &T) -> Result<Vec<u8>> {
        Ok(canonical::canonical_json_bytes(value)?)
    }

    /// Compute the `sha256:<hex>` payload hash for `value`.
    pub fn payload_digest<T: Serialize>(&self, value: &T) -> Result<Hash> {
        Hash::new(canonical::canonical_sha256(value)?).map_err(Into::into)
    }

    /// Convenience: produce the canonical bytes for an Event Envelope.
    ///
    /// Strips `proofs` and `unsigned` so the bytes match what
    /// `Event::digest_payload` already produces. This wraps the same
    /// canonicalization rule callers would write by hand.
    pub fn envelope_bytes(&self, event: &arkret_wire::Event) -> Result<Vec<u8>> {
        let payload = event.digest_payload()?;
        Ok(canonical::canonical_json_bytes(&payload)?)
    }

    /// Run `signer` over the canonical bytes for `value` and return the
    /// raw signature bytes alongside the canonical payload hash.
    pub fn sign<T, S>(&self, value: &T, signer: &S) -> Result<SignedPayload>
    where
        T: Serialize,
        S: EventSigner + ?Sized,
    {
        let bytes = self.canonical_bytes(value)?;
        let hash = Hash::new(canonical::sha256_digest(&bytes))?;
        let signature = signer.sign(&bytes)?;
        Ok(SignedPayload {
            canonical_bytes: bytes,
            payload_digest: hash,
            signature,
        })
    }
}

/// Carrier produced by [`EventProofBuilder::sign`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPayload {
    pub canonical_bytes: Vec<u8>,
    pub payload_digest: Hash,
    pub signature: Vec<u8>,
}

/// Sign canonical bytes with an opaque private key.
///
/// Implementations of this trait MUST be deterministic for fixed input
/// (Ed25519 is naturally deterministic; ECDSA backends should use
/// RFC 6979). The returned bytes are the raw signature bytes (not a
/// detached JWS).
pub trait EventSigner {
    fn sign(&self, bytes: &[u8]) -> std::result::Result<Vec<u8>, SignerError>;
    /// Fully specified algorithm name used by the protected JWS header
    /// (e.g. `"Ed25519"`). It is not duplicated in the outer [`ProducerEventProof`].
    fn algorithm(&self) -> &str;
    /// Verification method id (`did:...#fragment`) the produced
    /// signatures should reference.
    fn verification_method(&self) -> &str;
}

/// Verify canonical bytes against a [`PublicKeyMaterial`].
pub trait EventVerifier {
    fn verify(
        &self,
        bytes: &[u8],
        signature: &[u8],
        public_key: &PublicKeyMaterial,
    ) -> std::result::Result<(), VerifierError>;
    /// Algorithm understood by this verifier (e.g. `"Ed25519"`).
    fn algorithm(&self) -> &str;
}

pub(crate) mod ed25519_jws;

pub use ed25519_jws::{Ed25519DetachedJwsSigner, Ed25519DetachedJwsVerifier, VerifiedDetachedJws};

fn ed25519_detached_jws_protected_b64(
    kid: Option<&str>,
) -> std::result::Result<String, SignerError> {
    let protected = match kid {
        None => ed25519_jws::PROTECTED_HEADER_ED25519.as_bytes().to_vec(),
        Some(kid) if !kid.trim().is_empty() => canonical::canonical_json_bytes(
            &serde_json::json!({"alg": "Ed25519", "kid": kid.trim()}),
        )
        .map_err(|error| SignerError::Backend(format!("protected header: {error}")))?,
        Some(_) => {
            return Err(SignerError::Backend(
                "detached JWS kid must not be empty".to_owned(),
            ));
        }
    };
    Ok(base64url_encode(protected))
}

/// Build the exact RFC 7515 signing input for Arkret's Ed25519 detached-JWS
/// profile. Products with external/HSM signers use this helper instead of
/// independently serializing protected headers.
pub fn ed25519_detached_jws_signing_input(
    payload: &[u8],
    kid: Option<&str>,
) -> std::result::Result<String, SignerError> {
    let protected = ed25519_detached_jws_protected_b64(kid)?;
    Ok(format!("{protected}.{}", base64url_encode(payload)))
}

/// Assemble an Arkret Ed25519 detached JWS from raw 64-byte signature output.
/// The protected header is SDK-owned; the wire payload segment is empty.
pub fn ed25519_detached_jws_from_signature(
    signature: &[u8],
    kid: Option<&str>,
) -> std::result::Result<String, SignerError> {
    if signature.len() != 64 {
        return Err(SignerError::Backend(format!(
            "Ed25519 signature must be 64 bytes, got {}",
            signature.len()
        )));
    }
    let protected = ed25519_detached_jws_protected_b64(kid)?;
    Ok(format!("{protected}..{}", base64url_encode(signature)))
}

/// Construct a [`ProducerEventProof`] envelope for an already-signed payload. The
/// caller is responsible for supplying the detached JWS string produced by
/// their signer. The algorithm is carried only in its protected header.
#[allow(clippy::too_many_arguments)]
pub fn build_proof_envelope(
    _kind: impl Into<String>,
    verification_method: DidUrl,
    _payload_digest: Hash,
    domain: Option<String>,
    audience: Option<arkret_wire::Audience>,
    jws: impl Into<String>,
) -> ProducerEventProof {
    ProducerEventProof {
        verification_method,
        created_at: arkret_canonical::Timestamp::now(),
        domain,
        audience,
        proof_purpose: None,
        signature: None,
        jws: Some(jws.into()),
    }
}

#[cfg(test)]
mod tests;
