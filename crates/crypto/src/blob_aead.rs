//! Encrypted attachment codecs for whole-file and streaming AEAD, following
//! crypto-media/media-and-blob.md §3.1–3.3 and the encrypted attachment schema.
//! Whole-file receive supports AES-256-GCM and XChaCha20-Poly1305. The stream
//! codec implements XChaCha20-Poly1305 with STREAM / OAE2 framing.
//!
//! # Content key
//!
//! The caller supplies the independently granted 32-byte DEK or expands it from the authorized
//! epoch root (the SDK does not depend on an MLS runtime). Each attachment object MUST use
//! a fresh content key from the exact section 3.0 Context; the typed salt is
//! carried unchanged in the descriptor and every segment AAD. The MLS behavior
//! layer derives keys through `exporter_kdf::derive_attachment_content_key`.
//!
//! # `key_ref`
//!
//! `key_ref` is the closed MLS group-state object from
//! `blob.schema.json#/$defs/encrypted_attachment`. The attachment transcript
//! binds its canonical typed representation; it is never an opaque string and
//! is independent from the minimal Event-content encrypted envelope.

use std::collections::BTreeMap;

#[cfg(test)]
use arkret_canonical::base64url::base64url_encode;
use arkret_canonical::canonical::{ContentHasher, DigestSuite, canonical_json_bytes};
use arkret_models_crypto::{
    AttachmentContentKeyContext, AttachmentContentKeySalt, ContentEndpoint, EncryptedAttachment,
    EncryptedAttachmentGroupStateRef, EncryptedAttachmentKeyRef,
};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use crate::{Error, Result};

/// Authenticate a whole-file attachment with an independently granted DEK.
/// The receiver must durably bind the returned counter to these ciphertext
/// bytes before releasing the plaintext. The winning root context is public.
pub fn open_whole_file_attachment(
    ciphertext: &[u8],
    descriptor: &EncryptedAttachment,
    key: &[u8; 32],
    epoch: &arkret_models_crypto::ContentRootContext,
) -> Result<(Vec<u8>, u64)> {
    use arkret_models_crypto::WholeFileEncryptionAlgorithm::*;
    let EncryptedAttachment::WholeFile(file) = descriptor else {
        return Err(protocol(
            "unsupported_attachment_scheme",
            "expected whole-file envelope",
        ));
    };
    epoch.validate()?;
    if file.key_ref.group_state_ref.event_id()? != epoch.group_state_ref
        || !file.blob_ref.matches_bytes(ciphertext)
        || file.size_bytes.checked_add(TAG_LEN as u64) != Some(ciphertext.len() as u64)
    {
        return Err(protocol(
            "failed_precondition",
            "attachment differs from the accepted descriptor or epoch",
        ));
    }
    let context = descriptor.content_key_context(
        epoch.effective_scope.clone(),
        epoch.genesis_event_ref.clone(),
        epoch.epoch,
    );
    context.validate()?;
    let expected = crate::key_commitment::content_key_commitment_sha256(&context, key)?;
    if !bool::from(
        expected
            .as_str()
            .as_bytes()
            .ct_eq(file.key_commitment.as_str().as_bytes()),
    ) {
        return Err(protocol(
            "content_key_commitment_mismatch",
            "attachment key differs from original commitment",
        ));
    }
    let nonce_len = match file.encryption_algorithm {
        MlsExporterAeadAes256Gcm => crate::AEAD_NONCE_AES_GCM_LEN,
        MlsExporterAeadXchacha20poly1305 => crate::AEAD_NONCE_XCHACHA20_POLY1305_LEN,
    };
    let nonce = vec![0_u8; nonce_len];
    let counter = 0_u64;
    let aad = canonical_json_bytes(&json!({
        "encryption_profile": file.scheme, "alg":file.encryption_algorithm, "key_ref":file.key_ref,
        "epoch":epoch.epoch.to_string(), "content_key_salt":file.content_key_salt,
        "purpose":"blob-attachment", "aead_profile":epoch.cipher_suite,
        "producer":file.producer,"key_commitment":file.key_commitment,
        "media_type":file.media_type,"size_bytes":file.size_bytes
    }))?;
    let payload = Payload {
        msg: ciphertext,
        aad: &aad,
    };
    let plaintext = match file.encryption_algorithm {
        MlsExporterAeadAes256Gcm => aes_gcm::Aes256Gcm::new(key.into()).decrypt(
            (&<[u8; 12]>::try_from(nonce.as_slice()).expect("checked AES nonce width")).into(),
            payload,
        ),
        MlsExporterAeadXchacha20poly1305 => XChaCha20Poly1305::new(key.into()).decrypt(
            (&<[u8; 24]>::try_from(nonce.as_slice()).expect("checked XChaCha nonce width")).into(),
            payload,
        ),
    }
    .map_err(|_| Error::Crypto("whole-file attachment authentication failed".into()))?;
    Ok((plaintext, counter))
}

/// Chunked streaming AEAD scheme id (STREAM / OAE2).
pub const SCHEME_STREAM: &str = arkret_wire::BLOB_SCHEME_STREAM_AEAD_V1;

/// XChaCha20-Poly1305 streaming `alg` value.
pub const ALG_STREAM_XCHACHA: &str = "mls_exporter_aead_xchacha20poly1305_stream";

/// Maximum derived segment count: 2^20 (scalability-constraints.md §6).
pub use arkret_models_crypto::MAX_SEGMENT_COUNT;
/// Maximum `segment_bytes`: 8 MiB (scalability-constraints.md §6).
pub use arkret_models_crypto::MAX_SEGMENT_SIZE;
/// Minimum `segment_bytes`: 1 KiB (scalability-constraints.md §6). Values
/// outside `[MIN_SEGMENT_SIZE, MAX_SEGMENT_SIZE]` MUST be rejected on both
/// the send and receive paths (`schema_violation`).
pub use arkret_models_crypto::MIN_SEGMENT_SIZE;

/// XChaCha20-Poly1305 AEAD nonce length, `N_AEAD` (§3.3.2).
const N_AEAD: usize = 24;
/// `nonce_prefix` length = `N_AEAD - 5` = 19 bytes (§3.3.2).
const NONCE_PREFIX_LEN: usize = N_AEAD - 5;
/// Poly1305 tag length appended to each segment ciphertext.
const TAG_LEN: usize = 16;
/// `0x00` ordinary segment / `0x01` last segment (§3.3.2).
const FLAG_NORMAL: u8 = 0x00;
const FLAG_LAST: u8 = 0x01;

/// Generate once and freeze with the object intent before exporter derivation.
pub fn fresh_content_key_salt() -> Result<AttachmentContentKeySalt> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|error| Error::Crypto(error.to_string()))?;
    Ok(AttachmentContentKeySalt::from_bytes(bytes))
}

/// Encrypted attachment envelope, matching
/// `blob.schema.json#/$defs/encrypted_attachment`.
///
/// Only stream descriptors carry segment_bytes. Both shapes use implicit zero
/// nonces under single-use keys derived from content_key_salt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct AttachmentEnvelopeFields {
    /// Content-addressed reference whose embedded digest covers the exact
    /// stored ciphertext bytes.
    pub blob_ref: String,
    /// Always `true`.
    pub encrypted: bool,
    /// Construction scheme (`SCHEME_STREAM` for the v1 chunked binding).
    #[serde(rename = "encryption_profile")]
    pub scheme: String,
    /// AEAD algorithm id.
    pub encryption_algorithm: String,
    /// MLS group-binding key reference (`{algorithm, group_state_ref}`),
    /// defined by `blob.schema.json#/$defs/encrypted_attachment`.
    pub key_ref: EncryptedAttachmentKeyRef,
    pub content_key_salt: AttachmentContentKeySalt,
    pub producer: ContentEndpoint,
    pub key_commitment: arkret_wire::Hash,
    /// Plaintext size in bytes.
    pub size_bytes: u64,
    /// Declared media type.
    pub media_type: String,

    /// Streaming: segment size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_bytes: Option<u32>,
}

fn typed_envelope(fields: AttachmentEnvelopeFields) -> Result<EncryptedAttachment> {
    serde_json::from_value(
        serde_json::to_value(fields)
            .map_err(|error| Error::Protocol(format!("attachment encode: {error}")))?,
    )
    .map_err(|error| Error::Protocol(format!("attachment model conversion: {error}")))
}

fn envelope_fields(envelope: &EncryptedAttachment) -> Result<AttachmentEnvelopeFields> {
    serde_json::from_value(
        serde_json::to_value(envelope)
            .map_err(|error| Error::Protocol(format!("attachment encode: {error}")))?,
    )
    .map_err(|error| Error::Protocol(format!("attachment model conversion: {error}")))
}

/// Parameters for [`encrypt_stream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamEncryptParams {
    /// MLS group-binding key reference bound into the AAD.
    pub key_ref: EncryptedAttachmentKeyRef,
    pub content_context: AttachmentContentKeyContext,
    /// Digest suite of the owning Realm, independent of the MLS KDF.
    pub digest_suite: DigestSuite,
    /// Declared media type.
    pub media_type: String,
    /// Segment size in bytes; bounded by [`MIN_SEGMENT_SIZE`] / [`MAX_SEGMENT_SIZE`].
    pub segment_bytes: u32,
}

/// Incremental producer with no plaintext or ciphertext accumulation.
pub struct StreamEncryptor {
    cipher: XChaCha20Poly1305,
    parameters: StreamEncryptParams,
    epoch: u64,
    key_commitment: arkret_wire::Hash,
    size: u64,
    count: u32,
    next: u32,
    failed: bool,
    hasher: ContentHasher,
}

impl StreamEncryptor {
    pub fn new(
        size: u64,
        key: &[u8; 32],
        parameters: &StreamEncryptParams,
        resolver: &impl AttachmentGroupStateEpochResolver,
    ) -> Result<Self> {
        parameters.content_context.validate()?;
        let state = attachment_state(&parameters.key_ref, resolver)?;
        if state.effective_scope != parameters.content_context.effective_scope
            || state.genesis_event_ref != parameters.content_context.genesis_event_ref
            || state.epoch != parameters.content_context.epoch
        {
            return Err(protocol(
                "attachment_group_state_unresolved",
                "object context differs from accepted original state",
            ));
        }
        if parameters.content_context.scheme != SCHEME_STREAM
            || parameters.content_context.encryption_algorithm != ALG_STREAM_XCHACHA
        {
            return Err(protocol(
                "unsupported_attachment_scheme",
                "producer context is not stream XChaCha20-Poly1305",
            ));
        }
        Ok(Self {
            cipher: cipher_from_key(key)?,
            parameters: parameters.clone(),
            epoch: state.epoch,
            key_commitment: crate::key_commitment::content_key_commitment_sha256(
                &parameters.content_context,
                key,
            )?,
            size,
            count: stream_segment_count(size, parameters.segment_bytes)?,
            next: 0,
            failed: false,
            hasher: ContentHasher::new(parameters.digest_suite),
        })
    }

    pub fn push_segment(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let expected = self
            .size
            .saturating_sub(u64::from(self.next) * u64::from(self.parameters.segment_bytes))
            .min(u64::from(self.parameters.segment_bytes));
        if self.failed || self.next >= self.count || plaintext.len() as u64 != expected {
            self.failed = true;
            return Err(protocol(
                "schema_violation",
                "plaintext segment differs from frozen stream geometry",
            ));
        }
        let last = self.next == self.count - 1;
        let nonce = segment_nonce(self.next, last);
        let context = StreamSegmentAadContext {
            key_ref: &self.parameters.key_ref,
            content_key_salt: &self.parameters.content_context.content_key_salt,
            producer: &self.parameters.content_context.producer,
            key_commitment: &self.key_commitment,
            epoch: self.epoch,
            segment_count: self.count,
            media_type: &self.parameters.media_type,
            size_bytes: self.size,
        };
        let aad = stream_segment_aad(&context, self.next, last)?;
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Crypto("segment AEAD encryption failed".into()))?;
        self.hasher.update(&ciphertext);
        self.next += 1;
        Ok(ciphertext)
    }

    pub fn finish(self) -> Result<EncryptedAttachment> {
        if self.failed || self.next != self.count {
            return Err(protocol(
                "schema_violation",
                "plaintext stream is incomplete",
            ));
        }
        let (suite, digest) = self.hasher.finish_bytes();
        typed_envelope(AttachmentEnvelopeFields {
            blob_ref: arkret_wire::BlobRef::from_digest(suite, digest).into_string(),
            encrypted: true,
            scheme: SCHEME_STREAM.into(),
            encryption_algorithm: ALG_STREAM_XCHACHA.into(),
            key_ref: self.parameters.key_ref,
            content_key_salt: self.parameters.content_context.content_key_salt,
            producer: self.parameters.content_context.producer,
            key_commitment: self.key_commitment,
            size_bytes: self.size,
            media_type: self.parameters.media_type,
            segment_bytes: Some(self.parameters.segment_bytes),
        })
    }
}

/// Resolves an attachment group-state reference to the epoch of the exact
/// accepted winning MLS state. Returning `None` means unresolved, ambiguous,
/// non-winning, or otherwise unusable and always fails closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAttachmentGroupState {
    pub effective_scope: arkret_wire::ScopeRef,
    pub genesis_event_ref: arkret_wire::EventId,
    pub epoch: u64,
}

pub trait AttachmentGroupStateEpochResolver {
    fn resolve_exact_winning_epoch(
        &self,
        group_state_ref: &EncryptedAttachmentGroupStateRef,
    ) -> Option<ResolvedAttachmentGroupState>;
}

impl<F> AttachmentGroupStateEpochResolver for F
where
    F: Fn(&EncryptedAttachmentGroupStateRef) -> Option<ResolvedAttachmentGroupState>,
{
    fn resolve_exact_winning_epoch(
        &self,
        group_state_ref: &EncryptedAttachmentGroupStateRef,
    ) -> Option<ResolvedAttachmentGroupState> {
        self(group_state_ref)
    }
}

fn attachment_state(
    key_ref: &EncryptedAttachmentKeyRef,
    resolver: &impl AttachmentGroupStateEpochResolver,
) -> Result<ResolvedAttachmentGroupState> {
    resolver
        .resolve_exact_winning_epoch(&key_ref.group_state_ref)
        .ok_or_else(|| {
            protocol(
                "attachment_group_state_unresolved",
                "group_state_ref did not resolve to one exact accepted winning MLS state",
            )
        })
}

// ─── helpers ──────────────────────────────────────────────────────────────

fn protocol(reason_code: &str, detail: &str) -> Error {
    Error::Protocol(format!("{reason_code}: {detail}"))
}

fn cipher_from_key(content_key: &[u8; 32]) -> Result<XChaCha20Poly1305> {
    XChaCha20Poly1305::new_from_slice(content_key)
        .map_err(|_| Error::Crypto("invalid XChaCha20-Poly1305 key length".to_owned()))
}

/// `nonce = zero_bytes(19) || u32_be(segment_index) || last_segment_flag` (§3.3.2).
fn segment_nonce(segment_index: u32, last: bool) -> [u8; N_AEAD] {
    let mut nonce = [0u8; N_AEAD];
    nonce[NONCE_PREFIX_LEN..NONCE_PREFIX_LEN + 4].copy_from_slice(&segment_index.to_be_bytes());
    nonce[N_AEAD - 1] = if last { FLAG_LAST } else { FLAG_NORMAL };
    nonce
}

/// Canonical per-segment AAD (§3.3.3). Keys are sorted by `canonical_json_bytes`.
struct StreamSegmentAadContext<'a> {
    key_ref: &'a EncryptedAttachmentKeyRef,
    content_key_salt: &'a AttachmentContentKeySalt,
    producer: &'a ContentEndpoint,
    key_commitment: &'a arkret_wire::Hash,
    epoch: u64,
    segment_count: u32,
    media_type: &'a str,
    size_bytes: u64,
}

fn stream_segment_aad(
    context: &StreamSegmentAadContext<'_>,
    segment_index: u32,
    last: bool,
) -> Result<Vec<u8>> {
    let map: BTreeMap<&str, Value> = BTreeMap::from([
        ("encryption_profile", json!(SCHEME_STREAM)),
        ("key_ref", json!(context.key_ref)),
        ("content_key_salt", json!(context.content_key_salt)),
        ("producer", json!(context.producer)),
        ("key_commitment", json!(context.key_commitment)),
        ("epoch", json!(context.epoch.to_string())),
        ("segment_index", json!(segment_index)),
        (
            "last_segment_flag",
            json!(if last { FLAG_LAST } else { FLAG_NORMAL }),
        ),
        ("segment_count", json!(context.segment_count)),
        ("media_type", json!(context.media_type)),
        ("size_bytes", json!(context.size_bytes)),
    ]);
    Ok(canonical_json_bytes(&map)?)
}

/// Derive the unique streaming segment count from the plaintext length and
/// fixed segment size. Empty plaintext is one authenticated empty segment.
pub fn stream_segment_count(size_bytes: u64, segment_bytes: u32) -> Result<u32> {
    arkret_models_crypto::stream_segment_count(size_bytes, segment_bytes)
        .map_err(|error| protocol("schema_violation", &error.to_string()))
}

// ─── streaming encrypt ──────────────────────────────────────────────────────

/// Encrypt `plaintext` into `ak.blob.stream_aead.v1` form.
///
/// Returns `(ciphertext, envelope)` where `ciphertext` is the concatenation of
/// every segment ciphertext (each carrying its own AEAD tag) in ascending
/// `segment_index` order. The returned typed envelope is content-addressed
/// over those ciphertext bytes.
pub fn encrypt_stream(
    plaintext: &[u8],
    content_key: &[u8; 32],
    parameters: &StreamEncryptParams,
    resolver: &impl AttachmentGroupStateEpochResolver,
) -> Result<(Vec<u8>, EncryptedAttachment)> {
    let count = stream_segment_count(plaintext.len() as u64, parameters.segment_bytes)?;
    let mut encoder =
        StreamEncryptor::new(plaintext.len() as u64, content_key, parameters, resolver)?;
    let mut ciphertext = Vec::new();
    for index in 0..count {
        let start = index as usize * parameters.segment_bytes as usize;
        let end = start
            .saturating_add(parameters.segment_bytes as usize)
            .min(plaintext.len());
        ciphertext.extend_from_slice(&encoder.push_segment(&plaintext[start..end])?);
    }
    Ok((ciphertext, encoder.finish()?))
}

// ─── streaming decrypt ──────────────────────────────────────────────────────

/// Validated streaming-scheme context, shared by [`StreamDecryptor`] and
/// [`decrypt_stream`]. Construction performs the scheme/alg closure and field
/// presence checks so the hot path only does AEAD + sequencing.
struct StreamContext {
    cipher: XChaCha20Poly1305,
    key_ref: EncryptedAttachmentKeyRef,
    content_key_salt: AttachmentContentKeySalt,
    producer: ContentEndpoint,
    key_commitment: arkret_wire::Hash,
    epoch: u64,
    media_type: String,
    size_bytes: u64,
    segment_bytes: u32,
    segment_count: u32,
    expected_digest: [u8; 32],
}

impl StreamContext {
    fn new(
        env: &AttachmentEnvelopeFields,
        content_key: &[u8; 32],
        resolver: &impl AttachmentGroupStateEpochResolver,
    ) -> Result<Self> {
        if env.scheme != SCHEME_STREAM || env.encryption_algorithm != ALG_STREAM_XCHACHA {
            return Err(protocol(
                "unsupported_attachment_scheme",
                &format!(
                    "scheme={} alg={} not stream XChaCha20-Poly1305",
                    env.scheme, env.encryption_algorithm
                ),
            ));
        }
        let segment_bytes = env
            .segment_bytes
            .ok_or_else(|| protocol("unsupported_attachment_scheme", "missing segment_bytes"))?;
        // Derive and bound the count before any count-proportional allocation.
        let segment_count = stream_segment_count(env.size_bytes, segment_bytes)?;
        let state = attachment_state(&env.key_ref, resolver)?;
        let context = AttachmentContentKeyContext {
            effective_scope: state.effective_scope,
            genesis_event_ref: state.genesis_event_ref,
            epoch: state.epoch,
            scheme: env.scheme.clone(),
            encryption_algorithm: env.encryption_algorithm.clone(),
            content_key_salt: env.content_key_salt.clone(),
            producer: env.producer.clone(),
        };
        context.validate()?;
        let expected = crate::key_commitment::content_key_commitment_sha256(&context, content_key)?;
        if !bool::from(
            expected
                .as_str()
                .as_bytes()
                .ct_eq(env.key_commitment.as_str().as_bytes()),
        ) {
            return Err(protocol(
                "content_key_commitment_mismatch",
                "attachment key differs from authenticated object context",
            ));
        }
        let epoch = state.epoch;

        let parsed_blob_ref = arkret_wire::BlobRef::new(&env.blob_ref)
            .map_err(|_| protocol("schema_violation", "blob_ref is not content-addressed"))?;
        let (_, expected_digest) = parsed_blob_ref.suite_and_digest();

        Ok(Self {
            cipher: cipher_from_key(content_key)?,
            key_ref: env.key_ref.clone(),
            content_key_salt: env.content_key_salt.clone(),
            producer: env.producer.clone(),
            key_commitment: env.key_commitment.clone(),
            epoch,
            media_type: env.media_type.clone(),
            size_bytes: env.size_bytes,
            segment_bytes,
            segment_count,
            expected_digest,
        })
    }

    /// Expected *plaintext* length of `segment_index` per §3.3.1.
    fn expected_plaintext_len(&self, segment_index: u32) -> usize {
        let last_index = self.segment_count - 1;
        if segment_index < last_index {
            self.segment_bytes as usize
        } else {
            // Last segment: size_bytes - segment_bytes * last_index.
            (self.size_bytes - (self.segment_bytes as u64) * (last_index as u64)) as usize
        }
    }
}

/// Incremental decryptor for `ak.blob.stream_aead.v1`.
///
/// Supports Range / progressive playback: feed each segment ciphertext via
/// [`push_segment`](Self::push_segment), which returns that segment's verified
/// plaintext. [`finish`](Self::finish) enforces that a legal last segment was
/// seen and that the overall digest matches the value embedded in `blob_ref`.
///
/// Each §3.3.6 reject path is enforced here; see the inline comments.
pub struct StreamDecryptor {
    ctx: StreamContext,
    /// Next segment_index expected (strict ascending, no gaps) — §3.3.6 (1).
    next_index: u32,
    /// Whether a legal last segment has been accepted — §3.3.6 (3).
    seen_last: bool,
    failure: Option<String>,
    /// The complete commitment retains no ciphertext segments.
    hasher: ContentHasher,
}

impl StreamDecryptor {
    /// Build a decryptor from an envelope, running scheme/alg/field checks.
    pub fn new(
        env: &EncryptedAttachment,
        content_key: &[u8; 32],
        resolver: &impl AttachmentGroupStateEpochResolver,
    ) -> Result<Self> {
        let env = envelope_fields(env)?;
        let parsed_blob_ref = arkret_wire::BlobRef::new(&env.blob_ref)
            .map_err(|_| protocol("schema_violation", "missing content digest suite"))?;
        let suite = parsed_blob_ref.digest_suite_code().digest_suite();
        Ok(Self {
            ctx: StreamContext::new(&env, content_key, resolver)?,
            next_index: 0,
            seen_last: false,
            failure: None,
            hasher: ContentHasher::new(suite),
        })
    }

    /// Push one segment ciphertext (plaintext + 16-byte tag) and return its
    /// AEAD-verified plaintext. The plaintext is only returned after the tag
    /// verifies — §3.3.6 (2).
    pub fn push_segment(
        &mut self,
        segment_index: u32,
        segment_ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        if let Some(message) = &self.failure {
            return Err(Error::Protocol(message.clone()));
        }
        let result = self.push_segment_inner(segment_index, segment_ciphertext);
        if let Err(error) = &result {
            self.failure = Some(match error {
                Error::Protocol(message) => message.clone(),
                _ => format!("schema_violation: consumption stopped after {error}"),
            });
        }
        result
    }

    fn push_segment_inner(
        &mut self,
        segment_index: u32,
        segment_ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        // §3.3.6 (3)/(4): once the last segment was accepted, no further pushes.
        if self.seen_last {
            return Err(protocol(
                "segment_sequence_invalid",
                "segment pushed after the last segment was accepted",
            ));
        }

        // §3.3.6 (6): out-of-range index.
        if segment_index >= self.ctx.segment_count {
            return Err(protocol(
                "segment_bounds_invalid",
                &format!(
                    "segment_index={segment_index} >= segment_count={}",
                    self.ctx.segment_count
                ),
            ));
        }

        // §3.3.6 (5)/(1): replay vs reorder/gap. A repeat of an already-consumed
        // index is replay; any other non-`next_index` value is a sequence error.
        if segment_index != self.next_index {
            if segment_index < self.next_index {
                return Err(protocol(
                    "segment_replay",
                    &format!("segment_index={segment_index} already consumed"),
                ));
            }
            return Err(protocol(
                "segment_sequence_invalid",
                &format!(
                    "out-of-order segment_index={segment_index}, expected {}",
                    self.next_index
                ),
            ));
        }

        let last = segment_index == self.ctx.segment_count - 1;

        // §3.3.6 (6): ciphertext length must equal expected_plaintext_len + TAG.
        // Non-last segments must be exactly segment_bytes; the last is
        // 1..=segment_bytes (empty-plaintext last is 0). Reject before AEAD so a
        // length-tampered segment is bounds-rejected, not just tag-rejected.
        let expected_pt = self.ctx.expected_plaintext_len(segment_index);
        let expected_ct = expected_pt + TAG_LEN;
        if segment_ciphertext.len() != expected_ct {
            return Err(protocol(
                "segment_bounds_invalid",
                &format!(
                    "segment_index={segment_index} ciphertext len={} != expected {expected_ct}",
                    segment_ciphertext.len()
                ),
            ));
        }

        // §3.3.6 (2): per-segment AEAD with the §3.3.2 nonce and §3.3.3 AAD.
        let nonce = segment_nonce(segment_index, last);
        let aad_context = StreamSegmentAadContext {
            key_ref: &self.ctx.key_ref,
            content_key_salt: &self.ctx.content_key_salt,
            producer: &self.ctx.producer,
            key_commitment: &self.ctx.key_commitment,
            epoch: self.ctx.epoch,
            segment_count: self.ctx.segment_count,
            media_type: &self.ctx.media_type,
            size_bytes: self.ctx.size_bytes,
        };
        let aad = stream_segment_aad(&aad_context, segment_index, last)?;
        let plaintext = self
            .ctx
            .cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: segment_ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                protocol(
                    "segment_aead_failed",
                    &format!("segment_index={segment_index} tag check failed"),
                )
            })?;

        // Only after AEAD success do we advance state / accumulate digest input.
        self.hasher.update(segment_ciphertext);
        self.next_index += 1;
        if last {
            self.seen_last = true;
        }
        Ok(plaintext)
    }

    /// Finalize: require that a legal last segment was accepted and that the
    /// overall ciphertext digest matches — §3.3.6 (3)/(4)/(7).
    pub fn finish(self) -> Result<()> {
        if let Some(message) = self.failure {
            return Err(Error::Protocol(message));
        }
        // §3.3.6 (3)/(4): no legal last segment ⇒ truncated stream.
        if !self.seen_last {
            return Err(protocol(
                "segment_stream_truncated",
                "stream ended without a legal last segment",
            ));
        }
        // Defensive: all declared segments must have been consumed.
        if self.next_index != self.ctx.segment_count {
            return Err(protocol(
                "segment_stream_truncated",
                &format!(
                    "consumed {} of {} segments",
                    self.next_index, self.ctx.segment_count
                ),
            ));
        }
        // §3.3.6 (7): recompute the concatenated ciphertext digest.
        let (_, actual) = self.hasher.finish_bytes();
        if actual != self.ctx.expected_digest {
            return Err(protocol(
                "digest_mismatch",
                "recomputed ciphertext digest differs from envelope blob_ref",
            ));
        }
        Ok(())
    }
}

/// One-shot streaming decrypt. Splits `ciphertext` at segment boundaries,
/// drives a [`StreamDecryptor`] in order, and runs every §3.3.6 check before
/// returning the recovered plaintext.
pub fn decrypt_stream(
    ciphertext: &[u8],
    env: &EncryptedAttachment,
    content_key: &[u8; 32],
    resolver: &impl AttachmentGroupStateEpochResolver,
) -> Result<Vec<u8>> {
    let mut decryptor = StreamDecryptor::new(env, content_key, resolver)?;
    let ctx = &decryptor.ctx;
    let segment_count = ctx.segment_count;
    let segment_bytes = ctx.segment_bytes as usize;

    let total = usize::try_from(ctx.size_bytes + u64::from(segment_count) * TAG_LEN as u64)
        .map_err(|_| protocol("segment_bounds_invalid", "ciphertext exceeds address space"))?;
    if ciphertext.len() != total {
        return Err(protocol(
            "segment_bounds_invalid",
            &format!(
                "ciphertext len={} != expected total {total}",
                ciphertext.len()
            ),
        ));
    }

    let mut plaintext = Vec::with_capacity(ctx.size_bytes as usize);
    let mut offset = 0usize;
    for index in 0..segment_count {
        let seg_len = if index + 1 == segment_count {
            total - offset
        } else {
            segment_bytes + TAG_LEN
        };
        let segment = &ciphertext[offset..offset + seg_len];
        offset += seg_len;
        let segment_plaintext = decryptor.push_segment(index, segment)?;
        plaintext.extend_from_slice(&segment_plaintext);
    }
    decryptor.finish()?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests;
