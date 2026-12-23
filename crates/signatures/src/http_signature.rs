//! RFC 9421 HTTP Message Signatures (Ed25519) + RFC 9530 Content-Digest.
//!
//! This module is HTTP-framework agnostic: callers extract method,
//! target-uri, and headers from their own request object (Salvo,
//! reqwest, hyper, etc.) and hand them to the canonicalization
//! helpers. The module owns:
//!
//! 1. Parsing the `Signature-Input` and `Signature` headers.
//! 2. Building the canonical signing string from a typed request description
//!    ([`SignedRequestParts`]).
//! 3. Computing and verifying the RFC 9530 `Content-Digest` for the request body.
//! 4. Ed25519 sign / verify on the canonical message bytes.
//!
//! Wire shape (matches floria's verifier and coland's fanout signer):
//!
//! ```text
//! Signature-Input: sig1=("@method" "@target-uri" "@authority" \
//!     "content-digest" "source-service-id" \
//!     "destination-service-id");\
//!     created=1715990000;expires=1715990300;\
//!     keyid="did:webvh:z6mkfixture:sync.example.com#push";alg="ed25519"
//! Signature: sig1=:BASE64URLSAFE_OR_STANDARD_64B:
//! Content-Digest: sha-256=:BASE64STANDARD_32B:
//! ```
//!
//! The signing string emitted by [`canonical_message`] follows RFC
//! 9421 §2.5 verbatim (one `"name": value` line per covered component,
//! then a trailing `"@signature-params": (...)` line whose value is
//! the canonically serialized structured-field inner list and parameters).
//!
//! All signature / public-key fields are base64. The `Signature`
//! header value is base64 *standard* (per RFC 9421 §3.1 Inner List
//! Byte Sequence syntax), so [`encode_signature_b64`] /
//! [`decode_signature_b64`] use the standard alphabet rather than
//! URL-safe.

use std::collections::BTreeSet;

use arkret_canonical::{base64_standard_decode, base64_standard_encode};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use thiserror::Error;

pub use crate::generated::http_signature_contract::{
    HTTP_SIGNATURE_COMMON_COVERED_COMPONENTS, HTTP_SIGNATURE_CREATED_SKEW_SECONDS,
    HTTP_SIGNATURE_FRESHNESS_PROFILE_ID, HTTP_SIGNATURE_MAX_LIFETIME_SECONDS,
    HTTP_SIGNATURE_REQUIRED_PARAMETERS, HTTP_SIGNATURE_SCENARIOS, HttpSignatureScenario,
    HttpSignatureScenarioDescriptor, http_signature_scenario_descriptor,
};

/// Errors emitted by the RFC 9421 helpers.
///
/// Verifiers are expected to map these into their HTTP-framework
/// rejection type (e.g. `401 signature_invalid` in floria). No
/// stringly-typed variants — each variant pinpoints the failure
/// kind precisely so callers can branch on it.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignatureError {
    /// The `Signature-Input` header is empty, missing the `label=`
    /// prefix, or has an unbalanced component list.
    #[error("signature-input header is malformed")]
    MalformedSignatureInput,
    /// The component list inside `(...)` is empty.
    #[error("signature-input must cover at least one component")]
    EmptyCoveredComponents,
    /// A required `;name=value` parameter is missing (created, expires,
    /// keyid, alg).
    #[error("signature-input is missing required parameter `{0}`")]
    MissingSignatureInputParameter(&'static str),
    /// A parameter value (e.g. `created=`) failed to parse as the
    /// expected primitive (i64, bool, string).
    #[error("signature-input parameter `{0}` has an invalid value")]
    InvalidSignatureInputParameter(&'static str),
    /// The configured / declared algorithm is not `ed25519`.
    #[error("unsupported signature algorithm: `{0}`")]
    UnsupportedAlgorithm(String),
    /// The `Signature` header is empty, missing the `label=:...:`
    /// wrapping, or does not contain the label declared in
    /// `Signature-Input`.
    #[error("signature header is malformed or missing label `{0}`")]
    MalformedSignatureHeader(String),
    /// A covered component (e.g. a header) was declared in
    /// `Signature-Input` but the value is missing or empty in the
    /// request.
    #[error("covered component `{0}` is missing from the request")]
    MissingCoveredComponent(String),
    /// A covered component name is not recognized (e.g.
    /// `@request-target` is not implemented).
    #[error("unknown covered component: `{0}`")]
    UnknownCoveredComponent(String),
    /// The `Content-Digest` header value did not parse as RFC 9530
    /// dictionary syntax, or uses an unsupported algorithm.
    #[error("content-digest header is malformed or unsupported")]
    MalformedContentDigest,
    /// The `Content-Digest` value did not match the recomputed hash
    /// of the request body.
    #[error("content-digest does not match request body")]
    ContentDigestMismatch,
    /// The base64-encoded `Signature` value did not decode.
    #[error("signature value is not valid base64")]
    InvalidSignatureBase64,
    /// The decoded `Signature` value is not 64 bytes (Ed25519).
    #[error("ed25519 signature must be 64 bytes")]
    InvalidSignatureLength,
    /// Ed25519 verification failed (math, not transport).
    #[error("ed25519 signature verification failed")]
    SignatureInvalid,
    /// The provided public key bytes are not a valid Ed25519
    /// verifying key.
    #[error("ed25519 public key is invalid")]
    InvalidPublicKey,
}

/// Policy-layer failures after the RFC 9421 headers have parsed.
///
/// [`SignatureError`] covers syntax, canonicalization and Ed25519 math. This
/// error covers deployment/profile policy: the minimum covered components,
/// digest presence and accepted `created` / `expires` window.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignaturePolicyError {
    /// A caller tried to activate a conditional component that the selected
    /// canonical scenario does not register.
    #[error("component `{0}` is not conditional in the selected HTTP signature scenario")]
    UnregisteredConditionalComponent(String),
    /// The signature did not cover every component required by the caller.
    #[error("signature input does not cover every required component")]
    MissingRequiredCoveredComponent,
    /// The profile requires a `Content-Digest` header and the caller did not
    /// supply one.
    #[error("content-digest header is required by signature policy")]
    MissingContentDigest,
    /// `expires` is earlier than `created`.
    #[error("signature validity window is invalid")]
    InvalidValidityWindow,
    /// `created` is too far in the future for the accepted clock skew.
    #[error("signature was created in the future")]
    CreatedInFuture,
    /// `created` is too far in the past for the accepted clock skew.
    #[error("signature creation time is too old")]
    CreatedTooOld,
    /// `expires` is older than the accepted clock skew.
    #[error("signature has expired")]
    Expired,
}

/// End-to-end raw HTTP message verification failures.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum HttpMessageVerificationError {
    /// Signed JSON requests must be transmitted without content codings so the
    /// verified bytes are the exact canonical JSON bytes the application
    /// parses.
    #[error("signed canonical JSON request must not use Content-Encoding")]
    ContentEncodingNotAllowed,
    /// The raw request body was valid JSON but not byte-for-byte canonical
    /// Arkret JSON.
    #[error("signed request body is not canonical JSON: {0}")]
    NonCanonicalJson(String),
    /// A required HTTP header is absent after case-insensitive lookup.
    #[error("required HTTP message signature header `{0}` is missing")]
    MissingHeader(&'static str),
    /// RFC 9421 / RFC 9530 parsing, canonicalization or signature math failed.
    #[error(transparent)]
    Signature(#[from] SignatureError),
    /// Arkret profile policy rejected the otherwise parseable signature input.
    #[error(transparent)]
    Policy(#[from] SignaturePolicyError),
}

/// Successful raw HTTP message signature verification result.
///
/// This result proves the RFC 9421 signature, the optional RFC 9530
/// `Content-Digest`, and the configured validity window. It does not prove
/// request freshness by itself: this layer does not maintain replay state.
/// Consumers MUST keep a seen-message cache keyed by deployment policy, for
/// example by `(authenticated_signer, resolved_key_id, nonce)`,
/// and reject duplicate verified requests within the accepted window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHttpMessageSignature {
    /// Parsed `Signature-Input` parameters that were verified.
    pub signature_input: SignatureInput,
    /// Parsed and body-verified `Content-Digest`, when supplied.
    pub content_digest: Option<ContentDigest>,
    /// Exact RFC 9421 canonical bytes that were verified.
    pub canonical_message: Vec<u8>,
}

/// Headers and canonical bytes produced by the canonical HTTP-message signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHttpMessage {
    /// Complete RFC 9421 `Signature-Input` header value.
    pub signature_input_header: String,
    /// Complete RFC 9421 `Signature` header value.
    pub signature_header: String,
    /// Exact bytes covered by the Ed25519 signature.
    pub canonical_message: Vec<u8>,
}

/// Failure while constructing a canonical signed HTTP message.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum HttpMessageSigningError {
    #[error("HTTP signing provider failed: {0}")]
    Provider(String),
    /// Scenario/component policy could not be constructed or validated.
    #[error(transparent)]
    Policy(#[from] SignaturePolicyError),
    /// RFC 9421 formatting or canonicalization failed.
    #[error(transparent)]
    Signature(#[from] SignatureError),
}

// =====================================================================
// SignatureInput — parsed `Signature-Input` header
// =====================================================================

/// A single covered component referenced by a `Signature-Input`
/// header. Distinguishes derived components (`@method`, `@target-uri`,
/// `@authority`) from named headers so canonicalization can branch
/// without re-parsing strings.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Component {
    /// `@method` — the HTTP method exactly as received. RFC 9421
    /// §2.2.1 explicitly forbids case transformation.
    Method,
    /// `@target-uri` — full request URI per RFC 9421 §2.2.2.
    TargetUri,
    /// `@authority` — request authority (host + optional port) per
    /// RFC 9421 §2.2.3.
    Authority,
    /// `@path` — request path per RFC 9421 §2.2.5. Used by coland's
    /// fanout signer.
    Path,
    /// Raw query including the leading question mark (RFC 9421 section 2.2.7).
    Query,
    /// Named lowercase header. Re-emitted as `"name": value` in the
    /// signing string with whitespace trimmed.
    Header(String),
}

impl Component {
    /// The canonical wire form (RFC 9421 §2.1) of this component
    /// name, e.g. `@method` or `content-digest`. Always lowercase.
    pub fn canonical_name(&self) -> String {
        match self {
            Component::Method => "@method".to_owned(),
            Component::TargetUri => "@target-uri".to_owned(),
            Component::Authority => "@authority".to_owned(),
            Component::Path => "@path".to_owned(),
            Component::Query => "@query".to_owned(),
            Component::Header(name) => name.to_ascii_lowercase(),
        }
    }

    /// Parse a component name (already stripped of surrounding
    /// quotes) into its typed form. Lowercases header names.
    pub fn parse(name: &str) -> Component {
        match name {
            "@method" => Component::Method,
            "@target-uri" => Component::TargetUri,
            "@authority" => Component::Authority,
            "@path" => Component::Path,
            "@query" => Component::Query,
            other => Component::Header(other.to_ascii_lowercase()),
        }
    }
}

/// Parsed `Signature-Input` header. RFC 9421 §2.5 — the header maps a
/// signature `label` to a covered component list and a `;`-separated
/// parameter list (created, expires, keyid, alg, nonce, …).
///
/// Only the parameters listed below are surfaced; unknown parameters
/// are preserved in [`Self::params_value`] in canonical structured-field form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInput {
    /// The signature label (e.g. `sig1`).
    pub label: String,
    /// Covered components in declaration order. Order matters — it is
    /// re-emitted verbatim in the signing string.
    pub covered_components: Vec<Component>,
    /// `created` parameter (Unix seconds). Required by the v1
    /// federation / push profile.
    pub created: i64,
    /// `expires` parameter (Unix seconds). Required by the v1
    /// federation / push profile.
    pub expires: i64,
    /// `keyid` parameter — the key fingerprint or DID fragment the
    /// verifier should look up.
    pub key_id: String,
    /// Canonical 128-bit per-delivery replay token.
    pub nonce: String,
    /// `alg` parameter — must be `ed25519` for this v1 profile.
    pub algorithm: String,
    /// Canonically serialized structured-field inner list and parameters
    /// used for the `@signature-params` signature base line.
    pub params_value: String,
}

/// Generate the signed RFC 9421 nonce independently of business idempotency.
pub fn fresh_transport_nonce() -> Result<String, SignatureError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| SignatureError::InvalidSignatureInputParameter("nonce"))?;
    Ok(arkret_canonical::base64url_encode(bytes))
}

fn validate_transport_nonce(value: &str) -> Result<&str, SignatureError> {
    if value.len() == 22
        && arkret_canonical::base64url_decode(value).is_ok_and(|bytes| {
            bytes.len() == 16 && arkret_canonical::base64url_encode(bytes) == value
        })
    {
        Ok(value)
    } else {
        Err(SignatureError::InvalidSignatureInputParameter("nonce"))
    }
}

impl SignatureInput {
    /// Returns true if every component in `required` is covered by
    /// this signature input. Used by verifiers to enforce a minimum
    /// covered-component set (floria requires `@method`,
    /// `@target-uri`, `@authority`, `content-digest`, the two
    /// service-ID headers).
    pub fn covers_all(&self, required: &[Component]) -> bool {
        let covered: BTreeSet<String> = self
            .covered_components
            .iter()
            .map(Component::canonical_name)
            .collect();
        required
            .iter()
            .all(|c| covered.contains(&c.canonical_name()))
    }
}

/// HTTP Message Signature profile policy shared by services such as floria and
/// flagon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureVerificationPolicy {
    required_components: Vec<Component>,
    require_content_digest: bool,
    max_clock_skew_seconds: i64,
    max_validity_window_seconds: i64,
}

impl SignatureVerificationPolicy {
    /// Build a policy with an explicit required-component set.
    pub fn new(required_components: impl Into<Vec<Component>>) -> Self {
        Self {
            required_components: required_components.into(),
            require_content_digest: true,
            max_clock_skew_seconds: HTTP_SIGNATURE_CREATED_SKEW_SECONDS,
            max_validity_window_seconds: HTTP_SIGNATURE_MAX_LIFETIME_SECONDS,
        }
    }

    /// Build the policy registered for one canonical HTTP-signature scenario.
    ///
    /// `applicable_conditional_components` names only the conditions that are
    /// true for this concrete request (for example `content-digest` when it has
    /// a body). The common contract, inherited scenario components, freshness
    /// values, and unconditional scenario components are generated from the
    /// canonical contract registry.
    pub fn for_scenario(
        scenario: HttpSignatureScenario,
        applicable_conditional_components: &[&str],
    ) -> Result<Self, SignaturePolicyError> {
        let required =
            http_signature_scenario_components(scenario, applicable_conditional_components)?;
        let require_content_digest = required
            .iter()
            .any(|component| component.canonical_name() == "content-digest");
        Ok(Self {
            required_components: required,
            require_content_digest,
            max_clock_skew_seconds: HTTP_SIGNATURE_CREATED_SKEW_SECONDS,
            max_validity_window_seconds: HTTP_SIGNATURE_MAX_LIFETIME_SECONDS,
        })
    }

    /// Minimal Arkret service-ingest policy: method, absolute target URI,
    /// authority and content digest must all be covered.
    pub fn service_ingest() -> Self {
        Self::new(vec![
            Component::Method,
            Component::TargetUri,
            Component::Authority,
            Component::Header("content-digest".to_owned()),
        ])
    }

    /// Require a `Content-Digest` header independently of whether the signature
    /// declares `content-digest` as a covered component.
    pub fn require_content_digest(mut self, require: bool) -> Self {
        self.require_content_digest = require;
        self
    }

    /// Configure accepted clock skew around `created`.
    pub fn max_clock_skew_seconds(mut self, seconds: i64) -> Self {
        let ceiling = arkret_wire::protocol_time_tolerance_scenario_descriptor(
            arkret_wire::ProtocolTimeToleranceScenario::HttpSignature,
        )
        .tolerance_ms()
            / 1000;
        self.max_clock_skew_seconds = seconds.clamp(0, ceiling);
        self
    }

    /// Configure the maximum accepted `expires - created` lifetime.
    pub fn max_validity_window_seconds(mut self, seconds: i64) -> Self {
        self.max_validity_window_seconds = seconds.clamp(0, HTTP_SIGNATURE_MAX_LIFETIME_SECONDS);
        self
    }

    /// Validate the policy against a parsed [`SignatureInput`].
    ///
    /// `content_digest_header` is the raw `Content-Digest` header value, if the
    /// transport supplied one. Callers should still parse and verify the digest
    /// bytes with [`ContentDigest::parse`] and [`verify_content_digest`].
    pub fn validate(
        &self,
        signature_input: &SignatureInput,
        content_digest_header: Option<&str>,
        now_unix_seconds: i64,
    ) -> Result<(), SignaturePolicyError> {
        if !signature_input.covers_all(&self.required_components) {
            return Err(SignaturePolicyError::MissingRequiredCoveredComponent);
        }
        if self.require_content_digest
            && content_digest_header.is_none_or(|value| value.trim().is_empty())
        {
            return Err(SignaturePolicyError::MissingContentDigest);
        }
        if signature_input.expires <= signature_input.created {
            return Err(SignaturePolicyError::InvalidValidityWindow);
        }
        if signature_input
            .expires
            .saturating_sub(signature_input.created)
            > self.max_validity_window_seconds
        {
            return Err(SignaturePolicyError::InvalidValidityWindow);
        }
        let clock = arkret_wire::ProtocolTimeToleranceScenario::HttpSignature.rule();
        if signature_input
            .expires
            .saturating_sub(signature_input.created)
            > clock.max_lifetime_ms.expect("registered HTTP lifetime") / 1000
        {
            return Err(SignaturePolicyError::InvalidValidityWindow);
        }
        let skew = self.max_clock_skew_seconds.min(clock.tolerance_ms() / 1000);
        if signature_input.created > now_unix_seconds.saturating_add(skew) {
            return Err(SignaturePolicyError::CreatedInFuture);
        }
        if signature_input.expires <= now_unix_seconds {
            return Err(SignaturePolicyError::Expired);
        }
        if signature_input.created < now_unix_seconds.saturating_sub(skew) {
            return Err(SignaturePolicyError::CreatedTooOld);
        }
        Ok(())
    }
}

/// Resolve the generated minimum covered-component set for a concrete request.
///
/// The returned order is deterministic for signing, but the canonical contract
/// treats the set as a minimum and assigns no semantic meaning to its order.
pub fn http_signature_scenario_components(
    scenario: HttpSignatureScenario,
    applicable_conditional_components: &[&str],
) -> Result<Vec<Component>, SignaturePolicyError> {
    let mut required = HTTP_SIGNATURE_COMMON_COVERED_COMPONENTS
        .iter()
        .map(|component| Component::parse(component))
        .collect::<Vec<_>>();
    let mut registered_conditionals = BTreeSet::new();
    let mut current = Some(scenario);
    let mut visited = Vec::new();
    while let Some(value) = current {
        if visited.contains(&value) {
            break;
        }
        visited.push(value);
        let descriptor = http_signature_scenario_descriptor(value);
        required.extend(
            descriptor
                .additional_covered_components
                .iter()
                .map(|component| Component::parse(component)),
        );
        registered_conditionals.extend(
            descriptor
                .conditional_covered_components
                .iter()
                .map(|conditional| conditional.component),
        );
        current = descriptor.extends;
    }
    for component in applicable_conditional_components {
        if !registered_conditionals.contains(component) {
            return Err(SignaturePolicyError::UnregisteredConditionalComponent(
                (*component).to_owned(),
            ));
        }
        required.push(Component::parse(component));
    }
    let mut seen = BTreeSet::new();
    required.retain(|component| seen.insert(component.canonical_name()));
    Ok(required)
}

/// Sign one HTTP request under a generated Arkret HTTP-signature scenario.
///
/// This is the production authoring counterpart to
/// [`verify_signed_http_message`]. It owns the generated component set, the
/// registered validity-window ceiling, the exact `Signature-Input` formatting,
/// RFC 9421 canonicalization, Ed25519 signing, and the `Signature` envelope.
/// Framework adapters only provide [`SignedRequestParts`] and copy the two
/// returned headers onto the request.
#[allow(clippy::too_many_arguments)]
pub fn sign_http_message_for_scenario(
    request: &SignedRequestParts,
    scenario: HttpSignatureScenario,
    applicable_conditional_components: &[&str],
    label: &str,
    key_id: &str,
    created: i64,
    signing_key: &SigningKey,
) -> Result<SignedHttpMessage, HttpMessageSigningError> {
    sign_http_message_for_scenario_with_nonce(
        request,
        scenario,
        applicable_conditional_components,
        label,
        key_id,
        created,
        None,
        signing_key,
    )
}

/// Sign one HTTP request under a generated Arkret HTTP-signature scenario with
/// a fresh or caller-supplied RFC 9421 `nonce` signature parameter.
#[allow(clippy::too_many_arguments)]
pub fn sign_http_message_for_scenario_with_nonce(
    request: &SignedRequestParts,
    scenario: HttpSignatureScenario,
    applicable_conditional_components: &[&str],
    label: &str,
    key_id: &str,
    created: i64,
    nonce: Option<&str>,
    signing_key: &SigningKey,
) -> Result<SignedHttpMessage, HttpMessageSigningError> {
    let (input, message) = prepare_message(
        request,
        scenario,
        applicable_conditional_components,
        label,
        key_id,
        created,
        nonce,
    )?;
    let signature = sign_message(&message, signing_key);
    finish_message(label, input, message, &signature)
}

/// Use an opaque Ed25519 key and the same RFC 9421 input as the local signer.
pub async fn sign_http_message_with_provider<S: crate::TranscriptSigner + ?Sized>(
    request: &SignedRequestParts,
    scenario: HttpSignatureScenario,
    applicable_conditional_components: &[&str],
    label: &str,

    created: i64,
    nonce: Option<&str>,
    signer: &S,
) -> Result<SignedHttpMessage, HttpMessageSigningError> {
    let (input, message) = prepare_message(
        request,
        scenario,
        applicable_conditional_components,
        label,
        signer.key_id(),
        created,
        nonce,
    )?;
    let bytes = crate::sign_checked(signer, &message)
        .await
        .map_err(|e| HttpMessageSigningError::Provider(e.to_string()))?;
    finish_message(label, input, message, &encode_signature_b64(&bytes))
}

fn prepare_message(
    request: &SignedRequestParts,
    scenario: HttpSignatureScenario,
    applicable_conditional_components: &[&str],
    label: &str,
    key_id: &str,
    created: i64,
    nonce: Option<&str>,
) -> Result<(String, Vec<u8>), HttpMessageSigningError> {
    let covered = http_signature_scenario_components(scenario, applicable_conditional_components)?;
    if !is_valid_signature_label(label) {
        return Err(SignatureError::MalformedSignatureInput.into());
    }
    if key_id.is_empty()
        || !key_id
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b';'))
    {
        return Err(SignatureError::InvalidSignatureInputParameter("keyid").into());
    }
    let nonce_segment = match nonce {
        Some(raw) => validate_transport_nonce(raw)?.to_owned(),
        None => fresh_transport_nonce()?,
    };
    let expires = created.saturating_add(HTTP_SIGNATURE_MAX_LIFETIME_SECONDS);
    let covered_wire = covered
        .iter()
        .map(|component| format!("\"{}\"", component.canonical_name()))
        .collect::<Vec<_>>()
        .join(" ");
    let signature_input_header = format!(
        "{label}=({covered_wire});created={created};expires={expires};nonce=\"{nonce_segment}\";keyid=\"{key_id}\";alg=\"ed25519\""
    );
    let signature_input = parse_signature_input(&signature_input_header)?;
    SignatureVerificationPolicy::for_scenario(scenario, applicable_conditional_components)?
        .validate(&signature_input, request.body_digest.as_deref(), created)?;
    let canonical_message = canonical_message(request, &signature_input)?;
    Ok((signature_input_header, canonical_message))
}

fn finish_message(
    label: &str,
    signature_input_header: String,
    canonical_message: Vec<u8>,
    signature: &str,
) -> Result<SignedHttpMessage, HttpMessageSigningError> {
    let signature_header = format_signature_header(label, signature)?;
    Ok(SignedHttpMessage {
        signature_input_header,
        signature_header,
        canonical_message,
    })
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests;

#[cfg(test)]
mod canonical_ingress_order_tests;

mod parsing;
pub use parsing::*;
mod verification;
pub use verification::*;
