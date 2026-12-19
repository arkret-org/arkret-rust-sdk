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
        self.max_clock_skew_seconds = seconds.max(0);
        self
    }

    /// Configure the maximum accepted `expires - created` lifetime.
    pub fn max_validity_window_seconds(mut self, seconds: i64) -> Self {
        self.max_validity_window_seconds = seconds.max(0);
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
        let skew = self.max_clock_skew_seconds;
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
    let signature = sign_message(&canonical_message, signing_key);
    let signature_header = format_signature_header(label, &signature)?;
    Ok(SignedHttpMessage {
        signature_input_header,
        signature_header,
        canonical_message,
    })
}

/// Parse a `Signature-Input` header value. Accepts the format emitted
/// by floria, chime, and coland:
///
/// ```text
/// label=("@method" "@target-uri" ...);created=...;expires=...;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid="...";alg="ed25519"
/// ```
pub fn parse_signature_input(header: &str) -> Result<SignatureInput, SignatureError> {
    let malformed = || SignatureError::MalformedSignatureInput;
    if !header.is_ascii()
        || header
            .bytes()
            .any(|byte| byte < b' ' && byte != b'\t' || byte == 127)
    {
        return Err(malformed());
    }
    let (label, remainder) = header
        .trim_matches([' ', '\t'])
        .split_once('=')
        .ok_or_else(malformed)?;
    if !is_valid_signature_label(label) {
        return Err(malformed());
    }
    let mut input = remainder
        .strip_prefix('(')
        .ok_or_else(malformed)?
        .trim_start_matches(' ');
    let mut covered_components = Vec::new();
    let mut component_names = BTreeSet::new();
    loop {
        if let Some(rest) = input.strip_prefix(')') {
            input = rest;
            break;
        }
        let name = take_sfv_string(&mut input)?;
        let component = checked_component(&name)?;
        if !component_names.insert(name) {
            return Err(malformed());
        }
        covered_components.push(component);
        if !input.starts_with(')') && !input.starts_with(' ') {
            return Err(malformed());
        }
        input = input.trim_start_matches(' ');
    }
    if covered_components.is_empty() {
        return Err(SignatureError::EmptyCoveredComponents);
    }
    let mut params_value = format!(
        "({})",
        covered_components
            .iter()
            .map(|component| sfv_quote(&component.canonical_name()))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let mut names = BTreeSet::new();
    let (mut created, mut expires, mut nonce, mut key_id, mut algorithm) =
        (None, None, None, None, None);
    while !input.is_empty() {
        input = input
            .strip_prefix(';')
            .ok_or_else(malformed)?
            .trim_start_matches(' ');
        let name_end = input
            .find(|ch: char| !matches!(ch, 'a'..='z' | '0'..='9' | '_' | '-' | '.' | '*'))
            .unwrap_or(input.len());
        let (name, rest) = input.split_at(name_end);
        if !is_valid_signature_label(name) || !names.insert(name) {
            return Err(malformed());
        }
        input = rest;
        let (value, canonical) = if let Some(rest) = input.strip_prefix('=') {
            input = rest;
            if input.starts_with('"') {
                let value = take_sfv_string(&mut input)?;
                let canonical = sfv_quote(&value);
                (Some(value), canonical)
            } else {
                let end = input.find(';').unwrap_or(input.len());
                let (raw, rest) = input.split_at(end);
                input = rest;
                (None, canonical_bare_item(raw).ok_or_else(malformed)?)
            }
        } else {
            (None, "?1".to_owned())
        };
        let integer = |parameter| {
            canonical
                .parse::<i64>()
                .map_err(|_| SignatureError::InvalidSignatureInputParameter(parameter))
        };
        match name {
            "created" => created = Some(integer("created")?),
            "expires" => expires = Some(integer("expires")?),
            "nonce" => {
                nonce = Some(
                    validate_transport_nonce(
                        value
                            .as_deref()
                            .ok_or(SignatureError::InvalidSignatureInputParameter("nonce"))?,
                    )?
                    .to_owned(),
                )
            }
            "keyid" => {
                key_id = Some(
                    value
                        .filter(|value| !value.is_empty())
                        .ok_or(SignatureError::InvalidSignatureInputParameter("keyid"))?,
                )
            }
            "alg" => {
                algorithm = Some(
                    value
                        .filter(|value| !value.is_empty())
                        .ok_or(SignatureError::InvalidSignatureInputParameter("alg"))?,
                )
            }
            _ => {}
        }
        params_value.push(';');
        params_value.push_str(name);
        if canonical != "?1" {
            params_value.push('=');
            params_value.push_str(&canonical);
        }
    }
    Ok(SignatureInput {
        nonce: nonce.ok_or(SignatureError::MissingSignatureInputParameter("nonce"))?,
        label: label.to_owned(),
        covered_components,
        created: created.ok_or(SignatureError::MissingSignatureInputParameter("created"))?,
        expires: expires.ok_or(SignatureError::MissingSignatureInputParameter("expires"))?,
        key_id: key_id.ok_or(SignatureError::MissingSignatureInputParameter("keyid"))?,
        algorithm: algorithm.ok_or(SignatureError::MissingSignatureInputParameter("alg"))?,
        params_value,
    })
}

fn take_sfv_string(input: &mut &str) -> Result<String, SignatureError> {
    let malformed = || SignatureError::MalformedSignatureInput;
    let raw = input.strip_prefix('"').ok_or_else(malformed)?;
    let mut decoded = String::new();
    let mut chars = raw.char_indices();
    while let Some((index, ch)) = chars.next() {
        match ch {
            '"' => {
                *input = &raw[index + 1..];
                return Ok(decoded);
            }
            '\\' => match chars.next() {
                Some((_, ch @ ('\\' | '"'))) => decoded.push(ch),
                _ => return Err(malformed()),
            },
            ' '..='~' => decoded.push(ch),
            _ => return Err(malformed()),
        }
    }
    Err(malformed())
}

fn sfv_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn canonical_bare_item(value: &str) -> Option<String> {
    if matches!(value, "?0" | "?1") {
        return Some(value.to_owned());
    }
    if let Some(encoded) = value
        .strip_prefix(':')
        .and_then(|rest| rest.strip_suffix(':'))
    {
        let bytes = base64_standard_decode(encoded).ok()?;
        return Some(format!(":{}:", base64_standard_encode(bytes)));
    }
    if value.starts_with(|ch: char| ch == '-' || ch.is_ascii_digit()) {
        let digits = value.strip_prefix('-').unwrap_or(value);
        let (whole, fraction) = digits
            .split_once('.')
            .map_or((digits, None), |(whole, fraction)| (whole, Some(fraction)));
        let max = if fraction.is_some() { 12 } else { 15 };
        if whole.is_empty() || whole.len() > max || !whole.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let whole: i64 = whole.parse().ok()?;
        if let Some(fraction) = fraction {
            if fraction.is_empty()
                || fraction.len() > 3
                || !fraction.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let fraction = fraction.trim_end_matches('0');
            let sign = if value.starts_with('-') && (whole != 0 || !fraction.is_empty()) {
                "-"
            } else {
                ""
            };
            return Some(format!(
                "{sign}{whole}.{}",
                if fraction.is_empty() { "0" } else { fraction }
            ));
        }
        return value.parse::<i64>().ok().map(|number| number.to_string());
    }
    if value.starts_with(|ch: char| ch == '*' || ch.is_ascii_alphabetic())
        && value
            .bytes()
            .all(|byte| is_http_token_byte(byte) || matches!(byte, b':' | b'/'))
    {
        return Some(value.to_owned());
    }
    None
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn checked_component(name: &str) -> Result<Component, SignatureError> {
    if matches!(
        name,
        "@method" | "@target-uri" | "@authority" | "@path" | "@query"
    ) {
        return Ok(Component::parse(name));
    }
    if name.is_empty()
        || matches!(name, "created" | "expires" | "nonce")
        || !name
            .bytes()
            .all(|byte| is_http_token_byte(byte) && !byte.is_ascii_uppercase())
    {
        return Err(SignatureError::UnknownCoveredComponent(name.to_owned()));
    }
    Ok(Component::parse(name))
}

/// Parse the `Signature` header value and return the raw signature
/// bytes for the requested label. The header may contain multiple
/// signatures (RFC 9421 §4.2) separated by `,` — this helper returns
/// the bytes for `label` only.
pub fn parse_signature_header(header: &str, label: &str) -> Result<Vec<u8>, SignatureError> {
    let malformed = || SignatureError::MalformedSignatureHeader(label.to_owned());
    let mut names = BTreeSet::new();
    let mut signature = None;
    for part in header.split(',') {
        let (candidate, value) = part
            .trim_matches([' ', '\t'])
            .split_once("=:")
            .ok_or_else(malformed)?;
        if !is_valid_signature_label(candidate) || !names.insert(candidate) {
            return Err(malformed());
        }
        let encoded = value.strip_suffix(':').ok_or_else(malformed)?;
        let bytes =
            base64_standard_decode(encoded).map_err(|_| SignatureError::InvalidSignatureBase64)?;
        if base64_standard_encode(&bytes) != encoded {
            return Err(malformed());
        }
        if candidate == label {
            signature = Some(bytes);
        }
    }
    signature.ok_or_else(malformed)
}

/// Format a minimal `Signature-Input` header value from a typed component list.
///
/// This helper intentionally formats only the `label=(...)` component list. Some
/// caller-side contexts, such as Chime device-registration proofs, attach
/// deployment metadata in separate headers and let an external signer decide
/// whether to add RFC 9421 parameters such as `created`, `expires` or `keyid`.
pub fn format_signature_input_component_list(
    label: &str,
    covered_components: &[Component],
) -> Result<String, SignatureError> {
    if !is_valid_signature_label(label) {
        return Err(SignatureError::MalformedSignatureInput);
    }
    if covered_components.is_empty() {
        return Err(SignatureError::EmptyCoveredComponents);
    }

    let mut names = BTreeSet::new();
    let mut covered = Vec::new();
    for component in covered_components {
        let name = component.canonical_name();
        checked_component(&name)?;
        if matches!(component, Component::Header(_)) && name.starts_with('@') {
            return Err(SignatureError::UnknownCoveredComponent(name));
        }
        if !names.insert(name.clone()) {
            return Err(SignatureError::MalformedSignatureInput);
        }
        covered.push(sfv_quote(&name));
    }
    let covered = covered.join(" ");
    Ok(format!("{label}=({covered})"))
}

/// Format a `Signature` header value for an externally computed signature.
///
/// This does not verify the signature bytes. It validates the wire envelope used
/// by RFC 9421 (`label=:...:`) while allowing callers to supply a detached
/// signature from an HSM, browser wallet or DID-proof layer.
pub fn format_signature_header(label: &str, signature: &str) -> Result<String, SignatureError> {
    if !is_valid_signature_label(label)
        || signature.trim().is_empty()
        || !signature
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b':')
    {
        return Err(SignatureError::MalformedSignatureHeader(label.to_owned()));
    }

    Ok(format!("{label}=:{signature}:"))
}

fn is_valid_signature_label(label: &str) -> bool {
    label.starts_with(|ch: char| ch == '*' || ch.is_ascii_lowercase())
        && label.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'_' | b'-' | b'.' | b'*')
        })
}

// =====================================================================
// SignedRequestParts — HTTP-framework-agnostic request projection
// =====================================================================

/// HTTP-framework-agnostic projection of the request fields that
/// RFC 9421 needs to canonicalize. Headers are stored as a `Vec` of
/// `(lowercase_name, value)` tuples so the caller controls ordering;
/// duplicate headers are joined with `, ` per RFC 9421 §2.1 when
/// looked up.
///
/// `body_digest` carries the pre-computed `Content-Digest` value —
/// when present, [`canonical_message`] consumes it as the value of
/// the `content-digest` covered component without re-hashing.
/// Verifiers that want to enforce body integrity should call
/// [`verify_content_digest`] separately against the raw body bytes.
#[derive(Debug, Clone)]
pub struct SignedRequestParts {
    /// HTTP method exactly as it appears on the request, e.g. `"POST"`.
    /// RFC 9421 section 2.2.1 treats method names as case-sensitive and
    /// forbids changing their case while constructing the signature base.
    pub method: String,
    /// Absolute target URI of the request, e.g.
    /// `"https://push.example.com/_arkret/edge/push/notify"`.
    pub target_uri: String,
    /// Authority component (host + optional port).
    pub authority: String,
    /// Path component (used by `@path`).
    pub path: String,
    /// Lowercase header name + raw header value pairs. The lookup
    /// helper [`Self::header`] does case-insensitive matching.
    pub headers: Vec<(String, String)>,
    /// Optional pre-computed `Content-Digest` value (e.g.
    /// `"sha-256=:BASE64:"`). When set, it overrides any
    /// `content-digest` entry in `headers`.
    pub body_digest: Option<String>,
}

impl SignedRequestParts {
    fn validate_target(&self) -> Result<(), SignatureError> {
        let malformed = || SignatureError::MalformedSignatureInput;
        if self
            .header("host")
            .is_some_and(|host| !host.eq_ignore_ascii_case(&self.authority))
        {
            return Err(malformed());
        }
        if self.target_uri.is_empty() {
            return Ok(());
        }
        let url = url::Url::parse(&self.target_uri).map_err(|_| malformed())?;
        let (_, raw) = self.target_uri.split_once("://").ok_or_else(malformed)?;
        let (authority, rest) = raw.split_at(raw.find(['/', '?', '#']).unwrap_or(raw.len()));
        let path = rest.split('?').next().unwrap_or_default();
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || url.fragment().is_some()
            || authority.contains('@')
            || authority.contains('\\')
            || !authority.eq_ignore_ascii_case(&self.authority)
            || url.path() != self.path
            || (!path.is_empty() && path != self.path)
            || self
                .target_uri
                .bytes()
                .any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err(malformed());
        }
        Ok(())
    }

    /// Case-insensitive header lookup, joining duplicates with `, `
    /// per RFC 9421 §2.1.
    pub fn header(&self, name: &str) -> Option<String> {
        let lower = name.to_ascii_lowercase();
        let values: Vec<&str> = self
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.trim_matches([' ', '\t']))
            .collect();
        if values.is_empty() {
            None
        } else {
            Some(values.join(", "))
        }
    }
}

// =====================================================================
// Content-Digest (RFC 9530)
// =====================================================================

/// `Content-Digest` algorithms supported by this v1 profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentDigestAlgorithm {
    /// `sha-256` — the sole Arkret v1 wire algorithm identifier.
    Sha256,
}

impl ContentDigestAlgorithm {
    /// Wire form (`"sha-256"`) used in the RFC 9530 dictionary key.
    pub fn wire_name(&self) -> &'static str {
        match self {
            ContentDigestAlgorithm::Sha256 => "sha-256",
        }
    }
}

/// Parsed `Content-Digest` header value (RFC 9530 §2). Currently
/// surfaces a single (alg, digest_bytes) tuple — the dictionary
/// syntax supports multiple but the v1 profile commits to one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentDigest {
    pub algorithm: ContentDigestAlgorithm,
    /// Raw SHA-256 digest bytes.
    pub digest: Vec<u8>,
    /// The original header value, preserved so it can be re-emitted
    /// byte-for-byte in the signing string.
    pub wire_value: String,
}

impl ContentDigest {
    /// Compute a `Content-Digest` over `body` using the chosen
    /// algorithm and return the wire-ready header value, e.g.
    /// `"sha-256=:BASE64:"`. The standard base64 alphabet is used per
    /// RFC 9530.
    pub fn compute(body: &[u8], algorithm: ContentDigestAlgorithm) -> ContentDigest {
        let digest = match algorithm {
            ContentDigestAlgorithm::Sha256 => {
                arkret_canonical::canonical::sha256_bytes(body).to_vec()
            }
        };
        let wire_value = format!(
            "{}=:{}:",
            algorithm.wire_name(),
            base64_standard_encode(&digest)
        );
        ContentDigest {
            algorithm,
            digest,
            wire_value,
        }
    }

    /// Parse a `Content-Digest` header value. Accepts the simple
    /// `alg=:base64:` form emitted by floria, chime, and coland.
    pub fn parse(value: &str) -> Result<ContentDigest, SignatureError> {
        let trimmed = value.trim();
        // Find the first `=` (algorithm name boundary).
        let (alg_str, rest) = trimmed
            .split_once('=')
            .ok_or(SignatureError::MalformedContentDigest)?;
        let algorithm = match alg_str.trim() {
            "sha-256" => ContentDigestAlgorithm::Sha256,
            _ => return Err(SignatureError::MalformedContentDigest),
        };
        let encoded = rest
            .trim()
            .strip_prefix(':')
            .and_then(|v| v.strip_suffix(':'))
            .ok_or(SignatureError::MalformedContentDigest)?;
        let digest =
            base64_standard_decode(encoded).map_err(|_| SignatureError::MalformedContentDigest)?;
        let expected_len = match algorithm {
            ContentDigestAlgorithm::Sha256 => 32,
        };
        if digest.len() != expected_len {
            return Err(SignatureError::MalformedContentDigest);
        }
        Ok(ContentDigest {
            algorithm,
            digest,
            wire_value: trimmed.to_owned(),
        })
    }
}

/// Recompute the digest over `body` and reject if it does not match
/// the parsed [`ContentDigest`]. Verifiers should call this before
/// trusting any `content-digest` covered component in the signature.
pub fn verify_content_digest(parsed: &ContentDigest, body: &[u8]) -> Result<(), SignatureError> {
    let recomputed = match parsed.algorithm {
        ContentDigestAlgorithm::Sha256 => arkret_canonical::canonical::sha256_bytes(body).to_vec(),
    };
    // Constant-time-ish comparison; the digest bytes are public so a
    // simple eq is sufficient, but we keep the check explicit.
    if recomputed != parsed.digest {
        return Err(SignatureError::ContentDigestMismatch);
    }
    Ok(())
}

/// Verify a raw HTTP message signature from framework-extracted request data.
///
/// This is the high-level verifier downstream services should use when they
/// already have the raw body bytes and request headers. It performs, in order:
///
/// 1. `Signature-Input` / `Signature` header extraction.
/// 2. `Content-Digest` parsing and raw-body verification, when present.
/// 3. Arkret policy validation (`required_components`, digest requirement and created/expires
///    window).
/// 4. RFC 9421 canonical message construction.
/// 5. Ed25519 verification against the supplied public key.
///
/// This helper is intentionally stateless and does not perform replay
/// deduplication. Services that accept signed HTTP messages MUST maintain their
/// own seen-message cache for the accepted validity window, using the verified
/// signer, resolved key and [`SignatureInput::nonce`] across all replicas.
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_http_message<I, N, V>(
    method: &str,
    target_uri: &str,
    authority: &str,
    path: &str,
    headers: I,
    body: &[u8],
    public_key: &VerifyingKey,
    policy: &SignatureVerificationPolicy,
    now_unix_seconds: i64,
) -> Result<VerifiedHttpMessageSignature, HttpMessageVerificationError>
where
    I: IntoIterator<Item = (N, V)>,
    N: AsRef<str>,
    V: AsRef<str>,
{
    verify_signed_http_message_inner(
        method,
        target_uri,
        authority,
        path,
        headers,
        body,
        public_key,
        policy,
        now_unix_seconds,
        false,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_signed_http_message_inner<I, N, V>(
    method: &str,
    target_uri: &str,
    authority: &str,
    path: &str,
    headers: I,
    body: &[u8],
    public_key: &VerifyingKey,
    policy: &SignatureVerificationPolicy,
    now_unix_seconds: i64,
    canonical_json: bool,
    content_encoding_present: bool,
) -> Result<VerifiedHttpMessageSignature, HttpMessageVerificationError>
where
    I: IntoIterator<Item = (N, V)>,
    N: AsRef<str>,
    V: AsRef<str>,
{
    let mut request = SignedRequestParts {
        method: method.to_owned(),
        target_uri: target_uri.to_owned(),
        authority: authority.to_owned(),
        path: path.to_owned(),
        headers: normalized_http_headers(headers),
        body_digest: None,
    };

    if canonical_json && content_encoding_present {
        return Err(HttpMessageVerificationError::ContentEncodingNotAllowed);
    }
    let signature_input_header =
        request
            .header("signature-input")
            .ok_or(HttpMessageVerificationError::MissingHeader(
                "Signature-Input",
            ))?;
    let signature_header = request
        .header("signature")
        .ok_or(HttpMessageVerificationError::MissingHeader("Signature"))?;

    if request
        .headers
        .iter()
        .filter(|(name, _)| name == "signature-input")
        .count()
        != 1
    {
        return Err(SignatureError::MalformedSignatureInput.into());
    }
    if request
        .headers
        .iter()
        .filter(|(name, _)| name == "signature")
        .count()
        != 1
    {
        return Err(SignatureError::MalformedSignatureHeader("duplicate".into()).into());
    }
    let signature_input = parse_signature_input(&signature_input_header)?;
    if signature_input.algorithm != "ed25519" {
        return Err(SignatureError::UnsupportedAlgorithm(signature_input.algorithm).into());
    }

    policy.validate(
        &signature_input,
        request.header("content-digest").as_deref(),
        now_unix_seconds,
    )?;
    if !body.is_empty()
        && !signature_input.covers_all(&[Component::Header("content-digest".to_owned())])
    {
        return Err(SignaturePolicyError::MissingRequiredCoveredComponent.into());
    }
    let content_digest = verified_content_digest(
        &request.headers,
        body,
        policy.require_content_digest || !body.is_empty(),
    )?;
    request.body_digest = content_digest
        .as_ref()
        .map(|digest| digest.wire_value.clone());
    if canonical_json {
        validate_signed_canonical_json_body(false, body)?;
    }

    let canonical_message = canonical_message(&request, &signature_input)?;
    let signature_bytes = parse_signature_header(&signature_header, &signature_input.label)?;
    if signature_bytes.len() != 64 {
        return Err(SignatureError::InvalidSignatureLength.into());
    }
    let mut signature_array = [0u8; 64];
    signature_array.copy_from_slice(&signature_bytes);
    let signature = Signature::from_bytes(&signature_array);
    public_key
        .verify_strict(&canonical_message, &signature)
        .map_err(|_| SignatureError::SignatureInvalid)?;

    Ok(VerifiedHttpMessageSignature {
        signature_input,
        content_digest,
        canonical_message,
    })
}

/// Verify an Arkret signed canonical-JSON HTTP request.
///
/// This is the complete receiver-side preflight required by
/// `service-http-binding.md` §8.2: reject content codings, verify the digest
/// over exact bytes, require canonical JSON, then verify the signature transcript.
///
/// Framework adapters should pass `true` for
/// `content_encoding_present` whenever the request contains a
/// `Content-Encoding` header, regardless of its value.
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_canonical_json_message<I, N, V>(
    method: &str,
    target_uri: &str,
    authority: &str,
    path: &str,
    headers: I,
    content_encoding_present: bool,
    body: &[u8],
    public_key: &VerifyingKey,
    policy: &SignatureVerificationPolicy,
    now_unix_seconds: i64,
) -> Result<VerifiedHttpMessageSignature, HttpMessageVerificationError>
where
    I: IntoIterator<Item = (N, V)>,
    N: AsRef<str>,
    V: AsRef<str>,
{
    verify_signed_http_message_inner(
        method,
        target_uri,
        authority,
        path,
        headers,
        body,
        public_key,
        policy,
        now_unix_seconds,
        true,
        content_encoding_present,
    )
}

fn normalized_http_headers<I, N, V>(headers: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (N, V)>,
    N: AsRef<str>,
    V: AsRef<str>,
{
    headers
        .into_iter()
        .map(|(name, value)| {
            (
                name.as_ref().to_ascii_lowercase(),
                value.as_ref().trim_matches([' ', '\t']).to_owned(),
            )
        })
        .collect()
}

fn verified_content_digest(
    headers: &[(String, String)],
    body: &[u8],
    required: bool,
) -> Result<Option<ContentDigest>, HttpMessageVerificationError> {
    let mut values = headers.iter().filter(|(name, _)| name == "content-digest");
    let value = values.next();
    if values.next().is_some() {
        return Err(SignatureError::MalformedContentDigest.into());
    }
    let Some((_, value)) = value else {
        return if required {
            Err(HttpMessageVerificationError::MissingHeader(
                "Content-Digest",
            ))
        } else {
            Ok(None)
        };
    };
    let parsed = ContentDigest::parse(value)?;
    verify_content_digest(&parsed, body)?;
    Ok(Some(parsed))
}

/// Verify RFC 9530 against exact HTTP content before any JSON parsing.
/// This proves content integrity only, never signature or source authority.
pub fn verify_http_content_digest<I, N, V>(
    headers: I,
    body: &[u8],
    required: bool,
) -> Result<Option<ContentDigest>, HttpMessageVerificationError>
where
    I: IntoIterator<Item = (N, V)>,
    N: AsRef<str>,
    V: AsRef<str>,
{
    verified_content_digest(&normalized_http_headers(headers), body, required)
}

/// Validate the representation requirements shared by every signed JSON
/// receiver before signature verification.
pub fn validate_signed_canonical_json_body(
    content_encoding_present: bool,
    body: &[u8],
) -> Result<(), HttpMessageVerificationError> {
    if content_encoding_present {
        return Err(HttpMessageVerificationError::ContentEncodingNotAllowed);
    }
    // The signed transcript is the complete HTTP operation. The operation
    // handler also applies its registered lower cap and each nested Event cap.
    arkret_wire::WireBodyClass::NonStreamingJsonOperation {
        max_canonical_body_bytes: None,
    }
    .admit_canonical(body)
    .map(|_| ())
    .map_err(|error| HttpMessageVerificationError::NonCanonicalJson(error.to_string()))
}

// =====================================================================
// Canonical message construction (RFC 9421 §2.5)
// =====================================================================

/// Build the canonical signing string for an HTTP request per RFC
/// 9421 §2.5.
///
/// Emits one `"name": value` line per covered component in the order
/// given by `signature_input.covered_components`, then a trailing
/// `"@signature-params": <params_value>` line whose value is taken
/// from the canonical structured-field serialization in `signature_input.params_value`.
///
/// The output is `Vec<u8>` rather than `String` because the resulting
/// bytes are the input to Ed25519 — never displayed as text.
pub fn canonical_message(
    req: &SignedRequestParts,
    signature_input: &SignatureInput,
) -> Result<Vec<u8>, SignatureError> {
    req.validate_target()?;
    if req.target_uri.is_empty()
        && signature_input
            .covered_components
            .iter()
            .any(|c| matches!(c, Component::Query | Component::TargetUri))
    {
        return Err(SignatureError::MalformedSignatureInput);
    }
    let mut components = Vec::with_capacity(signature_input.covered_components.len());
    let mut names = BTreeSet::new();
    if signature_input.params_value.contains(['\r', '\n', '\0']) {
        return Err(SignatureError::MalformedSignatureInput);
    }
    for component in &signature_input.covered_components {
        let name = component.canonical_name();
        checked_component(&name)?;
        if matches!(component, Component::Header(_)) && name.starts_with('@') {
            return Err(SignatureError::UnknownCoveredComponent(name));
        }
        if !names.insert(name.clone()) {
            return Err(SignatureError::MalformedSignatureInput);
        }
        let value = component_value(req, component)?;
        if value.contains(['\r', '\n', '\0']) {
            return Err(SignatureError::UnknownCoveredComponent(name));
        }
        components.push((component.clone(), value));
    }
    Ok(canonical_message_from_component_values(
        &components,
        &signature_input.params_value,
    ))
}

/// Assemble RFC 9421 bytes after `canonical_message` resolves the components.
fn canonical_message_from_component_values(
    components: &[(Component, String)],
    signature_params: &str,
) -> Vec<u8> {
    let mut lines = Vec::with_capacity(components.len() + 1);
    for (component, value) in components {
        lines.push(format!("\"{}\": {}", component.canonical_name(), value));
    }
    lines.push(format!("\"@signature-params\": {}", signature_params));
    lines.join("\n").into_bytes()
}

fn component_value(
    req: &SignedRequestParts,
    component: &Component,
) -> Result<String, SignatureError> {
    match component {
        Component::Method => Ok(req.method.clone()),
        Component::TargetUri => Ok(req.target_uri.clone()),
        Component::Authority => Ok(req.authority.clone()),
        Component::Path => Ok(req.path.clone()),
        Component::Query => Ok(format!(
            "?{}",
            req.target_uri
                .split_once('?')
                .map_or("", |(_, query)| query)
        )),
        Component::Header(name) => {
            if name == "content-digest"
                && let Some(digest) = &req.body_digest
            {
                return Ok(digest.clone());
            }
            req.header(name)
                .ok_or_else(|| SignatureError::MissingCoveredComponent(name.clone()))
        }
    }
}

// =====================================================================
// Sign / verify
// =====================================================================

/// Ed25519-sign the canonical message bytes and return a base64
/// (standard alphabet) string suitable for the `Signature` header.
pub fn sign_message(message: &[u8], signing_key: &SigningKey) -> String {
    let signature: Signature = signing_key.sign(message);
    encode_signature_b64(&signature.to_bytes())
}

/// Verify an Ed25519 signature (base64 standard alphabet) against the
/// canonical message bytes. Returns Ok on success; the discriminated
/// [`SignatureError`] tells the caller exactly which check failed
/// (decoding vs. crypto).
pub fn verify_signature(
    message: &[u8],
    signature_b64: &str,
    public_key: &VerifyingKey,
) -> Result<(), SignatureError> {
    let bytes = decode_signature_b64(signature_b64)?;
    if bytes.len() != 64 {
        return Err(SignatureError::InvalidSignatureLength);
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&bytes);
    let signature = Signature::from_bytes(&arr);
    public_key
        .verify_strict(message, &signature)
        .map_err(|_| SignatureError::SignatureInvalid)
}

/// Construct an Ed25519 public key from raw 32 bytes. Helper for
/// callers that store keys as hex / base64.
pub fn public_key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey, SignatureError> {
    if bytes.len() != 32 {
        return Err(SignatureError::InvalidPublicKey);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    VerifyingKey::from_bytes(&arr).map_err(|_| SignatureError::InvalidPublicKey)
}

/// Construct an Ed25519 signing key from a 32-byte seed.
pub fn signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

// -- base64 helpers --------------------------------------------------

/// Standard-alphabet base64 encode (RFC 9421 §3.1 Inner List Byte
/// Sequence).
pub fn encode_signature_b64(bytes: &[u8]) -> String {
    base64_standard_encode(bytes)
}

/// Standard-alphabet base64 decode. Returns
/// [`SignatureError::InvalidSignatureBase64`] on failure.
pub fn decode_signature_b64(s: &str) -> Result<Vec<u8>, SignatureError> {
    base64_standard_decode(s.trim()).map_err(|_| SignatureError::InvalidSignatureBase64)
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Build the floria test fixture: same seed + same component set
    /// the floria notify test uses (see floria/src/auth.rs::sign_request).
    const TEST_SEED: [u8; 32] = [1u8; 32];

    fn floria_signature_input(created: i64, expires: i64) -> String {
        format!(
            "sig1=(\"@method\" \"@target-uri\" \"@authority\" \"content-digest\" \
             \"source-service-id\" \"destination-service-id\");\
             created={created};expires={expires};\
             nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"did:webvh:z6mkfixture:sync.example.com#push\";alg=\"ed25519\""
        )
    }

    #[test]
    fn parse_signature_input_handles_floria_fixture() {
        let header = floria_signature_input(1_715_990_000, 1_715_990_300);
        let parsed = parse_signature_input(&header).expect("parses");
        assert_eq!(parsed.label, "sig1");
        assert_eq!(parsed.created, 1_715_990_000);
        assert_eq!(parsed.expires, 1_715_990_300);
        assert_eq!(parsed.key_id, "did:webvh:z6mkfixture:sync.example.com#push");
        assert_eq!(parsed.algorithm, "ed25519");
        assert_eq!(parsed.covered_components.len(), 6);
        assert_eq!(parsed.covered_components[0], Component::Method);
        assert_eq!(parsed.covered_components[1], Component::TargetUri);
        assert_eq!(parsed.covered_components[2], Component::Authority);
        assert_eq!(
            parsed.covered_components[3],
            Component::Header("content-digest".to_owned())
        );
        assert_eq!(
            parsed.covered_components[4],
            Component::Header("source-service-id".to_owned())
        );
        // covers_all check
        assert!(parsed.covers_all(&[
            Component::Method,
            Component::TargetUri,
            Component::Authority,
            Component::Header("content-digest".to_owned()),
        ]));
        assert!(!parsed.covers_all(&[Component::Header("x-nope".to_owned())]));
    }

    #[test]
    fn signature_policy_enforces_digest_components_and_time_window() {
        let policy = SignatureVerificationPolicy::service_ingest();
        let now = 1_715_990_010;
        let valid = parse_signature_input(&floria_signature_input(now - 1, now + 30)).unwrap();
        policy
            .validate(
                &valid,
                Some("sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:"),
                now,
            )
            .expect("valid policy input passes");
        let too_old = parse_signature_input(&floria_signature_input(now - 31, now + 1)).unwrap();
        assert_eq!(
            policy.validate(&too_old, Some("sha-256=:x=:"), now),
            Err(SignaturePolicyError::CreatedTooOld)
        );

        let missing_digest = parse_signature_input(
            "sig1=(\"@method\" \"@target-uri\" \"@authority\");created=1715990000;expires=1715990030;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"did:webvh:z6mkfixture:sync.example.com#push\";alg=\"ed25519\"",
        )
        .unwrap();
        assert_eq!(
            policy.validate(&missing_digest, Some("sha-256=:x=:"), now),
            Err(SignaturePolicyError::MissingRequiredCoveredComponent)
        );
        assert_eq!(
            policy.validate(&valid, None, now),
            Err(SignaturePolicyError::MissingContentDigest)
        );

        let future = parse_signature_input(&floria_signature_input(now + 40, now + 70)).unwrap();
        assert_eq!(
            policy.validate(&future, Some("sha-256=:x=:"), now),
            Err(SignaturePolicyError::CreatedInFuture)
        );
        let expired = parse_signature_input(&floria_signature_input(now - 300, now - 40)).unwrap();
        assert_eq!(
            policy.validate(&expired, Some("sha-256=:x=:"), now),
            Err(SignaturePolicyError::Expired)
        );
        let just_expired =
            parse_signature_input(&floria_signature_input(now - 30, now - 1)).unwrap();
        assert_eq!(
            policy.validate(&just_expired, Some("sha-256=:x=:"), now),
            Err(SignaturePolicyError::Expired)
        );
        let at_expiry = parse_signature_input(&floria_signature_input(now - 30, now)).unwrap();
        assert_eq!(
            policy.validate(&at_expiry, Some("sha-256=:x=:"), now),
            Err(SignaturePolicyError::Expired)
        );
        let zero_lifetime = parse_signature_input(&floria_signature_input(now, now)).unwrap();
        assert_eq!(
            policy.validate(&zero_lifetime, Some("sha-256=:x=:"), now - 1),
            Err(SignaturePolicyError::InvalidValidityWindow)
        );
        let too_long = parse_signature_input(&floria_signature_input(now - 1, now + 301)).unwrap();
        assert_eq!(
            policy.validate(&too_long, Some("sha-256=:x=:"), now),
            Err(SignaturePolicyError::InvalidValidityWindow)
        );
    }

    #[test]
    fn generated_service_scenario_owns_components_and_freshness() {
        let policy = SignatureVerificationPolicy::for_scenario(
            HttpSignatureScenario::ServiceToServiceV1,
            &[
                "content-digest",
                "source-trust-domain",
                "destination-trust-domain",
            ],
        )
        .unwrap();
        let now = 1_715_990_010;
        let input = parse_signature_input(
            "sig1=(\"@method\" \"@target-uri\" \"@authority\" \"source-service-id\" \"destination-service-id\" \"source-trust-domain\" \"destination-trust-domain\" \"content-digest\");created=1715990010;expires=1715990310;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"did:web:source.example#key\";alg=\"ed25519\"",
        )
        .unwrap();
        policy
            .validate(&input, Some("sha-256=:x=:"), now)
            .expect("generated service scenario accepts its registered boundary");
        assert_eq!(
            SignatureVerificationPolicy::for_scenario(
                HttpSignatureScenario::ServiceToServiceV1,
                &["x-unregistered"],
            ),
            Err(SignaturePolicyError::UnregisteredConditionalComponent(
                "x-unregistered".to_owned()
            ))
        );
    }

    #[test]
    fn formats_minimal_signature_headers_for_external_signers() {
        let input = format_signature_input_component_list(
            "sig1",
            &[
                Component::Method,
                Component::TargetUri,
                Component::Header("Content-Digest".to_owned()),
            ],
        )
        .unwrap();
        assert_eq!(
            input,
            "sig1=(\"@method\" \"@target-uri\" \"content-digest\")"
        );

        let signature = format_signature_header("sig1", "YWJjZA==").unwrap();
        assert_eq!(signature, "sig1=:YWJjZA==:");

        assert_eq!(
            format_signature_input_component_list("bad label", &[Component::Method]),
            Err(SignatureError::MalformedSignatureInput)
        );
        assert_eq!(
            format_signature_input_component_list("sig1", &[]),
            Err(SignatureError::EmptyCoveredComponents)
        );
        assert_eq!(
            format_signature_header("sig1", "bad:signature"),
            Err(SignatureError::MalformedSignatureHeader("sig1".to_owned()))
        );
    }

    #[test]
    fn canonical_message_matches_floria_known_good_vector() {
        // Reconstruct the exact signing string floria's sign_request
        // helper produces for a fixed (method, target-uri, authority,
        // digest, did) tuple. Locking this byte-for-byte is what
        // proves the SDK can verify floria-produced signatures.
        let created = 1_715_990_000_i64;
        let expires = 1_715_990_300_i64;
        let input_header = floria_signature_input(created, expires);
        let signature_input = parse_signature_input(&input_header).unwrap();

        let body = br#"{"hello":"world"}"#;
        let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);

        let req = SignedRequestParts {
            method: "POST".to_owned(),
            target_uri: "http://127.0.0.1/_arkret/edge/push/notify".to_owned(),
            authority: "127.0.0.1".to_owned(),
            path: "/_arkret/edge/push/notify".to_owned(),
            headers: vec![
                (
                    "source-service-id".to_owned(),
                    "did:webvh:z6mkfixture:sync.example.com".to_owned(),
                ),
                (
                    "destination-service-id".to_owned(),
                    "did:webvh:z6mkfixture:push.example.com".to_owned(),
                ),
            ],
            body_digest: Some(digest.wire_value.clone()),
        };

        let message = canonical_message(&req, &signature_input).unwrap();
        let text = String::from_utf8(message).unwrap();
        let expected = format!(
            "\"@method\": POST\n\
             \"@target-uri\": http://127.0.0.1/_arkret/edge/push/notify\n\
             \"@authority\": 127.0.0.1\n\
             \"content-digest\": {digest_val}\n\
             \"source-service-id\": did:webvh:z6mkfixture:sync.example.com\n\
             \"destination-service-id\": did:webvh:z6mkfixture:push.example.com\n\
             \"@signature-params\": ({components});created={created};expires={expires};nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"did:webvh:z6mkfixture:sync.example.com#push\";alg=\"ed25519\"",
            digest_val = digest.wire_value,
            components = "\"@method\" \"@target-uri\" \"@authority\" \"content-digest\" \"source-service-id\" \"destination-service-id\"",
        );
        assert_eq!(text, expected);
    }

    #[test]
    fn method_component_preserves_extension_method_case() {
        let input = parse_signature_input(
            "sig1=(\"@method\");created=1;expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\";alg=\"ed25519\"",
        )
        .unwrap();
        let request = SignedRequestParts {
            method: "mIxEd".to_owned(),
            target_uri: "https://example.test/".to_owned(),
            authority: "example.test".to_owned(),
            path: "/".to_owned(),
            headers: Vec::new(),
            body_digest: None,
        };

        assert_eq!(
            canonical_message(&request, &input).unwrap(),
            b"\"@method\": mIxEd\n\"@signature-params\": (\"@method\");created=1;expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\";alg=\"ed25519\""
        );
    }

    #[test]
    fn sign_then_verify_round_trip_succeeds() {
        let signing_key = signing_key_from_seed(&TEST_SEED);
        let public_key = signing_key.verifying_key();

        let input_header = floria_signature_input(1_700_000_000, 1_700_000_300);
        let signature_input = parse_signature_input(&input_header).unwrap();

        let body = br#"{"op":"ping"}"#;
        let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
        let req = SignedRequestParts {
            method: "POST".to_owned(),
            target_uri: "https://push.example/_arkret/edge/push/notify".to_owned(),
            authority: "push.example".to_owned(),
            path: "/_arkret/edge/push/notify".to_owned(),
            headers: vec![
                (
                    "source-service-id".to_owned(),
                    "did:webvh:z6mkfixture:sync.example.com".to_owned(),
                ),
                (
                    "destination-service-id".to_owned(),
                    "did:webvh:z6mkfixture:push.example.com".to_owned(),
                ),
            ],
            body_digest: Some(digest.wire_value.clone()),
        };

        let message = canonical_message(&req, &signature_input).unwrap();
        let signature_b64 = sign_message(&message, &signing_key);

        verify_signature(&message, &signature_b64, &public_key).expect("verifies");

        // And the body digest re-verifies against the body.
        let parsed_digest = ContentDigest::parse(&digest.wire_value).unwrap();
        verify_content_digest(&parsed_digest, body).expect("digest matches");
    }

    #[test]
    fn scenario_signer_owns_headers_and_rejects_body_tampering() {
        let signing_key = signing_key_from_seed(&TEST_SEED);
        let body = br#"{"op":"peer"}"#;
        let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
        let request = SignedRequestParts {
            method: "POST".to_owned(),
            target_uri: "https://station.example/_arkret/peer/invites".to_owned(),
            authority: "station.example".to_owned(),
            path: "/_arkret/peer/invites".to_owned(),
            headers: vec![
                ("source-service-id".to_owned(), "source".to_owned()),
                (
                    "destination-service-id".to_owned(),
                    "destination".to_owned(),
                ),
                (
                    "source-trust-domain".to_owned(),
                    "ak:trust_domain:source.example".to_owned(),
                ),
                (
                    "destination-trust-domain".to_owned(),
                    "ak:trust_domain:destination.example".to_owned(),
                ),
            ],
            body_digest: Some(digest.wire_value.clone()),
        };
        let created = 1_715_990_000;
        let sign = || {
            sign_http_message_for_scenario(
                &request,
                HttpSignatureScenario::ServiceToServiceV1,
                &[
                    "content-digest",
                    "source-trust-domain",
                    "destination-trust-domain",
                ],
                "sig1",
                "did:web:auth.example#account-authority",
                created,
                &signing_key,
            )
            .unwrap()
        };
        let signed = sign();
        assert_ne!(signed.signature_input_header, sign().signature_input_header);
        let input = &signed.signature_input_header;
        let parsed = parse_signature_input(input).unwrap();
        for invalid in ["", "AAECAwQFBgcICQoLDA0ODx", "AAECAwQFBgcICQoLDA0ODw=="] {
            assert!(parse_signature_input(&input.replace(&parsed.nonce, invalid)).is_err());
        }
        let parameter = format!(r#";nonce="{}""#, parsed.nonce);
        assert!(parse_signature_input(&input.replace(&parameter, "")).is_err());
        assert!(parse_signature_input(&format!("{input}{parameter}")).is_err());
        let headers = vec![
            ("Signature-Input", signed.signature_input_header.as_str()),
            ("Signature", signed.signature_header.as_str()),
            ("Content-Digest", digest.wire_value.as_str()),
            ("Source-Service-ID", "source"),
            ("Destination-Service-ID", "destination"),
            ("Source-Trust-Domain", "ak:trust_domain:source.example"),
            (
                "Destination-Trust-Domain",
                "ak:trust_domain:destination.example",
            ),
        ];
        let policy = SignatureVerificationPolicy::for_scenario(
            HttpSignatureScenario::ServiceToServiceV1,
            &[
                "content-digest",
                "source-trust-domain",
                "destination-trust-domain",
            ],
        )
        .unwrap();
        let verified = verify_signed_http_message(
            "POST",
            &request.target_uri,
            &request.authority,
            &request.path,
            headers.clone(),
            body,
            &signing_key.verifying_key(),
            &policy,
            created,
        )
        .unwrap();
        assert_eq!(verified.canonical_message, signed.canonical_message);
        for (method, path) in [
            ("GET", request.path.as_str()),
            ("POST", "/_arkret/peer/contacts"),
        ] {
            let target = format!("https://station.example{path}");
            assert!(matches!(
                verify_signed_http_message(
                    method,
                    &target,
                    &request.authority,
                    path,
                    headers.clone(),
                    body,
                    &signing_key.verifying_key(),
                    &policy,
                    created,
                ),
                Err(HttpMessageVerificationError::Signature(
                    SignatureError::SignatureInvalid
                ))
            ));
        }
        assert!(
            verify_signed_http_message(
                "POST",
                &request.target_uri,
                &request.authority,
                &request.path,
                headers,
                br#"{"op":"tampered"}"#,
                &signing_key.verifying_key(),
                &policy,
                created,
            )
            .is_err()
        );
    }

    #[test]
    fn verify_signed_http_message_checks_headers_body_and_signature() {
        let signing_key = signing_key_from_seed(&TEST_SEED);
        let public_key = signing_key.verifying_key();
        let now = 1_715_990_010;
        let input_header = floria_signature_input(now - 1, now + 30);
        let signature_input = parse_signature_input(&input_header).unwrap();
        let body = br#"{"op":"notify"}"#;
        let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
        let req = SignedRequestParts {
            method: "POST".to_owned(),
            target_uri: "https://push.example/_arkret/edge/push/notify".to_owned(),
            authority: "push.example".to_owned(),
            path: "/_arkret/edge/push/notify".to_owned(),
            headers: vec![
                (
                    "source-service-id".to_owned(),
                    "did:webvh:z6mkfixture:sync.example.com".to_owned(),
                ),
                (
                    "destination-service-id".to_owned(),
                    "did:webvh:z6mkfixture:push.example.com".to_owned(),
                ),
            ],
            body_digest: Some(digest.wire_value.clone()),
        };
        let message = canonical_message(&req, &signature_input).unwrap();
        let signature = sign_message(&message, &signing_key);
        let signature_header = format!("sig1=:{signature}:");
        let headers = vec![
            ("Signature-Input", input_header.as_str()),
            ("Signature", signature_header.as_str()),
            ("Content-Digest", digest.wire_value.as_str()),
            (
                "Source-Service-ID",
                "did:webvh:z6mkfixture:sync.example.com",
            ),
            (
                "Destination-Service-ID",
                "did:webvh:z6mkfixture:push.example.com",
            ),
        ];

        let verified = verify_signed_http_message(
            "POST",
            "https://push.example/_arkret/edge/push/notify",
            "push.example",
            "/_arkret/edge/push/notify",
            headers.clone(),
            body,
            &public_key,
            &SignatureVerificationPolicy::service_ingest(),
            now,
        )
        .unwrap();
        assert_eq!(
            verified.signature_input.key_id,
            "did:webvh:z6mkfixture:sync.example.com#push"
        );
        assert_eq!(
            verified.content_digest.unwrap().wire_value,
            digest.wire_value
        );

        let err = verify_signed_http_message(
            "POST",
            "https://push.example/_arkret/edge/push/notify",
            "push.example",
            "/_arkret/edge/push/notify",
            headers,
            br#"{"op":"tampered"}"#,
            &public_key,
            &SignatureVerificationPolicy::service_ingest(),
            now,
        )
        .unwrap_err();
        assert_eq!(
            err,
            HttpMessageVerificationError::Signature(SignatureError::ContentDigestMismatch)
        );
    }

    #[test]
    fn signed_json_preflight_rejects_content_encoding_and_noncanonical_bytes() {
        assert_eq!(
            validate_signed_canonical_json_body(true, br#"{"ok":true}"#).unwrap_err(),
            HttpMessageVerificationError::ContentEncodingNotAllowed
        );
        for body in [
            br#"{ "ok": true }"#.as_slice(),
            br#"{"text":"e\u0301"}"#.as_slice(),
            br#"{"text":"\u0061"}"#.as_slice(),
        ] {
            assert!(matches!(
                validate_signed_canonical_json_body(false, body),
                Err(HttpMessageVerificationError::NonCanonicalJson(_))
            ));
        }
        validate_signed_canonical_json_body(false, "{\"text\":\"é\"}".as_bytes()).unwrap();
    }

    #[test]
    fn signed_operation_can_carry_an_event_and_independent_evidence() {
        let field = "a".repeat(600_000);
        let body = format!(r#"{{"event":"{field}","evidence":"{field}"}}"#);
        assert!(body.len() > arkret_wire::MAX_EVENT_ENVELOPE_BYTES);
        validate_signed_canonical_json_body(false, body.as_bytes()).unwrap();
        assert!(
            arkret_wire::WireBodyClass::EventEnvelope
                .admit_canonical(body.as_bytes())
                .is_err()
        );
        let limit = arkret_wire::MAX_OPERATION_CANONICAL_BODY_BYTES;
        let mut oversized = vec![b'a'; limit + 1];
        oversized[0] = b'"';
        oversized[limit] = b'"';
        assert!(validate_signed_canonical_json_body(false, &oversized).is_err());
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let signing_key = signing_key_from_seed(&TEST_SEED);
        let public_key = signing_key.verifying_key();
        let input =
            parse_signature_input(&floria_signature_input(1_700_000_000, 1_700_000_300)).unwrap();
        let req = SignedRequestParts {
            method: "POST".to_owned(),
            target_uri: "https://push.example/".to_owned(),
            authority: "push.example".to_owned(),
            path: "/".to_owned(),
            headers: vec![
                (
                    "source-service-id".to_owned(),
                    "did:webvh:z6mkfixture:sync.example.com".to_owned(),
                ),
                (
                    "destination-service-id".to_owned(),
                    "did:webvh:z6mkfixture:push.example.com".to_owned(),
                ),
            ],
            body_digest: Some(
                ContentDigest::compute(b"{}", ContentDigestAlgorithm::Sha256).wire_value,
            ),
        };
        let message = canonical_message(&req, &input).unwrap();
        let signature_b64 = sign_message(&message, &signing_key);

        // Flip one byte of the signature payload (decode, mutate,
        // re-encode) and confirm verification fails with the precise
        // SignatureInvalid variant rather than InvalidSignatureBase64.
        let mut raw = decode_signature_b64(&signature_b64).unwrap();
        raw[0] ^= 0xff;
        let tampered = encode_signature_b64(&raw);
        assert_eq!(
            verify_signature(&message, &tampered, &public_key),
            Err(SignatureError::SignatureInvalid)
        );

        // Tampering the message body (different digest) also fails.
        let other_req = SignedRequestParts {
            body_digest: Some(
                ContentDigest::compute(b"different", ContentDigestAlgorithm::Sha256).wire_value,
            ),
            ..req
        };
        let other_message = canonical_message(&other_req, &input).unwrap();
        assert_eq!(
            verify_signature(&other_message, &signature_b64, &public_key),
            Err(SignatureError::SignatureInvalid)
        );
    }

    #[test]
    fn unknown_covered_component_returns_error_not_panic() {
        let header = "sig1=(\"@bogus-derived\");created=1;expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\";alg=\"ed25519\"";
        assert!(
            matches!(parse_signature_input(header), Err(SignatureError::UnknownCoveredComponent(name)) if name == "@bogus-derived")
        );
    }

    #[test]
    fn structured_field_duplicates_invalid_components_and_injection_fail_closed() {
        let canonical = r#"sig1=("@method" "content-digest");created=1;expires=2;nonce="AAECAwQFBgcICQoLDA0ODw";keyid="k";alg="ed25519""#;
        for invalid in [
            canonical.replace("\"@method\"", "\"@method\" \"@method\""),
            canonical.replace("\"@method\"", "@method"),
            canonical.replace("\"@method\"", "\"@query-param\""),
            canonical.replace("keyid=\"k\"", "keyid=k"),
            format!("{canonical};created=3"),
            format!("{canonical};alg=\"ed25519\""),
            format!("{canonical};extension=?0;extension=?1"),
            format!("{canonical}\r\n"),
        ] {
            assert!(
                parse_signature_input(&invalid).is_err(),
                "accepted {invalid}"
            );
        }
        let query = canonical.replace("\"@method\"", "\"@query\"");
        assert_eq!(
            parse_signature_input(&query).unwrap().covered_components[0],
            Component::Query
        );
        let whitespace = canonical
            .replace(
                "\"@method\" \"content-digest\"",
                " \"@method\"  \"content-digest\" ",
            )
            .replace(";expires=2", "; expires=002");
        assert_eq!(
            parse_signature_input(&whitespace).unwrap(),
            parse_signature_input(canonical).unwrap()
        );
        let with_extension = format!("{canonical};tag=\"a;b\"");
        assert!(parse_signature_input(&with_extension).is_ok());
        let parsed = parse_signature_input(canonical).unwrap();
        let req = SignedRequestParts {
            method: "GET\r\nfoo: bar".into(),
            target_uri: "https://example.com".into(),
            authority: "example.com".into(),
            path: "/".into(),
            headers: vec![],
            body_digest: Some("sha-256=:YWJjZA==:".into()),
        };
        assert!(canonical_message(&req, &parsed).is_err());
        let raw = base64_standard_encode([0xABu8; 64]);
        assert!(parse_signature_header(&format!("sig1=:{raw}:, sig1=:{raw}:"), "sig1").is_err());
    }

    #[test]
    fn parse_signature_input_rejects_missing_required_params() {
        // Missing `created` → MissingSignatureInputParameter("created").
        let header = "sig1=(\"@method\");expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\";alg=\"ed25519\"";
        let err = parse_signature_input(header).unwrap_err();
        assert_eq!(
            err,
            SignatureError::MissingSignatureInputParameter("created")
        );

        let header =
            "sig1=(\"@method\");created=1;expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\"";
        let err = parse_signature_input(header).unwrap_err();
        assert_eq!(err, SignatureError::MissingSignatureInputParameter("alg"));

        // Empty covered components → EmptyCoveredComponents.
        let header2 = "sig1=();created=1;expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\";alg=\"ed25519\"";
        let err2 = parse_signature_input(header2).unwrap_err();
        assert_eq!(err2, SignatureError::EmptyCoveredComponents);

        // Missing `=` after label → MalformedSignatureInput.
        let header3 = "sig1(\"@method\");created=1";
        let err3 = parse_signature_input(header3).unwrap_err();
        assert_eq!(err3, SignatureError::MalformedSignatureInput);
    }

    #[test]
    fn parse_signature_header_finds_label_among_multiple() {
        let raw = base64_standard_encode([0xABu8; 64]);
        let header = format!("siga=:{raw}:, sigb=:{raw}:");
        let bytes = parse_signature_header(&header, "sigb").unwrap();
        assert_eq!(bytes.len(), 64);

        let missing = parse_signature_header(&header, "sigc").unwrap_err();
        assert!(matches!(
            missing,
            SignatureError::MalformedSignatureHeader(ref l) if l == "sigc"
        ));
    }

    #[test]
    fn content_digest_round_trip_and_mismatch_detected() {
        let body = b"hello world";
        let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
        assert!(digest.wire_value.starts_with("sha-256=:"));
        let parsed = ContentDigest::parse(&digest.wire_value).unwrap();
        assert_eq!(parsed.algorithm, ContentDigestAlgorithm::Sha256);
        assert_eq!(parsed.digest.len(), 32);
        verify_content_digest(&parsed, body).expect("matches");
        let err = verify_content_digest(&parsed, b"different body").unwrap_err();
        assert_eq!(err, SignatureError::ContentDigestMismatch);

        for unsupported in ["sha512=:abc:", "sha-512=:abc:", "md5=:abc:"] {
            let error = ContentDigest::parse(unsupported).unwrap_err();
            assert_eq!(error, SignatureError::MalformedContentDigest);
        }
    }
}

#[cfg(test)]
mod canonical_ingress_order_tests {
    use super::*;
    fn verify(
        headers: Vec<(&str, String)>,
        body: &[u8],
        encoded: bool,
    ) -> Result<VerifiedHttpMessageSignature, HttpMessageVerificationError> {
        verify_signed_canonical_json_message(
            "POST",
            "https://provider.example/notify",
            "provider.example",
            "/notify",
            headers,
            encoded,
            body,
            &SigningKey::from_bytes(&[22; 32]).verifying_key(),
            &SignatureVerificationPolicy::for_scenario(
                HttpSignatureScenario::ServiceToServiceV1,
                &["content-digest", "provider-id"],
            )
            .unwrap(),
            1_800_000_000,
        )
    }
    #[test]
    fn malformed_input_precedes_digest_and_json() {
        let headers = vec![
            ("signature-input", "invalid".to_owned()),
            ("signature", "invalid".to_owned()),
            (
                "content-digest",
                ContentDigest::compute(b"{}", ContentDigestAlgorithm::Sha256).wire_value,
            ),
        ];
        assert_eq!(
            verify(headers, b"{ }", false).unwrap_err(),
            HttpMessageVerificationError::Signature(SignatureError::MalformedSignatureInput)
        );
    }
    #[test]
    fn digest_repetition_members_algorithms_and_missing_are_refused_before_parse() {
        let digest = ContentDigest::compute(b"{}", ContentDigestAlgorithm::Sha256).wire_value;
        for values in [
            vec![digest.clone(), digest.clone()],
            vec![format!("{digest}, {digest}")],
            vec![digest.replace("sha-256", "sha-512")],
        ] {
            let headers = values.iter().map(|v| ("Content-Digest", v));
            assert_eq!(
                verify_http_content_digest(headers, b"{}", true).unwrap_err(),
                HttpMessageVerificationError::Signature(SignatureError::MalformedContentDigest)
            );
        }
        assert_eq!(
            verify_http_content_digest(Vec::<(&str, &str)>::new(), b"{}", true).unwrap_err(),
            HttpMessageVerificationError::MissingHeader("Content-Digest")
        );
        assert!(
            verify_http_content_digest(Vec::<(&str, &str)>::new(), b"", false)
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn canonical_message_signature_still_uses_original_bytes_and_encoding_is_first() {
        let body = b"{\"ok\":true}";
        let key = SigningKey::from_bytes(&[22; 32]);
        let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256).wire_value;
        let mut headers = vec![
            ("content-digest", digest.clone()),
            (
                "source-service-id",
                "ak:did_core:web:provider.example".to_owned(),
            ),
            (
                "destination-service-id",
                "ak:did_core:web:receiver.example".to_owned(),
            ),
            ("provider-id", "mimi://provider.example".to_owned()),
        ];
        let signed = sign_http_message_for_scenario(
            &SignedRequestParts {
                method: "POST".into(),
                target_uri: "https://provider.example/notify".into(),
                authority: "provider.example".into(),
                path: "/notify".into(),
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.clone()))
                    .collect(),
                body_digest: Some(digest),
            },
            HttpSignatureScenario::ServiceToServiceV1,
            &["content-digest", "provider-id"],
            "sig1",
            "did:web:provider.example#key",
            1_800_000_000,
            &key,
        )
        .unwrap();
        headers.push(("signature-input", signed.signature_input_header));
        headers.push(("signature", signed.signature_header));
        let mut noncanonical = headers.clone();
        noncanonical[0].1 =
            ContentDigest::compute(b"{ }", ContentDigestAlgorithm::Sha256).wire_value;
        assert!(matches!(
            verify(noncanonical, b"{ }", false),
            Err(HttpMessageVerificationError::NonCanonicalJson(_))
        ));
        verify(headers.clone(), body, false).unwrap();
        assert_eq!(
            verify(headers.clone(), b" {\"ok\":true}", false).unwrap_err(),
            HttpMessageVerificationError::Signature(SignatureError::ContentDigestMismatch)
        );
        assert_eq!(
            verify(headers, b"not json", true).unwrap_err(),
            HttpMessageVerificationError::ContentEncodingNotAllowed
        );
    }
}
