use super::*;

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
/// Use only for binary bodies or after independent body admission. For Arkret
/// JSON operations use [`verify_signed_canonical_json_message`] to reject
/// content codings and noncanonical bytes. This raw verifier performs:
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
        BodyPolicy::Raw,
    )
}

enum BodyPolicy {
    Raw,
    CanonicalJson { content_encoding_present: bool },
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
    body_policy: BodyPolicy,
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

    if let BodyPolicy::CanonicalJson {
        content_encoding_present,
    } = body_policy
        && (content_encoding_present || request.header("content-encoding").is_some())
    {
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
    if matches!(body_policy, BodyPolicy::CanonicalJson { .. }) {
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
    crate::native_ed25519_key(public_key.as_bytes())
        .map_err(|_| SignatureError::InvalidPublicKey)?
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
        BodyPolicy::CanonicalJson {
            content_encoding_present,
        },
    )
}

pub(super) fn normalized_http_headers<I, N, V>(headers: I) -> Vec<(String, String)>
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

pub(super) fn verified_content_digest(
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
pub(super) fn canonical_message_from_component_values(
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

pub(super) fn component_value(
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
    crate::native_ed25519_key(public_key.as_bytes())
        .map_err(|_| SignatureError::InvalidPublicKey)?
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
    crate::native_ed25519_key(&arr).map_err(|_| SignatureError::InvalidPublicKey)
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
