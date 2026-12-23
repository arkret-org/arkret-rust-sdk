use super::*;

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
    let params_value = format!(
        "({})",
        covered_components
            .iter()
            .map(|component| sfv_quote(&component.canonical_name()))
            .collect::<Vec<_>>()
            .join(" ")
    );
    parse_parameters(label, input, params_value, covered_components)
}

#[cfg(feature = "collaboration")]
pub(crate) fn parse_consent_read_input(header: &str) -> Result<SignatureInput, SignatureError> {
    let malformed = || SignatureError::MalformedSignatureInput;
    if !header.is_ascii() || header.bytes().any(|b| b < b' ' || b == 127) {
        return Err(malformed());
    }
    let (label, rest) = header.split_once('=').ok_or_else(malformed)?;
    if !is_valid_signature_label(label) {
        return Err(malformed());
    }
    let coverage = crate::consent_proxy::COVERED;
    let input = rest.strip_prefix(coverage).ok_or_else(malformed)?;
    // This response-only component set is checked verbatim above. It cannot be
    // represented by the request-only Component enum or accepted as a request.
    parse_parameters(label, input, coverage.to_owned(), Vec::new())
}

fn parse_parameters(
    label: &str,
    mut input: &str,
    mut params_value: String,
    covered_components: Vec<Component>,
) -> Result<SignatureInput, SignatureError> {
    let malformed = || SignatureError::MalformedSignatureInput;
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

pub(super) fn take_sfv_string(input: &mut &str) -> Result<String, SignatureError> {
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

pub(super) fn sfv_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

pub(super) fn canonical_bare_item(value: &str) -> Option<String> {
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

pub(super) fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

pub(super) fn checked_component(name: &str) -> Result<Component, SignatureError> {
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

pub(super) fn is_valid_signature_label(label: &str) -> bool {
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
    pub(super) fn validate_target(&self) -> Result<(), SignatureError> {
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
