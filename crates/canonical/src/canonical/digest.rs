use super::*;

pub fn digest_suite(suite: &str) -> Result<DigestSuite> {
    match suite {
        "sha256" => Ok(DigestSuite::Sha256),
        "blake3" => Ok(DigestSuite::Blake3),
        _ => Err(Error::Protocol(format!(
            "unsupported digest algorithm: {suite}"
        ))),
    }
}

/// Compute the SHA-256 of `bytes` and return the bare 64-character lowercase
/// hex digest (no `sha256:` prefix).
pub fn sha256_bytes(bytes: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(bytes.as_ref()).into()
}

pub fn sha256_bytes_from_slices(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(sha256_bytes(bytes))
}

pub fn sha256_hex_from_slices(parts: &[&[u8]]) -> String {
    hex::encode(sha256_bytes_from_slices(parts))
}

pub fn sha256_digest(bytes: impl AsRef<[u8]>) -> String {
    format!("sha256:{}", sha256_hex(bytes.as_ref()))
}

pub fn sha256_digest_from_slices(parts: &[&[u8]]) -> String {
    format!("sha256:{}", sha256_hex_from_slices(parts))
}

pub fn sha256_base64url(bytes: impl AsRef<[u8]>) -> String {
    crate::base64url_encode(sha256_bytes(bytes))
}

pub fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

pub fn blake3_digest(bytes: impl AsRef<[u8]>) -> String {
    format!("blake3:{}", blake3_hex(bytes.as_ref()))
}

pub fn digest_hex(suite: DigestSuite, bytes: &[u8]) -> String {
    match suite {
        DigestSuite::Sha256 => sha256_hex(bytes),
        DigestSuite::Blake3 => blake3_hex(bytes),
    }
}

/// Fixed-size incremental content commitment for both registered v1 suites.
pub enum ContentHasher {
    Sha256(Sha256),
    Blake3(Box<blake3::Hasher>),
}

impl ContentHasher {
    pub fn new(suite: DigestSuite) -> Self {
        match suite {
            DigestSuite::Sha256 => Self::Sha256(Sha256::new()),
            DigestSuite::Blake3 => Self::Blake3(Box::new(blake3::Hasher::new())),
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha256(hasher) => hasher.update(bytes),
            Self::Blake3(hasher) => {
                hasher.update(bytes);
            }
        }
    }

    pub fn finish(self) -> String {
        match self {
            Self::Sha256(hasher) => format!("sha256:{}", hex::encode(hasher.finalize())),
            Self::Blake3(hasher) => format!("blake3:{}", blake3::Hasher::finalize(hasher.as_ref())),
        }
    }

    pub fn finish_bytes(self) -> (DigestSuite, [u8; 32]) {
        match self {
            Self::Sha256(hasher) => (DigestSuite::Sha256, hasher.finalize().into()),
            Self::Blake3(hasher) => (
                DigestSuite::Blake3,
                *blake3::Hasher::finalize(hasher.as_ref()).as_bytes(),
            ),
        }
    }
}

/// Compute the raw 32-byte digest under an explicit active suite.
pub fn digest_bytes(suite: DigestSuite, bytes: impl AsRef<[u8]>) -> [u8; 32] {
    match suite {
        DigestSuite::Sha256 => sha256_bytes(bytes),
        DigestSuite::Blake3 => *blake3::hash(bytes.as_ref()).as_bytes(),
    }
}

pub fn digest(suite: DigestSuite, bytes: impl AsRef<[u8]>) -> String {
    format!("{}:{}", suite.as_str(), digest_hex(suite, bytes.as_ref()))
}

pub fn digest_with_suite(suite: &str, bytes: impl AsRef<[u8]>) -> Result<String> {
    Ok(digest(digest_suite(suite)?, bytes))
}

/// Canonical digest helper for already-canonicalized JSON byte streams.
///
/// Downstream services that have already produced canonical JSON bytes
/// (e.g. via [`canonical_json_bytes`]) call this to derive the wire-form
/// `canonical_digest` / `request_canonical_digest` value used in event
/// envelopes, seals, and policy-check payloads.
///
/// The output format is `sha256:<lowercase-hex>` and is byte-stable for
/// a given input. All downstream services (coland, inkson, floria, chime)
/// MUST go through this helper so the same canonical bytes produce
/// byte-identical digest strings everywhere.
///
/// This is a thin alias for [`sha256_digest`] kept distinct so the
/// call-site intent ("this is the wire-form canonical digest") is
/// self-documenting.
pub fn canonical_digest(bytes: &[u8]) -> String {
    sha256_digest(bytes)
}

pub fn canonical_sha256<T: Serialize>(value: &T) -> Result<String> {
    Ok(sha256_digest(canonical_json_bytes(value)?))
}

/// SHA-256 over `UTF8(domain || LF) || RFC8785_JCS(value)`.
///
/// This is the single implementation of the `domain_prefixed_jcs_sha256`
/// construction registered by `proof-context-registry.json`. The domain is a
/// prefix, not a transcript member. Newline-bearing or empty domains are
/// rejected so a caller cannot manufacture an ambiguous prefix.
pub fn domain_prefixed_canonical_sha256<T: Serialize>(domain: &str, value: &T) -> Result<String> {
    if domain.is_empty() || domain.contains(['\r', '\n']) {
        return Err(Error::Protocol(
            "canonical JSON digest domain must be non-empty and contain no newline".to_owned(),
        ));
    }
    let canonical = canonical_json_bytes(value)?;
    Ok(sha256_digest_from_slices(&[
        domain.as_bytes(),
        b"\n",
        &canonical,
    ]))
}

pub fn canonical_hash<T: Serialize>(value: &T, suite: &str) -> Result<String> {
    let bytes = canonical_json_bytes(value)?;
    digest_with_suite(suite, &bytes)
}

pub fn verify_digest(bytes: &[u8], expected_digest: &str) -> Result<()> {
    let Some((suite, _)) = expected_digest.split_once(':') else {
        return Err(Error::Protocol(
            "digest must use <suite>:<lowercase_hex> wire form".to_owned(),
        ));
    };
    let actual = digest_with_suite(suite, bytes)?;
    if actual == expected_digest {
        Ok(())
    } else {
        Err(Error::Protocol("digest mismatch".to_owned()))
    }
}

/// Encode a composite **cell subject** from its parts.
///
/// The composite subject is derived from typed payload fields per the
/// spec event-kind-registry's `cell_subject` (composite form). This
/// helper preserves percent-encoding (`%` → `%25`, `|` → `%7C`) so
/// callers building a reducer-internal projection key
/// (`(realm_id, kind, subject)`) get an unambiguous round-trip.
///
/// Wire-canonical composite subject is base64url(sha256(canonical_json([...])))
/// per `encoding.md` §9.5; this `|`-joined form is reducer-internal only.
///
/// Empty input returns an empty string. Each part MUST be valid UTF-8.
pub fn encode_state_subject(parts: &[&str]) -> String {
    let mut out = String::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            out.push('|');
        }
        for ch in part.chars() {
            match ch {
                '%' => out.push_str("%25"),
                '|' => out.push_str("%7C"),
                _ => out.push(ch),
            }
        }
    }
    out
}

/// Inverse of [`encode_state_subject`]. Returns each part as a decoded `String`.
///
/// The encoder preserves each part's raw UTF-8 bytes verbatim (only `%`/`|`
/// are escaped), so the decoder accumulates raw and percent-decoded bytes
/// into a byte buffer and interprets the whole part as UTF-8 at the end.
/// Decoding byte-by-byte as `b as char` would mis-read every multi-byte
/// UTF-8 sequence as Latin-1 and break the round-trip for non-ASCII parts.
pub fn decode_state_subject_parts(encoded: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for raw in encoded.split('|') {
        let mut decoded = Vec::<u8>::with_capacity(raw.len());
        let mut bytes = raw.bytes();
        while let Some(b) = bytes.next() {
            if b == b'%' {
                let hi = bytes.next().ok_or_else(|| {
                    Error::Protocol("state subject percent-encoding truncated".to_owned())
                })?;
                let lo = bytes.next().ok_or_else(|| {
                    Error::Protocol("state subject percent-encoding truncated".to_owned())
                })?;
                let code = u8::from_str_radix(&format!("{}{}", hi as char, lo as char), 16)
                    .map_err(|_| {
                        Error::Protocol(
                            "state subject percent-encoding has non-hex digits".to_owned(),
                        )
                    })?;
                decoded.push(code);
            } else {
                decoded.push(b);
            }
        }
        let part = String::from_utf8(decoded).map_err(|_| {
            Error::Protocol("state subject is not valid UTF-8 after decoding".to_owned())
        })?;
        out.push(part);
    }
    Ok(out)
}

/// Validate the single canonical timestamp form used by every Arkret-owned
/// absolute instant.
///
/// Canonical form: `YYYY-MM-DDTHH:MM:SS.sssZ`. The fraction is mandatory and
/// has exactly three decimal digits; offsets and finer precision are rejected.
pub fn validate_timestamp_canonical(timestamp: &str) -> Result<()> {
    parse_timestamp_canonical(timestamp).map(|_| ())
}

/// Parse an Arkret-owned absolute instant after enforcing its unique wire
/// spelling. This is the only parser that protocol consumers should use for
/// Arkret timestamp strings; external protocols keep their own adapters.
pub fn parse_timestamp_canonical(timestamp: &str) -> Result<crate::Timestamp> {
    let bytes = timestamp.as_bytes();
    let shape_matches = bytes.len() == 24
        && bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && bytes.get(10) == Some(&b'T')
        && bytes.get(13) == Some(&b':')
        && bytes.get(16) == Some(&b':')
        && bytes.get(19) == Some(&b'.')
        && bytes.get(23) == Some(&b'Z')
        && [0..4, 5..7, 8..10, 11..13, 14..16, 17..19, 20..23]
            .into_iter()
            .all(|range| bytes[range].iter().all(u8::is_ascii_digit));
    if !shape_matches {
        return Err(Error::Protocol(format!(
            "canonical millisecond timestamp must be YYYY-MM-DDTHH:MM:SS.sssZ: {timestamp}"
        )));
    }
    if &bytes[17..19] == b"60" {
        return Err(Error::Protocol(format!(
            "canonical millisecond timestamp must not encode a leap second: {timestamp}"
        )));
    }
    timestamp.parse::<crate::Timestamp>().map_err(|_| {
        Error::Protocol(format!(
            "canonical millisecond timestamp is not a valid RFC 3339 date: {timestamp}"
        ))
    })
}

/// Format a UTC timestamp as canonical RFC 3339 milliseconds. Formatting
/// truncates sub-millisecond precision toward negative infinity on the Unix
/// timeline, matching [`normalize_timestamp_canonical`].
#[must_use]
pub fn format_timestamp_canonical(when: crate::Timestamp) -> String {
    when.utc_datetime()
        .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

/// Normalize a UTC timestamp to the canonical millisecond precision used by
/// Event Envelope, detached Event proof, and Agent pairing timestamps.
///
/// Keeping this as a typed helper prevents producers from formatting a string
/// canonically and then accidentally serializing the original sub-second
/// [`crate::Timestamp`] value on the wire.
#[must_use]
pub fn normalize_timestamp_canonical(when: crate::Timestamp) -> crate::Timestamp {
    crate::Timestamp::from_millisecond(when.as_millisecond())
        .expect("an existing timestamp remains representable at millisecond precision")
}

pub(super) fn write_canonical_value(value: &Value, out: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(number) => write_number(number, out)?,
        Value::String(string) => write_string(string, out)?,
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => write_object(map, out)?,
    }

    Ok(())
}

/// JSON safe-integer bound per `encoding.md` §2 (`2^53 - 1`). Canonical JSON
/// numbers MUST lie within `[-MAX_SAFE_INTEGER, MAX_SAFE_INTEGER]`; counters or
/// offsets needing a wider range MUST be encoded as an explicitly-formatted
/// string, never as a JSON number that would lose precision in a JS/browser
/// verifier recomputing the digest.
pub(super) const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

pub(super) fn write_number(number: &Number, out: &mut Vec<u8>) -> Result<()> {
    // Reject any number that doesn't round-trip cleanly as i64 or u64.
    // Per `encoding.md` §3.2, the v1 number profile forbids floats —
    // even integer-valued floats like `1.0` MUST be rejected.
    if number.as_f64().is_some() && number.as_i64().is_none() && number.as_u64().is_none() {
        return Err(Error::NonCanonicalNumber);
    }
    if let Some(n) = number.as_i64() {
        if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) {
            return Err(Error::NumberOutOfSafeRange);
        }
        let s = n.to_string();
        reject_leading_zeros(&s)?;
        out.extend_from_slice(s.as_bytes());
    } else if let Some(n) = number.as_u64() {
        if n > MAX_SAFE_INTEGER as u64 {
            return Err(Error::NumberOutOfSafeRange);
        }
        let s = n.to_string();
        reject_leading_zeros(&s)?;
        out.extend_from_slice(s.as_bytes());
    } else {
        return Err(Error::NonCanonicalNumber);
    }

    Ok(())
}

pub(super) fn reject_leading_zeros(s: &str) -> Result<()> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.len() > 1 && digits.as_bytes()[0] == b'0' {
        return Err(Error::NonCanonicalNumber);
    }
    Ok(())
}

pub(super) fn write_string(string: &str, out: &mut Vec<u8>) -> Result<()> {
    validate_canonical_string(string)?;
    out.push(b'"');
    for ch in string.chars() {
        match ch {
            // encoding.md §2: any U+FEFF (BOM), whether at stream start or inside a
            // string value, MUST be rejected as schema_violation — never emitted.
            '\u{feff}' => {
                return Err(Error::NonCanonicalString(
                    "string value contains U+FEFF".to_owned(),
                ));
            }
            '"' => out.extend_from_slice(br#"\""#),
            '\\' => out.extend_from_slice(br#"\\"#),
            '\u{08}' => out.extend_from_slice(br#"\b"#),
            '\t' => out.extend_from_slice(br#"\t"#),
            '\n' => out.extend_from_slice(br#"\n"#),
            '\u{0c}' => out.extend_from_slice(br#"\f"#),
            '\r' => out.extend_from_slice(br#"\r"#),
            '\u{00}'..='\u{1f}' => {
                write!(out, "\\u{:04x}", ch as u32).expect("writing to Vec cannot fail");
            }
            _ => {
                let mut buf = [0_u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
    Ok(())
}

pub(super) fn write_object(map: &Map<String, Value>, out: &mut Vec<u8>) -> Result<()> {
    out.push(b'{');

    let mut keys = map.keys().collect::<Vec<_>>();
    keys.sort_unstable_by(|a, b| compare_utf16(a, b));

    for (idx, key) in keys.into_iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        write_string(key, out)?;
        out.push(b':');
        write_canonical_value(&map[key], out)?;
    }

    out.push(b'}');
    Ok(())
}

pub(super) fn compare_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}
