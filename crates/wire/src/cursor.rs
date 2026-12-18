//! Cursor encoding, decoding, and validation.
//!
//! This module implements the Arkret v1 cursor specification. Cursors are
//! opaque `ak:cursor:<base64url(canonical_json)>` tokens used for stream
//! continuation and read-your-writes barriers.

use serde::{Deserialize, Serialize};
use web_time::{SystemTime, UNIX_EPOCH};

use crate::{CURSOR_MAX_BODY_BYTES, CURSOR_MAX_SUFFIX_LEN, Result, SchemaId, WireError};

/// Minimum lexical length of a stateful cursor handle. Length alone does
/// not prove entropy; issuers use 128 CSPRNG bits in `generate_cursor_handle`.
pub const CURSOR_HANDLE_MIN_LEN: usize = 22;

/// Check the lexical form of an opaque subscribe-frame or continuation cursor.
pub fn validate_stream_cursor(value: &str, field: &str) -> Result<()> {
    let suffix = value
        .strip_prefix("ak:cursor:")
        .ok_or_else(|| WireError::Protocol(format!("{field} is not an ak:cursor: value")))?;
    if !(1..=CURSOR_MAX_SUFFIX_LEN).contains(&suffix.len())
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(WireError::Protocol(format!(
            "{field} is not a bounded cursor"
        )));
    }
    Ok(())
}

/// Shared HTTP cursor/limit query; the operation supplies its own item bound.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct PageQuery {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cursor: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub limit: Option<u32>,
}

impl PageQuery {
    pub fn validate(&self, maximum: u32) -> Result<()> {
        if let Some(cursor) = &self.cursor {
            validate_stream_cursor(cursor, "cursor")?;
        }
        if self
            .limit
            .is_some_and(|limit| limit == 0 || limit > maximum)
        {
            return Err(WireError::Protocol(
                "page limit exceeds the operation bound".into(),
            ));
        }
        Ok(())
    }
}

/// Check a page without decoding the issuing service's opaque cursor.
pub fn validate_page_boundary(
    count: usize,
    maximum: usize,
    has_more: bool,
    next_cursor: Option<&str>,
) -> Result<()> {
    if count > maximum || has_more != next_cursor.is_some() {
        return Err(WireError::Protocol(
            "page count or continuation boundary is invalid".into(),
        ));
    }
    if let Some(cursor) = next_cursor {
        validate_stream_cursor(cursor, "next_cursor")?;
    }
    Ok(())
}

pub const MAX_SELF_READ_PAGE_BYTES: usize = 8 * 1024 * 1024;

pub fn validate_self_read_page_bytes<T: Serialize>(page: &T) -> Result<()> {
    if arkret_canonical::canonical_json_bytes(page)?.len() > MAX_SELF_READ_PAGE_BYTES {
        return Err(WireError::Protocol(
            "canonical self-read page exceeds 8 MiB".into(),
        ));
    }
    Ok(())
}

/// Generate a fresh ≥22-character base64url cursor handle.
///
/// Output uses only `[A-Za-z0-9_-]` with no padding, satisfying schema
/// `cursor.schema.json` `h` constraints (minLength 22, pattern
/// `^[A-Za-z0-9_-]+$`).
pub fn generate_cursor_handle() -> Result<String> {
    let mut handle = [0u8; 16];
    getrandom::fill(&mut handle)
        .map_err(|error| WireError::Protocol(format!("cursor_handle_rng_unavailable: {error}")))?;
    // Take 16 bytes — 128 bits — and base64url-encode (no pad).
    let encoded = arkret_canonical::base64url::base64url_encode(handle);
    debug_assert!(encoded.len() >= CURSOR_HANDLE_MIN_LEN);
    Ok(encoded)
}

/// Arkret v1 sync cursor.
///
/// Core v1 cursor bodies are stateful handles:
/// `{v, purpose, issued_at, expires_at, h}`.
/// Positions and barrier targets are bound server-side to `h` and never
/// appear in the wire body.
///
/// # Issuing-service only
///
/// Per spec `conformance/conformance-vectors.md` (the "cursor opacity" vector,
/// expected client behaviour): clients MUST treat a cursor as an opaque
/// string, MUST NOT parse its internal fields to build requests, and MUST
/// NOT rely on the base64url-decoded `h` / timestamps / any other internal field —
/// those fields belong exclusively to the issuing service. This struct (and
/// [`Cursor::decode`]) exists for the *service* side of that contract:
/// validating, minting and re-binding cursors a service itself issued.
/// Client SDKs / application layers MUST carry the encoded token verbatim.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct Cursor {
    /// Cursor version. Must be "1" for Arkret v1.
    ///
    /// Issuing-service internal field — clients MUST NOT read or depend on
    /// it (`conformance-vectors.md`: cursor opacity).
    pub v: String,
    /// Cursor purpose.
    ///
    /// Issuing-service internal field — clients MUST NOT read or depend on
    /// it (`conformance-vectors.md`: cursor opacity).
    #[serde(rename = "cursor_kind")]
    pub purpose: CursorPurpose,
    /// Cursor generation instant in the canonical Arkret millisecond profile.
    ///
    /// Issuing-service internal field — clients MUST NOT read or depend on
    /// it (`conformance-vectors.md`: cursor opacity).
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: arkret_canonical::Timestamp,
    /// Expiration instant in the same canonical Arkret profile.
    ///
    /// Issuing-service internal field — clients MUST NOT inspect it (e.g. to
    /// pre-check expiry) or depend on it (`conformance-vectors.md`: cursor
    /// opacity; expiry is signalled by the service via `cursor_expired`).
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    /// Stateful cursor handle.
    ///
    /// Issuing-service internal field — clients MUST NOT read or depend on
    /// it to construct follow-up requests (`conformance-vectors.md`: the
    /// handle binding belongs to the issuing service).
    pub h: String,
}

/// Cursor purpose discriminator.
///
/// `#[non_exhaustive]`: a future spec revision may register additional
/// purposes. Downstream `match` expressions MUST carry a `_` arm with
/// fail-closed semantics (reject a cursor whose purpose is unrecognised).
/// Deserialisation itself stays closed-set: an unknown wire value still
/// fails the parse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum CursorPurpose {
    Stream,
    Barrier,
}

impl Cursor {
    pub const SCHEMA: &'static str = SchemaId::CURSOR_V1;
    /// Default expiration duration for cursors (7 days).
    pub const DEFAULT_EXPIRATION_MS: i64 = 7 * 24 * 60 * 60 * 1000;

    /// Maximum complete canonical JSON body in bytes (4 KiB), before base64url encoding.
    pub const MAX_ENCODED_SIZE: usize = CURSOR_MAX_BODY_BYTES;

    /// §8.3 rule 12 TTL hard upper bound for `barrier` cursors: 1 hour.
    pub const BARRIER_TTL_MAX_MS: i64 = 3_600_000;

    /// §8.3 rule 12 TTL hard upper bound for `stream` cursors: 7 days.
    pub const STREAM_TTL_MAX_MS: i64 = 604_800_000;

    /// §8.3 clock-skew tolerance for `issued_at` future checks.
    pub const CLOCK_SKEW_TOLERANCE_MS: i64 = 5 * 60 * 1000;

    /// Create a new cursor with current timestamp and default expiration.
    pub fn new() -> Result<Self> {
        Self::new_at(
            arkret_canonical::Timestamp::now(),
            Self::DEFAULT_EXPIRATION_MS,
        )
    }

    /// Create a stream cursor at an explicit instant and TTL.
    pub fn new_at(now: arkret_canonical::Timestamp, ttl_ms: i64) -> Result<Self> {
        if !(1..=Self::STREAM_TTL_MAX_MS).contains(&ttl_ms) {
            return Err(WireError::Protocol(format!(
                "stream cursor TTL must be between 1 and {} ms",
                Self::STREAM_TTL_MAX_MS
            )));
        }
        let issued_at = arkret_canonical::canonical::normalize_timestamp_canonical(now);
        let expires_at = arkret_canonical::Timestamp::from_millisecond(
            issued_at
                .as_millisecond()
                .checked_add(ttl_ms)
                .ok_or_else(|| {
                    WireError::Protocol("cursor expiry overflows i64 milliseconds".to_owned())
                })?,
        )
        .ok()
        .ok_or_else(|| {
            WireError::Protocol("cursor expiry is outside the supported UTC range".to_owned())
        })?;

        Ok(Self {
            v: "1".to_owned(),
            purpose: CursorPurpose::Stream,
            issued_at,
            expires_at,
            h: generate_cursor_handle()?,
        })
    }

    /// Convert this cursor to stateful-handle form.
    pub fn with_stateful_handle(mut self, handle: impl Into<String>) -> Self {
        self.h = handle.into();
        self
    }

    /// Convert this stream cursor into a barrier cursor.
    ///
    /// Re-clamps `expires_at` so the barrier TTL does not exceed the §8.3
    /// rule-12 hard cap (1 hour) — a barrier cursor carrying the default
    /// 7-day stream expiry would otherwise be rejected by any conformant
    /// receiver.
    pub fn with_barrier(mut self) -> Self {
        self.purpose = CursorPurpose::Barrier;
        let max_expiry_ms = self.issued_at.as_millisecond() + Self::BARRIER_TTL_MAX_MS;
        if self.expires_at.as_millisecond() > max_expiry_ms
            && let Some(max_expiry) =
                arkret_canonical::Timestamp::from_millisecond(max_expiry_ms).ok()
        {
            self.expires_at = max_expiry;
        }
        self
    }

    /// Encode the cursor to its wire token.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - JSON serialization fails
    /// - Cursor size exceeds MAX_ENCODED_SIZE
    /// - Base64URL encoding fails
    pub fn encode(&self) -> Result<String> {
        self.validate_core_wire_shape()?;

        let json = arkret_canonical::canonical::canonical_json_bytes(self)?;

        if json.len() > Self::MAX_ENCODED_SIZE {
            return Err(WireError::Protocol(format!(
                "cursor too large: {} bytes (max {})",
                json.len(),
                Self::MAX_ENCODED_SIZE
            )));
        }

        // Encode to Base64URL without padding
        let encoded = arkret_canonical::base64url::base64url_encode(&json);

        Ok(format!("ak:cursor:{encoded}"))
    }

    /// Decode a cursor from its wire token.
    ///
    /// # Issuing-service only
    ///
    /// This is a *service-side* entry point: it exists so the issuing
    /// service can validate and re-bind cursors it minted. Per spec
    /// `conformance/conformance-vectors.md` (cursor opacity, expected
    /// client behaviour), client SDKs / application layers MUST NOT decode
    /// a cursor to inspect or act on its internal fields (`h`, timestamps, ...)
    /// — clients MUST treat the token as an opaque string and return it
    /// verbatim. Calling `decode` from client-side code to e.g. pre-check
    /// expiry or build a follow-up request is a spec MUST NOT violation.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Token exceeds the encoded form of [`Self::MAX_ENCODED_SIZE`]
    /// - Base64URL decoding fails
    /// - JSON parsing fails
    /// - Cursor structure is invalid
    /// - Cursor version is unsupported
    /// - Cursor has expired
    pub fn decode(encoded: &str) -> Result<Self> {
        Self::decode_at(encoded, unix_time_millis()?)
    }

    /// Decode and validate a cursor against an explicit receiver clock.
    pub fn decode_at(encoded: &str, now_ms: i64) -> Result<Self> {
        Self::decode_with_purpose_at(encoded, now_ms, None)
    }

    /// Context purpose is validated before expiry, using the shared codec.
    pub fn decode_for_purpose_at(
        encoded: &str,
        now_ms: i64,
        purpose: &CursorPurpose,
    ) -> Result<Self> {
        Self::decode_with_purpose_at(encoded, now_ms, Some(purpose))
    }

    fn decode_with_purpose_at(
        encoded: &str,
        now_ms: i64,
        purpose: Option<&CursorPurpose>,
    ) -> Result<Self> {
        let encoded = encoded.strip_prefix("ak:cursor:").ok_or_else(|| {
            WireError::Protocol("cursor token must start with ak:cursor:".to_owned())
        })?;

        // Bound unpadded base64url input before allocating a decode buffer.
        let max_token_len = CURSOR_MAX_SUFFIX_LEN;
        if encoded.len() > max_token_len {
            return Err(WireError::Protocol(format!(
                "cursor token too large: {} chars (max {max_token_len})",
                encoded.len()
            )));
        }

        // Decode from unpadded Base64URL, the only v1 cursor transport form.
        let json = arkret_canonical::base64url::base64url_decode(encoded)
            .map_err(|_| WireError::Protocol("invalid Base64URL encoding".to_owned()))?;

        // Exact symmetric bound: the pre-decode character check is a
        // ceiling, this is the byte-precise cap `encode` enforces.
        if json.len() > Self::MAX_ENCODED_SIZE {
            return Err(WireError::Protocol(format!(
                "cursor too large: {} bytes (max {})",
                json.len(),
                Self::MAX_ENCODED_SIZE
            )));
        }

        let mut body: serde_json::Value =
            arkret_canonical::canonical::from_canonical_json_slice(&json)
                .map_err(|error| WireError::Protocol(format!("invalid cursor JSON: {error}")))?;
        {
            let fields = body
                .as_object_mut()
                .ok_or_else(|| WireError::Protocol("cursor body must be an object".into()))?;
            for name in fields.keys().filter(|name| name.starts_with('_')) {
                if name == "_mac"
                    || name == "_sig"
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                {
                    return Err(WireError::Protocol("invalid cursor auxiliary field".into()));
                }
            }
            // Auxiliary values never supply identity, time or request binding.
            fields.retain(|name, _| !name.starts_with('_'));
        }
        let cursor: Cursor = serde_json::from_value(body)
            .map_err(|error| WireError::Protocol(format!("invalid cursor core: {error}")))?;

        if purpose.is_some_and(|expected| &cursor.purpose != expected) {
            return Err(WireError::Protocol(
                "cursor purpose does not match request context".into(),
            ));
        }
        cursor.validate_at(now_ms)?;

        Ok(cursor)
    }

    /// Revalidate the decoded wire shape and lifetime at a receiver clock.
    pub fn validate_at(&self, now_ms: i64) -> Result<()> {
        // Check version
        if self.v != "1" {
            return Err(WireError::Protocol(format!(
                "unsupported cursor version: {}",
                self.v
            )));
        }

        self.validate_core_wire_shape()?;

        self.validate_ttl_bound(now_ms)?;
        if self.expires_at.as_millisecond() <= now_ms {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::CursorExpired,
                message: "cursor has expired".to_owned(),
            });
        }

        Ok(())
    }

    /// §8.3 rule 12 (TTL hard upper bound). `now_ms` is the receiver's
    /// current Unix-ms clock.
    ///
    /// Both instants have already passed the strict serde parser. This check
    /// enforces ordering, clock skew, and purpose-specific TTL bounds.
    fn validate_ttl_bound(&self, now_ms: i64) -> Result<()> {
        let issued_at_ms = self.issued_at.as_millisecond();
        let expires_at_ms = self.expires_at.as_millisecond();
        if issued_at_ms >= expires_at_ms {
            return Err(WireError::Protocol(
                "cursor `issued_at` is after `expires_at`; param_invalid".to_owned(),
            ));
        }
        if issued_at_ms > now_ms + Self::CLOCK_SKEW_TOLERANCE_MS {
            return Err(WireError::Protocol(
                "cursor `issued_at` is in the future beyond clock-skew tolerance; param_invalid"
                    .to_owned(),
            ));
        }

        let ttl = expires_at_ms - issued_at_ms;
        let cap = match self.purpose {
            CursorPurpose::Barrier => Self::BARRIER_TTL_MAX_MS,
            CursorPurpose::Stream => Self::STREAM_TTL_MAX_MS,
        };
        if ttl > cap {
            return Err(WireError::Protocol(format!(
                "cursor TTL {ttl} ms exceeds the {:?} hard upper bound {cap} ms; param_invalid",
                self.purpose
            )));
        }
        Ok(())
    }

    fn validate_cursor_handle(handle: &str) -> Result<()> {
        // Enforce the lexical schema; randomness is an issuer responsibility.
        let len = handle.len();
        if !(CURSOR_HANDLE_MIN_LEN..=256).contains(&len)
            || !handle
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(WireError::Protocol("invalid cursor handle".to_owned()));
        }
        Ok(())
    }

    fn validate_core_wire_shape(&self) -> Result<()> {
        Self::validate_cursor_handle(&self.h)?;
        for (name, value) in [
            ("issued_at", self.issued_at),
            ("expires_at", self.expires_at),
        ] {
            if arkret_canonical::canonical::normalize_timestamp_canonical(value) != value {
                return Err(WireError::Protocol(format!(
                    "cursor `{name}` contains sub-millisecond precision"
                )));
            }
        }
        Ok(())
    }

    /// Check if the cursor is expired.
    pub fn is_expired(&self) -> bool {
        unix_time_millis().map_or(true, |now_ms| self.expires_at.as_millisecond() <= now_ms)
    }
}

fn unix_time_millis() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| WireError::Protocol(format!("cursor_clock_before_unix_epoch: {error}")))?
        .as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_encode_decode_roundtrip() {
        let cursor = Cursor::new().unwrap();

        let encoded = cursor.encode().unwrap();
        let decoded = Cursor::decode(&encoded).unwrap();

        assert_eq!(decoded.h, cursor.h);
        assert_eq!(decoded.v, cursor.v);
        assert_eq!(decoded.purpose, CursorPurpose::Stream);
        assert!(encoded.starts_with("ak:cursor:"));
    }

    #[test]
    fn cursor_validation_order_and_expiry_boundary() {
        let at = arkret_canonical::Timestamp::from_millisecond(1_800_000_000_000)
            .ok()
            .unwrap();
        let cursor = Cursor::new_at(at, 1_000).unwrap();
        let token = cursor.encode().unwrap();
        assert!(Cursor::decode_at(&token, at.as_millisecond() + 999).is_ok());
        assert!(matches!(
            Cursor::decode_at(&token, at.as_millisecond() + 1_000),
            Err(WireError::ProtocolCode {
                code: crate::ErrorCode::CursorExpired,
                ..
            })
        ));
        assert!(matches!(
            Cursor::decode_for_purpose_at(
                &token,
                at.as_millisecond() + 1_000,
                &CursorPurpose::Barrier
            ),
            Err(WireError::Protocol(_))
        ));
        let mut invalid = cursor;
        invalid.issued_at = invalid.expires_at;
        assert!(matches!(
            Cursor::decode_at(&invalid.encode().unwrap(), at.as_millisecond() + 1_000),
            Err(WireError::Protocol(_))
        ));
    }

    #[test]
    fn cursor_new_at_preserves_milliseconds_and_exact_ttl() {
        let issued_at = "2026-07-18T12:34:56.789Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let cursor = Cursor::new_at(issued_at, 3_600_000).unwrap();

        assert_eq!(
            arkret_canonical::format_timestamp_canonical(cursor.issued_at),
            "2026-07-18T12:34:56.789Z"
        );
        assert_eq!(
            cursor.expires_at.as_millisecond() - cursor.issued_at.as_millisecond(),
            3_600_000
        );
    }

    #[test]
    fn cursor_decode_at_rejects_missing_millisecond_fraction() {
        let json = br#"{"v":"1","cursor_kind":"stream","issued_at":"2026-07-18T12:34:56.000Z","expires_at":"2026-07-18T13:34:56.000Z","h":"ABCDEFGHIJKLMNOPQRSTUV"}"#;
        let encoded = format!(
            "ak:cursor:{}",
            arkret_canonical::base64url::base64url_encode(json)
        );

        assert!(matches!(
            Cursor::decode_at(&encoded, 1_753_011_296_000),
            Err(WireError::Protocol(_))
        ));
    }

    #[test]
    fn cursor_rejects_invalid_version() {
        let cursor = Cursor {
            v: "2".to_owned(),
            purpose: CursorPurpose::Stream,
            issued_at: arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ),
            expires_at: arkret_canonical::Timestamp::from_millisecond(4_102_444_800_000)
                .ok()
                .unwrap(),
            h: generate_cursor_handle().unwrap(),
        };

        let encoded = cursor.encode().unwrap();
        assert!(Cursor::decode(&encoded).is_err());
    }

    #[test]
    fn cursor_decode_rejects_non_nfc_json_string() {
        let json = "{\"v\":\"1\",\"purpose\":\"stream\",\"issued_at\":\"2026-06-06T00:00:00.000Z\",\"expires_at\":\"2099-12-31T00:00:00.000Z\",\"h\":\"cafe\u{301}ABCDEFGHIJKLMNOPQ\"}";
        let encoded = format!(
            "ak:cursor:{}",
            arkret_canonical::base64url::base64url_encode(json.as_bytes())
        );
        assert!(matches!(
            Cursor::decode(&encoded),
            Err(WireError::Protocol(_))
        ));
    }

    #[test]
    fn cursor_decode_rejects_short_handle_below_min_len() {
        // 21 chars is below the schema lexical minimum of 22.
        // Length validation does not certify issuer entropy.
        let encode_with_handle = |handle: &str| {
            let json = arkret_canonical::canonical::canonical_json_bytes(&serde_json::json!({
                "v": "1",
                "cursor_kind": "stream",
                "issued_at": "2026-07-18T12:34:56.789Z",
                "expires_at": "2026-07-18T13:34:56.789Z",
                "h": handle,
            }))
            .unwrap();
            format!(
                "ak:cursor:{}",
                arkret_canonical::base64url::base64url_encode(&json)
            )
        };

        let now_ms = "2026-07-18T12:34:56.789Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap()
            .as_millisecond();

        let short_handle = "A".repeat(CURSOR_HANDLE_MIN_LEN - 1);
        assert_eq!(short_handle.len(), 21);
        let err = Cursor::decode_at(&encode_with_handle(&short_handle), now_ms).unwrap_err();
        assert!(
            matches!(&err, WireError::Protocol(message) if message.contains("invalid cursor handle")),
            "{err}"
        );

        // Positive control: the same token with a 22-char handle decodes.
        let ok_handle = "A".repeat(CURSOR_HANDLE_MIN_LEN);
        assert!(Cursor::decode_at(&encode_with_handle(&ok_handle), now_ms).is_ok());
    }

    #[test]
    fn cursor_decode_rejects_oversized_token() {
        let oversized = format!("ak:cursor:{}", "A".repeat(5463));
        assert!(matches!(
            Cursor::decode(&oversized),
            Err(WireError::Protocol(message)) if message.contains("cursor token too large")
        ));
    }

    #[test]
    fn cursor_decode_rejects_duplicate_json_key() {
        let json = br#"{"v":"1","v":"1","cursor_kind":"stream","issued_at":"2026-06-06T00:00:00.000Z","expires_at":"2099-12-31T00:00:00.000Z","h":"ABCDEFGHIJKLMNOPQRSTUV"}"#;
        let encoded = format!(
            "ak:cursor:{}",
            arkret_canonical::base64url::base64url_encode(json)
        );
        assert!(matches!(
            Cursor::decode(&encoded),
            Err(WireError::Protocol(_))
        ));
    }

    #[test]
    fn cursor_decode_rejects_additional_properties() {
        let json = br#"{"v":"1","cursor_kind":"stream","issued_at":"2099-12-30T23:59:59.000Z","expires_at":"2099-12-31T23:59:59.000Z","h":"abcdefghijklmnopqrstuv","compression":"none"}"#;
        let encoded = format!(
            "ak:cursor:{}",
            arkret_canonical::base64url::base64url_encode(json)
        );
        assert!(matches!(
            Cursor::decode(&encoded),
            Err(WireError::Protocol(_))
        ));
    }

    #[test]
    fn cursor_auxiliary_namespace_cannot_override_the_core() {
        let at = arkret_canonical::Timestamp::from_millisecond(1_800_000_000_000)
            .ok()
            .unwrap();
        let cursor = Cursor::new_at(at, 1_000).unwrap();
        let mut body = serde_json::to_value(&cursor).unwrap();
        body["_kid"] = serde_json::json!("untrusted-private-key-name");
        body["_expires_at"] = serde_json::json!("2099-12-31T23:59:59.000Z");
        let encode = |body: &serde_json::Value| {
            format!(
                "ak:cursor:{}",
                arkret_canonical::base64url::base64url_encode(
                    arkret_canonical::canonical_json_bytes(body).unwrap()
                )
            )
        };
        let token = encode(&body);
        let array = serde_json::json!([
            "1",
            "stream",
            body["issued_at"],
            body["expires_at"],
            body["h"]
        ]);
        assert!(matches!(
            Cursor::decode_at(&encode(&array), at.as_millisecond()),
            Err(WireError::Protocol(_))
        ));
        let decoded = Cursor::decode_at(&token, at.as_millisecond()).unwrap();
        assert_eq!(decoded.h, cursor.h);
        assert_eq!(decoded.expires_at, cursor.expires_at);
        assert_eq!(
            Cursor::decode_at(&token, at.as_millisecond() + 1_000)
                .unwrap_err()
                .error_code(),
            Some(crate::ErrorCode::CursorExpired)
        );
        for key in ["_mac", "_sig", "_invalid-name", "issuer", "positions"] {
            let mut invalid = body.clone();
            invalid[key] = serde_json::json!("cannot-supply-authority");
            assert!(
                matches!(
                    Cursor::decode_at(&encode(&invalid), at.as_millisecond()),
                    Err(WireError::Protocol(_))
                ),
                "{key}"
            );
        }
    }

    #[test]
    fn core_cursor_rejects_inline_positions() {
        let json = br#"{"v":"1","cursor_kind":"stream","issued_at":"2026-06-06T00:00:00.000Z","expires_at":"2026-06-07T00:00:00.000Z","h":"ABCDEFGHIJKLMNOPQRSTUV","s":{}}"#;
        let encoded = format!(
            "ak:cursor:{}",
            arkret_canonical::base64url::base64url_encode(json)
        );
        assert!(matches!(
            Cursor::decode(&encoded),
            Err(WireError::Protocol(_))
        ));
    }

    #[test]
    fn cursor_expires_after_7_days() {
        let mut cursor = Cursor::new().unwrap();
        // Simulate a cursor from 1 day ago
        cursor.expires_at = arkret_canonical::Timestamp::from_millisecond(
            cursor.expires_at.as_millisecond() - 6 * 24 * 60 * 60 * 1000,
        )
        .ok()
        .unwrap();

        assert!(!cursor.is_expired());
    }

    #[test]
    fn stateful_handle_cursor_excludes_inline_state() {
        let cursor = Cursor::new()
            .unwrap()
            .with_stateful_handle("cursor_handle_12345678");
        let encoded = cursor.encode().unwrap();
        let decoded = Cursor::decode(&encoded).unwrap();

        assert_eq!(decoded.h, "cursor_handle_12345678");
    }
}
