//! Server-side authority for v1 stateful cursor handles.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use arkret_wire::DidCoreId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cursor::{Cursor, CursorPurpose};

/// Fields bound server-side to a stream cursor handle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorBindingContext {
    /// Opaque request subject bound to the cursor. Account-scoped callers MUST
    /// use [`Self::for_account`] so this contains canonical JCS(AccountId), not
    /// a principal plus service sidecar. Generic directory callers may use a
    /// registered non-account selector or the literal anonymous scope.
    pub binding_subject: String,
    pub device_id: Option<String>,
    pub service_id: DidCoreId,
    pub filter_digest: String,
}

impl CursorBindingContext {
    pub fn new(
        binding_subject: impl Into<String>,
        device_id: Option<String>,
        service_id: DidCoreId,
        filter_digest: impl Into<String>,
    ) -> Self {
        Self {
            binding_subject: binding_subject.into(),
            device_id,
            service_id,
            filter_digest: filter_digest.into(),
        }
    }

    pub fn for_account(
        account_id: &arkret_wire::AccountId,
        device_id: String,
        filter_digest: impl Into<String>,
    ) -> Result<Self, CursorAuthorityError> {
        let binding_subject = String::from_utf8(
            arkret_canonical::canonical_json_bytes(account_id)
                .map_err(|error| CursorAuthorityError::ParamInvalid(error.to_string()))?,
        )
        .map_err(|error| CursorAuthorityError::ParamInvalid(error.to_string()))?;
        Ok(Self {
            binding_subject,
            device_id: Some(device_id),
            service_id: account_id.station_id.clone(),
            filter_digest: filter_digest.into(),
        })
    }
}

/// Server-private row addressed by the cursor body's opaque `h` handle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CursorBindingRecord {
    pub handle: String,
    pub context: CursorBindingContext,
    pub purpose: CursorPurpose,
    pub positions: Value,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
}

/// Failure classes required by the v1 cursor contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CursorAuthorityError {
    ParamInvalid(String),
    Expired,
    IntegrityInvalid,
}

impl fmt::Display for CursorAuthorityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParamInvalid(message) => formatter.write_str(message),
            Self::Expired => formatter.write_str("cursor has expired"),
            Self::IntegrityInvalid => formatter.write_str("cursor integrity check failed"),
        }
    }
}

impl std::error::Error for CursorAuthorityError {}

/// Compute the canonical digest bound to a cursor's query/filter semantics.
pub fn cursor_filter_digest<T: Serialize>(filter: &T) -> Result<String, CursorAuthorityError> {
    arkret_canonical::canonical_sha256(filter)
        .map_err(|error| CursorAuthorityError::ParamInvalid(error.to_string()))
}

/// Stateless v1 cursor codec and binding validator.
pub struct CursorAuthority;

impl CursorAuthority {
    /// Mint a stream token and the server-private row that must be persisted
    /// before the token is returned to a caller.
    pub fn mint_stream(
        context: CursorBindingContext,
        positions: Value,
        ttl_ms: i64,
    ) -> Result<(String, CursorBindingRecord), CursorAuthorityError> {
        Self::mint_stream_at(
            context,
            positions,
            arkret_canonical::Timestamp::now(),
            ttl_ms,
        )
    }

    /// Mint a continuation with the exact original snapshot expiry. Taking
    /// the clock once avoids renewing a frozen enumeration across page turns.
    pub fn mint_stream_until(
        context: CursorBindingContext,
        positions: Value,
        expires_at_ms: i64,
    ) -> Result<(String, CursorBindingRecord), CursorAuthorityError> {
        let issued_at = arkret_canonical::Timestamp::now();
        let ttl_ms = expires_at_ms
            .checked_sub(issued_at.as_millisecond())
            .filter(|ttl| *ttl > 0)
            .ok_or(CursorAuthorityError::Expired)?;
        Self::mint_stream_at(context, positions, issued_at, ttl_ms)
    }

    fn mint_stream_at(
        context: CursorBindingContext,
        positions: Value,
        issued_at: arkret_canonical::Timestamp,
        ttl_ms: i64,
    ) -> Result<(String, CursorBindingRecord), CursorAuthorityError> {
        let cursor = Cursor::new_at(issued_at, ttl_ms)
            .map_err(|error| CursorAuthorityError::ParamInvalid(error.to_string()))?;
        let token = cursor
            .encode()
            .map_err(|error| CursorAuthorityError::ParamInvalid(error.to_string()))?;
        let issued_at_ms = cursor.issued_at.as_millisecond();
        let record = CursorBindingRecord {
            handle: cursor.h.clone(),
            context,
            purpose: CursorPurpose::Stream,
            positions,
            issued_at_ms,
            expires_at_ms: cursor.expires_at.as_millisecond(),
        };
        Ok((token, record))
    }

    /// Decode a stream token before looking up its server-private binding.
    pub fn decode_stream(token: &str) -> Result<Cursor, CursorAuthorityError> {
        let cursor = Cursor::decode_for_purpose_at(
            token,
            arkret_canonical::Timestamp::now().as_millisecond(),
            &CursorPurpose::Stream,
        )
        .map_err(|error| match error {
            arkret_wire::WireError::ProtocolCode {
                code: arkret_wire::ErrorCode::StreamResyncRequired,
                ..
            } => CursorAuthorityError::Expired,
            other => CursorAuthorityError::ParamInvalid(other.to_string()),
        })?;
        if cursor.purpose != CursorPurpose::Stream {
            return Err(CursorAuthorityError::ParamInvalid(
                "cursor purpose must be stream".to_owned(),
            ));
        }
        Ok(cursor)
    }

    /// Validate a decoded cursor against its stored row and request context.
    pub fn resolve_stream(
        cursor: &Cursor,
        expected: &CursorBindingContext,
        record: Option<&CursorBindingRecord>,
    ) -> Result<Value, CursorAuthorityError> {
        Self::validate_binding(
            cursor,
            &CursorPurpose::Stream,
            expected,
            record,
            arkret_canonical::Timestamp::now().as_millisecond(),
        )?;
        let record = record.ok_or(CursorAuthorityError::IntegrityInvalid)?;
        Ok(record.positions.clone())
    }

    /// Shared issuance and request binding stage, after wire validation and
    /// before revocation or reading positions. Operation/target constraints
    /// belong in the canonical request-scope digest supplied by the issuer.
    pub fn validate_binding(
        cursor: &Cursor,
        purpose: &CursorPurpose,
        expected: &CursorBindingContext,
        record: Option<&CursorBindingRecord>,
        now_ms: i64,
    ) -> Result<(), CursorAuthorityError> {
        if &cursor.purpose != purpose {
            return Err(CursorAuthorityError::ParamInvalid(
                "cursor purpose does not match request context".to_owned(),
            ));
        }
        cursor.validate_at(now_ms).map_err(|error| {
            if error.error_code() == Some(arkret_wire::ErrorCode::StreamResyncRequired) {
                CursorAuthorityError::Expired
            } else {
                CursorAuthorityError::ParamInvalid(error.to_string())
            }
        })?;
        let record = record.ok_or(CursorAuthorityError::IntegrityInvalid)?;
        if &record.purpose != purpose
            || record.handle != cursor.h
            || record.issued_at_ms != cursor.issued_at.as_millisecond()
            || record.expires_at_ms != cursor.expires_at.as_millisecond()
            || record.expires_at_ms <= now_ms
            || &record.context != expected
        {
            return Err(CursorAuthorityError::IntegrityInvalid);
        }
        Ok(())
    }
}

/// Allocation failures are separate from token validation failures.
#[derive(Debug)]
pub enum CursorMintError {
    Invalid(CursorAuthorityError),
    CapacityExhausted { retry_after_ms: u64 },
}

impl fmt::Display for CursorMintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => fmt::Display::fmt(error, f),
            Self::CapacityExhausted { .. } => f.write_str("cursor capacity exhausted"),
        }
    }
}

impl std::error::Error for CursorMintError {}

/// Bounded process-local binding table for services without a durable store.
#[derive(Clone)]
pub struct MemoryCursorAuthority {
    rows: Arc<Mutex<BTreeMap<String, CursorBindingRecord>>>,
    max_rows: usize,
    max_per_subject: usize,
}

impl Default for MemoryCursorAuthority {
    fn default() -> Self {
        Self::with_limits(16_384, 64)
    }
}

impl MemoryCursorAuthority {
    pub fn new(max_rows: usize) -> Self {
        Self::with_limits(max_rows, max_rows)
    }

    pub fn with_limits(max_rows: usize, max_per_subject: usize) -> Self {
        assert!(max_per_subject > 0);
        assert!(max_rows > 0, "cursor authority capacity must be non-zero");
        Self {
            rows: Arc::new(Mutex::new(BTreeMap::new())),
            max_rows,
            max_per_subject,
        }
    }

    pub fn mint_stream(
        &self,
        context: CursorBindingContext,
        positions: Value,
        ttl_ms: i64,
    ) -> Result<String, CursorMintError> {
        let (token, record) = CursorAuthority::mint_stream(context, positions, ttl_ms)
            .map_err(CursorMintError::Invalid)?;
        let now_ms = arkret_canonical::Timestamp::now().as_millisecond();
        let mut rows = self
            .rows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        rows.retain(|_, row| row.expires_at_ms > now_ms);
        let mut subject_count = 0;
        let mut earliest = i64::MAX;
        let mut subject_earliest = i64::MAX;
        for row in rows.values() {
            earliest = earliest.min(row.expires_at_ms);
            if row.context.binding_subject == record.context.binding_subject {
                subject_count += 1;
                subject_earliest = subject_earliest.min(row.expires_at_ms);
            }
        }
        if subject_count >= self.max_per_subject || rows.len() >= self.max_rows {
            let expires = if subject_count >= self.max_per_subject {
                subject_earliest
            } else {
                earliest
            };
            return Err(CursorMintError::CapacityExhausted {
                retry_after_ms: expires.abs_diff(now_ms),
            });
        }
        rows.insert(record.handle.clone(), record);
        Ok(token)
    }

    pub fn resolve_stream(
        &self,
        token: &str,
        expected: &CursorBindingContext,
    ) -> Result<Value, CursorAuthorityError> {
        let cursor = CursorAuthority::decode_stream(token)?;
        let rows = self
            .rows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        CursorAuthority::resolve_stream(&cursor, expected, rows.get(&cursor.h))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn continuation_preserves_exact_expiry_instead_of_renewing_it() {
        let context = context("did:web:alice.example", "sha256:filter-a");
        let expiry = arkret_canonical::Timestamp::now().as_millisecond() + 60_000;
        let (token, row) = CursorAuthority::mint_stream_until(
            context.clone(),
            serde_json::json!({"offset": 20}),
            expiry,
        )
        .unwrap();
        assert_eq!(row.expires_at_ms, expiry);
        let decoded = CursorAuthority::decode_stream(&token).unwrap();
        assert_eq!(
            CursorAuthority::resolve_stream(&decoded, &context, Some(&row)).unwrap(),
            serde_json::json!({"offset": 20})
        );
        assert_eq!(
            CursorAuthority::mint_stream_until(
                context,
                serde_json::json!({}),
                arkret_canonical::Timestamp::now().as_millisecond()
            )
            .unwrap_err(),
            CursorAuthorityError::Expired
        );
    }

    fn context(subject: &str, filter: &str) -> CursorBindingContext {
        CursorBindingContext::new(
            subject,
            None,
            DidCoreId::new("ak:did_core:web:directory.example").unwrap(),
            filter,
        )
    }

    #[test]
    fn memory_authority_round_trips_sdk_cursor_and_positions() {
        let authority = MemoryCursorAuthority::default();
        let context = context("did:web:alice.example", "sha256:filter-a");
        let token = authority
            .mint_stream(context.clone(), json!({"offset": 20}), 60_000)
            .unwrap();
        assert!(token.starts_with("ak:cursor:"));
        assert_eq!(
            authority.resolve_stream(&token, &context).unwrap(),
            json!({"offset": 20})
        );
    }

    #[test]
    fn binding_lookup_preserves_expiry_priority_at_the_boundary() {
        let context = context("did:web:alice.example", "sha256:filter-a");
        let at = arkret_canonical::Timestamp::from_millisecond(1_800_000_000_000)
            .ok()
            .unwrap();
        let cursor = Cursor::new_at(at, 1_000).unwrap();
        let decoded =
            Cursor::decode_at(&cursor.encode().unwrap(), at.as_millisecond() + 999).unwrap();
        assert_eq!(
            CursorAuthority::validate_binding(
                &decoded,
                &CursorPurpose::Stream,
                &context,
                None,
                at.as_millisecond() + 1_000,
            ),
            Err(CursorAuthorityError::Expired)
        );
        assert!(matches!(
            CursorAuthority::validate_binding(
                &decoded,
                &CursorPurpose::Barrier,
                &context,
                None,
                at.as_millisecond() + 1_000,
            ),
            Err(CursorAuthorityError::ParamInvalid(_))
        ));
    }

    #[test]
    fn memory_authority_rejects_cross_subject_and_cross_filter_replay() {
        let authority = MemoryCursorAuthority::default();
        let original = context("did:web:alice.example", "sha256:filter-a");
        let token = authority
            .mint_stream(original, json!({"offset": 20}), 60_000)
            .unwrap();
        assert_eq!(
            authority
                .resolve_stream(&token, &context("did:web:bob.example", "sha256:filter-a"))
                .unwrap_err(),
            CursorAuthorityError::IntegrityInvalid
        );
        assert_eq!(
            authority
                .resolve_stream(&token, &context("did:web:alice.example", "sha256:filter-b"))
                .unwrap_err(),
            CursorAuthorityError::IntegrityInvalid
        );
    }

    #[test]
    fn memory_authority_rejects_unknown_and_malformed_handles() {
        let authority = MemoryCursorAuthority::default();
        let context = context("did:web:alice.example", "sha256:filter-a");
        let (_, record) =
            CursorAuthority::mint_stream(context.clone(), json!({"offset": 20}), 60_000).unwrap();
        let token = Cursor {
            v: "1".to_owned(),
            purpose: CursorPurpose::Stream,
            issued_at: arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ),
            expires_at: arkret_canonical::Timestamp::from_millisecond(record.expires_at_ms)
                .ok()
                .unwrap(),
            h: record.handle,
        }
        .encode()
        .unwrap();
        assert_eq!(
            authority.resolve_stream(&token, &context).unwrap_err(),
            CursorAuthorityError::IntegrityInvalid
        );
        assert!(matches!(
            authority.resolve_stream("not-a-cursor", &context),
            Err(CursorAuthorityError::ParamInvalid(_))
        ));
    }

    #[test]
    fn authority_rejects_timestamp_tampering_for_a_known_handle() {
        let context = context("did:web:alice.example", "sha256:filter-a");
        let (token, record) =
            CursorAuthority::mint_stream(context.clone(), json!({"offset": 20}), 60_000).unwrap();
        let mut cursor = CursorAuthority::decode_stream(&token).unwrap();
        cursor.issued_at -= jiff::SignedDuration::from_secs(1);
        let tampered = cursor.encode().unwrap();
        let decoded = CursorAuthority::decode_stream(&tampered).unwrap();
        assert_eq!(
            CursorAuthority::resolve_stream(&decoded, &context, Some(&record)).unwrap_err(),
            CursorAuthorityError::IntegrityInvalid
        );
    }

    #[test]
    fn account_context_separates_same_core_at_different_stations() {
        let principal_id = DidCoreId::new("ak:did_core:web:alice.example").unwrap();
        let account_a = arkret_wire::AccountId::new(
            principal_id.clone(),
            DidCoreId::new("ak:did_core:web:station-a.example").unwrap(),
        );
        let account_b = arkret_wire::AccountId::new(
            principal_id,
            DidCoreId::new("ak:did_core:web:station-b.example").unwrap(),
        );
        let context_a = CursorBindingContext::for_account(
            &account_a,
            "ak:device:01904100-0000-7000-8000-000000000001".to_owned(),
            "sha256:filter-a",
        )
        .unwrap();
        let context_b = CursorBindingContext::for_account(
            &account_b,
            "ak:device:01904100-0000-7000-8000-000000000001".to_owned(),
            "sha256:filter-a",
        )
        .unwrap();
        assert_ne!(context_a, context_b);
        assert_eq!(
            context_a,
            CursorBindingContext::for_account(
                &account_a,
                "ak:device:01904100-0000-7000-8000-000000000001".to_owned(),
                "sha256:filter-a",
            )
            .unwrap()
        );
    }
}
