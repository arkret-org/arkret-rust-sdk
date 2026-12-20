//! Transport-layer error and result types for the Arkret HTTP client.
//!
//! `arkret-http-client` owns the transport boundary `Error`; callers preserve
//! its structured variants instead of routing failures through a shared
//! facade.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// Original single Retry-After value, never printed by Debug or Display.
#[derive(Clone, PartialEq)]
pub struct RetryAfterHint {
    raw: reqwest::header::HeaderValue,
    delay_ms: Option<u64>,
}
impl RetryAfterHint {
    pub fn resolve(
        status: u16,
        header: Option<&Self>,
        problem: Option<&arkret_wire::problem_details::Problem>,
    ) -> crate::RetryHint {
        match header {
            Some(value) => value.delay_ms().map_or(
                crate::RetryHint::MalformedOrOverflow,
                crate::RetryHint::FloorMs,
            ),
            None => crate::RetryHint::from_problem(status, problem),
        }
    }

    pub(crate) fn from_headers(headers: &reqwest::header::HeaderMap) -> Option<Self> {
        let mut values = headers.get_all(reqwest::header::RETRY_AFTER).iter();
        let mut raw = values.next()?.clone();
        // Retain the terminal state for repeated header lines as well.
        if values.next().is_some() {
            raw.set_sensitive(true);
            return Some(Self {
                raw,
                delay_ms: None,
            });
        }
        let delay_ms = crate::retry_after_ms(headers);
        raw.set_sensitive(true);
        Some(Self { raw, delay_ms })
    }
    pub fn as_bytes(&self) -> &[u8] {
        self.raw.as_bytes()
    }
    pub fn delay_ms(&self) -> Option<u64> {
        self.delay_ms
    }
}
impl std::fmt::Debug for RetryAfterHint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RetryAfterHint([REDACTED])")
    }
}

/// Unified transport error for the Arkret v1 HTTP client.
///
/// `#[non_exhaustive]`: transport / protocol evolution adds variants in minor
/// releases; downstream `match` expressions MUST carry a `_` arm.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Preserves the full failure shared by concurrent lookups.
    #[error(transparent)]
    Shared(std::sync::Arc<Self>),
    #[error("DID transport failure: {0}")]
    DidTransport(#[source] reqwest::Error),
    /// The service returned a non-success status with a structured
    /// problem-details envelope.
    #[error("Arkret API returned {status}: {error}")]
    Api {
        status: u16,
        error: Box<arkret_wire::Problem>,
        retry_after: Option<RetryAfterHint>,
    },

    /// HEAD has no Problem body. The response status and retry hint are authoritative.
    #[error("Arkret HEAD returned {status}")]
    HeadStatus {
        status: u16,
        retry_after_ms: Option<u64>,
        retry_after: Option<RetryAfterHint>,
    },

    /// The shared five-minute automatic retry window is full.
    #[error("automatic retry budget exhausted for {operation:?}; next slot in {retry_after_ms} ms")]
    RetryBudgetExhausted {
        operation: arkret_wire::ServiceOperationId,
        retry_after_ms: u64,
    },

    /// The Station returned a rejected item inside a successful Signal batch response.
    #[error("Signal rejected: {error_code}, reason: {reason_code:?}")]
    SignalRejected {
        error_code: String,
        reason_code: Option<String>,
    },

    /// Transport-stack failure (connect / TLS / timeout / body). The concrete
    /// stack error is stringified at the boundary.
    #[error("HTTP request failed: {0}")]
    Http(String),

    /// A service URL was rejected because it is not transport-secure and the
    /// client is configured fail-closed.
    #[error("insecure service URL is not allowed by default: {0}")]
    InsecureUrl(String),

    /// Not a transport failure: the account-subscribe stream delivered a
    /// `dropped` / `resync_required` / `unauthorized` control frame
    /// (client-sync.md §2.2). Surfaced through the error channel so
    /// cursor-owning sync loops can reconcile.
    #[error("account stream interrupted: {0:?}")]
    AccountStreamInterrupt(
        arkret_models_collaboration::sync_frames::account_subscribe::AccountStreamInterrupt,
    ),

    /// Protocol-level violation detected client-side (bad frame ordering,
    /// missing cursor, response invariant breach).
    #[error("protocol error: {0}")]
    Protocol(String),

    /// A local authenticated context retired while a request was in flight.
    /// No response may be consumed; a durable write retains an unknown outcome
    /// until a fresh context reconciles the same frozen request.
    #[error("own Station session context changed")]
    OwnStationSessionChanged,

    #[error("invalid service URL: {0}")]
    Url(#[from] url::ParseError),

    #[error(transparent)]
    Wire(#[from] arkret_wire::WireError),

    #[error(transparent)]
    Canonical(#[from] arkret_canonical::CanonicalError),

    #[error(transparent)]
    Signature(#[from] arkret_signatures::Error),

    #[error(transparent)]
    Identifier(#[from] arkret_wire::IdentifierError),

    #[error("JSON conversion failed: {0}")]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    StreamTrace(
        #[from] arkret_models_collaboration::sync_frames::account_subscribe::StreamTraceError,
    ),

    /// Identity or immutable publication verification failure.
    #[error(transparent)]
    Identity(#[from] arkret_identity::IdentityError),
}

impl Error {
    pub fn retry_hint(&self) -> crate::RetryHint {
        match self {
            Self::Api {
                status,
                retry_after,
                error,
            } => RetryAfterHint::resolve(*status, retry_after.as_ref(), Some(error)),
            Self::HeadStatus {
                status,
                retry_after,
                ..
            } => RetryAfterHint::resolve(*status, retry_after.as_ref(), None),
            Self::Shared(error) => error.retry_hint(),
            _ => crate::RetryHint::Absent,
        }
    }

    pub fn retry_after_hint(&self) -> Option<&RetryAfterHint> {
        match self {
            Self::Shared(error) => error.retry_after_hint(),
            Self::Api { retry_after, .. } | Self::HeadStatus { retry_after, .. } => {
                retry_after.as_ref()
            }
            _ => None,
        }
    }
    /// The registered error code of a service problem envelope.
    ///
    /// Callers branch on [`arkret_wire::ErrorCode`] rather than comparing
    /// `detail` strings or bare HTTP statuses: a status alone cannot separate,
    /// say, an authority stream-position conflict from any other 409.
    #[must_use]
    pub fn error_code(&self) -> Option<arkret_wire::ErrorCode> {
        match self {
            Self::Api { error, .. } => error.error_code(),
            Self::SignalRejected { error_code, .. } => {
                arkret_wire::ErrorCode::from_wire(error_code)
            }
            Self::Wire(error) => error.error_code(),
            Self::Signature(error) => error.error_code(),
            Self::Identity(error) => error.error_code(),
            Self::Shared(error) => error.error_code(),
            _ => None,
        }
    }

    #[must_use]
    pub fn reason_code(&self) -> Option<arkret_wire::ReasonCode> {
        match self {
            Self::Api { error, .. } => error
                .extensions
                .get("reason_code")
                .and_then(serde_json::Value::as_str)
                .map(arkret_wire::ReasonCode::from_wire),
            Self::SignalRejected { reason_code, .. } => reason_code
                .as_deref()
                .map(arkret_wire::ReasonCode::from_wire),
            Self::Wire(error) => error.reason_code(),
            Self::Signature(error) => error.reason_code(),
            Self::Identity(error) => error.reason_code(),
            Self::Shared(error) => error.reason_code(),
            _ => None,
        }
    }
}
