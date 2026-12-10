//! Transport-layer error and result types for the Arkret HTTP client.
//!
//! `arkret-http-client` owns the transport boundary `Error`; callers preserve
//! its structured variants instead of routing failures through a shared
//! facade.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// A short-lived, signed download location returned by the Blob service.
pub struct BlobDownloadLocation(pub(crate) url::Url);

impl BlobDownloadLocation {
    pub fn as_url(&self) -> &url::Url {
        &self.0
    }
}

impl std::fmt::Debug for BlobDownloadLocation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BlobDownloadLocation([redacted])")
    }
}

/// Unified transport error for the Arkret v1 HTTP client.
///
/// `#[non_exhaustive]`: transport / protocol evolution adds variants in minor
/// releases; downstream `match` expressions MUST carry a `_` arm.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The service returned a non-success status with a structured
    /// problem-details envelope.
    #[error("Arkret API returned {status}: {error}")]
    Api {
        status: u16,
        error: Box<arkret_wire::Problem>,
    },

    /// HEAD has no Problem body. The response status and retry hint are authoritative.
    #[error("Arkret HEAD returned {status}")]
    HeadStatus {
        status: u16,
        retry_after_ms: Option<u64>,
    },

    /// A Blob GET returned a download location that the transport did not follow.
    /// Follow only with a separate unauthenticated request and verify the Blob digest.
    #[error("Arkret Blob download redirected with HTTP {status}")]
    BlobRedirect {
        status: u16,
        location: BlobDownloadLocation,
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
            _ => None,
        }
    }
}
