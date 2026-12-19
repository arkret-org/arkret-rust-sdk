use arkret_models_collaboration::sync_frames::account_subscribe::AccountStreamInterrupt;
use arkret_wire::{ErrorCode, Problem, ReasonCode};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// Error boundary for the umbrella `arkret` SDK.
///
/// Domain crates expose their own owner errors. This aggregate exists only at
/// the top-level SDK boundary for applications that opt into the umbrella.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid Arkret identifier: {0}")]
    InvalidId(String),

    #[error("conflicting bytes for idempotent object {0}")]
    IdempotencyConflict(String),

    #[error("canonical JSON does not allow floating point or ambiguous numbers")]
    NonCanonicalNumber,

    #[error("canonical JSON integer is outside the JSON safe-integer range")]
    NumberOutOfSafeRange,

    #[error("canonical JSON object contains duplicate key {0:?}")]
    DuplicateObjectKey(String),

    #[error("canonical JSON contains a forbidden U+FEFF / UTF-8 BOM: {0}")]
    NonCanonicalString(String),

    #[error("canonical JSON serialization failed: {0}")]
    CanonicalJson(#[from] serde_json::Error),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[cfg(feature = "client")]
    #[error("invalid service URL: {0}")]
    Url(#[from] url::ParseError),

    #[cfg(feature = "client")]
    #[error("insecure service URL is not allowed by default: {0}")]
    InsecureUrl(String),

    #[cfg(feature = "client")]
    #[error("HTTP request failed: {0}")]
    Http(String),

    #[cfg(feature = "mls")]
    #[error("MLS operation failed: {0}")]
    Mls(String),

    #[error("Arkret API returned {status}: {error}")]
    Api {
        status: u16,
        error: Box<Problem>,
        #[cfg(feature = "client")]
        retry_after: Option<arkret_http_client::RetryAfterHint>,
    },

    #[error("account stream interrupted: {0:?}")]
    AccountStreamInterrupt(AccountStreamInterrupt),

    #[error("key-store error: {0}")]
    KeyStore(#[source] arkret_keystore::KeyStoreError),

    #[error("protocol error: {0}")]
    Protocol(String),
}

impl Error {
    #[cfg(feature = "client")]
    pub fn retry_hint(&self) -> arkret_http_client::RetryHint {
        match self {
            Self::Api {
                status,
                error,
                retry_after,
            } => arkret_http_client::RetryAfterHint::resolve(
                *status,
                retry_after.as_ref(),
                Some(error),
            ),
            _ => arkret_http_client::RetryHint::Absent,
        }
    }

    #[cfg(feature = "client")]
    pub fn retry_after_hint(&self) -> Option<&arkret_http_client::RetryAfterHint> {
        match self {
            Self::Api { retry_after, .. } => retry_after.as_ref(),
            _ => None,
        }
    }

    pub fn is_invalid_cursor(&self) -> bool {
        let Self::Api { error, .. } = self else {
            return false;
        };

        if matches!(
            error.error_code(),
            Some(
                ErrorCode::CursorExpired
                    | ErrorCode::CursorIntegrityInvalid
                    | ErrorCode::CursorInvalid
            )
        ) {
            return true;
        }
        if error.error_code() != Some(ErrorCode::ParamInvalid) {
            return false;
        }
        error
            .extensions
            .get("reason_code")
            .and_then(serde_json::Value::as_str)
            .map(ReasonCode::from_wire)
            .is_some_and(|reason| {
                matches!(
                    reason,
                    ReasonCode::CursorExpired
                        | ReasonCode::CursorIntegrityInvalid
                        | ReasonCode::InvalidCursor
                )
            })
    }
}

impl From<arkret_keystore::KeyStoreError> for Error {
    fn from(error: arkret_keystore::KeyStoreError) -> Self {
        Self::KeyStore(error)
    }
}

impl From<arkret_identifiers::IdentifierError> for Error {
    fn from(error: arkret_identifiers::IdentifierError) -> Self {
        match error {
            arkret_identifiers::IdentifierError::InvalidId(value) => Self::InvalidId(value),
            arkret_identifiers::IdentifierError::Random(error) => Self::Crypto(error),
            arkret_identifiers::IdentifierError::Protocol(message) => Self::Protocol(message),
        }
    }
}

impl From<arkret_wire::hlc_generator::HlcError> for Error {
    fn from(error: arkret_wire::hlc_generator::HlcError) -> Self {
        match error {
            arkret_wire::hlc_generator::HlcError::Protocol(message) => Self::Protocol(message),
            arkret_wire::hlc_generator::HlcError::Identifier(error) => error.into(),
            arkret_wire::hlc_generator::HlcError::Canonical(error) => error.into(),
        }
    }
}

impl From<arkret_event_draft::EventDraftError> for Error {
    fn from(error: arkret_event_draft::EventDraftError) -> Self {
        match error {
            arkret_event_draft::EventDraftError::Protocol(message) => Self::Protocol(message),
            arkret_event_draft::EventDraftError::Wire(error) => error.into(),
            arkret_event_draft::EventDraftError::Canonical(error) => error.into(),
            arkret_event_draft::EventDraftError::Identifier(error) => error.into(),
            arkret_event_draft::EventDraftError::Json(error) => Self::CanonicalJson(error),
        }
    }
}

impl From<arkret_canonical::CanonicalError> for Error {
    fn from(error: arkret_canonical::CanonicalError) -> Self {
        match error {
            arkret_canonical::CanonicalError::NonCanonicalNumber => Self::NonCanonicalNumber,
            arkret_canonical::CanonicalError::NumberOutOfSafeRange => Self::NumberOutOfSafeRange,
            arkret_canonical::CanonicalError::DuplicateObjectKey(key) => {
                Self::DuplicateObjectKey(key)
            }
            arkret_canonical::CanonicalError::NonCanonicalString(message) => {
                Self::NonCanonicalString(message)
            }
            arkret_canonical::CanonicalError::CanonicalJson(error) => Self::CanonicalJson(error),
            arkret_canonical::CanonicalError::Protocol(message) => Self::Protocol(message),
            _ => Self::Protocol(error.to_string()),
        }
    }
}

impl From<arkret_wire::WireError> for Error {
    fn from(error: arkret_wire::WireError) -> Self {
        match error {
            arkret_wire::WireError::Protocol(message) => Self::Protocol(message),
            arkret_wire::WireError::Canonical(error) => error.into(),
            arkret_wire::WireError::Identifier(error) => error.into(),
            arkret_wire::WireError::Json(error) => Self::CanonicalJson(error),
            _ => Self::Protocol(error.to_string()),
        }
    }
}

impl From<arkret_signatures::Error> for Error {
    fn from(error: arkret_signatures::Error) -> Self {
        match error {
            arkret_signatures::Error::Protocol(message) => Self::Protocol(message),
            arkret_signatures::Error::Crypto(message) => Self::Crypto(message),
            arkret_signatures::Error::Wire(error) => error.into(),
            arkret_signatures::Error::Canonical(error) => error.into(),
            arkret_signatures::Error::Identifier(error) => error.into(),
            arkret_signatures::Error::Json(error) => Self::CanonicalJson(error),
            _ => Self::Protocol(error.to_string()),
        }
    }
}

impl From<arkret_crypto::Error> for Error {
    fn from(error: arkret_crypto::Error) -> Self {
        match error {
            arkret_crypto::Error::Protocol(message) => Self::Protocol(message),
            arkret_crypto::Error::Crypto(message) => Self::Crypto(message),
            arkret_crypto::Error::Signature(error) => error.into(),
            arkret_crypto::Error::Wire(error) => error.into(),
            arkret_crypto::Error::Canonical(error) => error.into(),
            arkret_crypto::Error::Identifier(error) => error.into(),
            arkret_crypto::Error::Json(error) => Self::CanonicalJson(error),
            _ => Self::Protocol(error.to_string()),
        }
    }
}

impl From<arkret_crypto::CryptoError> for Error {
    fn from(error: arkret_crypto::CryptoError) -> Self {
        Self::Protocol(error.to_string())
    }
}

impl From<arkret_crypto::KeyBackupError> for Error {
    fn from(error: arkret_crypto::KeyBackupError) -> Self {
        Self::Protocol(error.to_string())
    }
}

#[cfg(feature = "mls")]
impl From<arkret_mls::MlsError> for Error {
    fn from(error: arkret_mls::MlsError) -> Self {
        match error {
            arkret_mls::MlsError::Protocol(message) => Self::Protocol(message),
            arkret_mls::MlsError::Crypto(message) => Self::Crypto(message),
            arkret_mls::MlsError::Mls(message) => Self::Mls(message),
            arkret_mls::MlsError::Wire(error) => error.into(),
            arkret_mls::MlsError::Canonical(error) => error.into(),
            arkret_mls::MlsError::Identifier(error) => error.into(),
            arkret_mls::MlsError::Json(error) => Self::CanonicalJson(error),
            _ => Self::Protocol(error.to_string()),
        }
    }
}

impl From<arkret_identity::IdentityError> for Error {
    fn from(error: arkret_identity::IdentityError) -> Self {
        match error {
            arkret_identity::IdentityError::Protocol(message) => Self::Protocol(message),
            arkret_identity::IdentityError::Crypto(message) => Self::Crypto(message),
            arkret_identity::IdentityError::Wire(error) => error.into(),
            arkret_identity::IdentityError::Canonical(error) => error.into(),
            arkret_identity::IdentityError::Identifier(error) => error.into(),
            arkret_identity::IdentityError::Signature(error) => error.into(),
            arkret_identity::IdentityError::Json(error) => Self::CanonicalJson(error),
            _ => Self::Protocol(error.to_string()),
        }
    }
}

impl From<arkret_schema::SchemaError> for Error {
    fn from(error: arkret_schema::SchemaError) -> Self {
        match error {
            arkret_schema::SchemaError::Protocol(message) => Self::Protocol(message),
            _ => Self::Protocol(error.to_string()),
        }
    }
}

#[cfg(feature = "client")]
impl From<arkret_http_client::Error> for Error {
    fn from(error: arkret_http_client::Error) -> Self {
        match error {
            arkret_http_client::Error::Api {
                status,
                error,
                retry_after,
            } => Self::Api {
                status,
                error,
                retry_after,
            },
            arkret_http_client::Error::Http(message) => Self::Http(message),
            arkret_http_client::Error::InsecureUrl(message) => Self::InsecureUrl(message),
            arkret_http_client::Error::AccountStreamInterrupt(interrupt) => {
                Self::AccountStreamInterrupt(interrupt)
            }
            arkret_http_client::Error::Protocol(message) => Self::Protocol(message),
            arkret_http_client::Error::Url(source) => Self::Url(source),
            arkret_http_client::Error::Wire(source) => source.into(),
            arkret_http_client::Error::Canonical(source) => source.into(),
            arkret_http_client::Error::Signature(source) => source.into(),
            arkret_http_client::Error::Identifier(source) => source.into(),
            arkret_http_client::Error::Json(source) => source.into(),
            #[cfg(not(target_arch = "wasm32"))]
            arkret_http_client::Error::Identity(source) => source.into(),
            _ => Self::Protocol(error.to_string()),
        }
    }
}
