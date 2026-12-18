//! Server-side protocol contract types.
//!
//! This module is intentionally framework-free. HTTP servers can use these
//! contracts without pulling a web stack into the SDK.

pub use arkret_signatures as signatures;

#[cfg(feature = "applet")]
pub mod applet;
pub mod cursor_authority;
pub mod idempotency;
pub mod rate_limit;
pub mod rejection;

#[cfg(feature = "applet")]
pub use applet::AppletHandler;
pub use arkret_signatures::authorization::{
    AuthorizationCredential, AuthorizationHeaderError, AuthorizationScheme,
    authorization_credential, parse_authorization,
};
pub use cursor_authority::{
    CursorAuthority, CursorAuthorityError, CursorBindingContext, CursorBindingRecord,
    MemoryCursorAuthority, cursor_filter_digest,
};
pub use idempotency::{
    IdempotencyClaim, IdempotencyDirection, IdempotencyIdentity, IdempotencyWindow,
    ScopedTransactionClaim, TransactionClaim, TransactionClaimGuard, TransactionIdempotencyStore,
};
pub use rate_limit::{
    FixedWindowConfig, MemoryFixedWindowRateLimiter, MemoryUniformWindowRateLimiter,
    RateLimitRejection,
};
pub use rejection::ProtocolRejection;
