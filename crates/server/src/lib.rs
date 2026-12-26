//! Server-side protocol contract types.
//!
//! The default contracts are framework-free. Enable `salvo` for RFC 9457 rendering.

#[cfg(feature = "applet")]
pub mod applet;
pub mod cursor;
pub mod cursor_authority;
pub mod http_selector;
pub mod idempotency;
pub mod rate_limit;
pub mod registry;
pub use registry::MountedOperationRegistry;
pub mod rejection;
#[cfg(feature = "salvo")]
pub mod salvo;

#[cfg(feature = "applet")]
pub use applet::AppletHandler;
pub use arkret_wire::authorization::{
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
pub use rejection::{ProblemResponse, ProtocolRejection};
