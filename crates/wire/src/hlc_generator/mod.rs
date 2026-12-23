//! Clock- and entropy-backed Arkret v1 protocol value generators.
//!
//! Home of the protocol values whose *construction* needs a wall clock or
//! an OS RNG while their *wire form* stays a plain validated string:
//!
//! - [`HlcGenerator`] — the monotonic Hybrid Logical Clock generator with Realm-scoped pseudonymous
//!   node ids. The stateless HLC value helpers (parse/compare/validate, including future-drift
//!   tiers) live next to the validated `Hlc` newtype in `arkret_identifiers::hlc`.

pub mod generator;

pub use generator::{HlcClockGuard, HlcGenerator, HlcScope};

/// Result alias for this crate's fallible generator operations.
pub type Result<T> = std::result::Result<T, HlcError>;

/// Errors surfaced by the HLC generator .
#[derive(Debug, thiserror::Error)]
pub enum HlcError {
    /// Spec-level violation carrying the wire reason-code message verbatim
    /// (e.g. `hlc_logical_overflow: ...`, `cursor has expired`).
    #[error("{0}")]
    Protocol(String),

    #[error(transparent)]
    Identifier(#[from] arkret_identifiers::IdentifierError),

    #[error(transparent)]
    Canonical(#[from] arkret_canonical::CanonicalError),
}
