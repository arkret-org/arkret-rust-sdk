//! Complete authority DID history resolution for protocol proofs.

use arkret_models_identity::WebvhHistory;
use arkret_wire::Did;

/// Resolver failure is distinct from a cryptographically invalid history: a
/// caller may retry an unavailable authority, but must never retry through a
/// fork, revoked key or invalid signature as if it were a network problem.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("authority DID history unavailable: {message}")]
pub struct AuthorityHistoryUnavailable {
    pub message: String,
}

/// Fetches complete method-native history before offline verification.
pub trait AsyncAuthorityDidHistoryResolver {
    #[cfg(not(target_arch = "wasm32"))]
    fn resolve_complete_history_async(
        &self,
        did: &Did,
    ) -> impl std::future::Future<Output = Result<WebvhHistory, AuthorityHistoryUnavailable>> + Send;

    #[cfg(target_arch = "wasm32")]
    fn resolve_complete_history_async(
        &self,
        did: &Did,
    ) -> impl std::future::Future<Output = Result<WebvhHistory, AuthorityHistoryUnavailable>>;
}

/// Supplies the complete native log from the self-hosted Station. Implementations
/// must fail on truncated input before handing entries to an offline verifier.
pub trait AuthorityDidHistoryResolver {
    fn resolve_complete_history(
        &self,
        did: &Did,
    ) -> Result<WebvhHistory, AuthorityHistoryUnavailable>;
}
