//! Complete authority DID history resolution for protocol proofs.

use arkret_wire::Did;

/// Method-native history supplied by the resolver. This is an in-process
/// result, with no HTTP binding or public identity provider.
#[derive(Clone, Debug)]
pub struct AuthorityDidHistory {
    pub did: Did,
    pub method: arkret_models_identity::DidMethodName,
    pub native_history: Option<bool>,
    pub entries: Vec<serde_json::Value>,
    pub has_more: bool,
    pub next_cursor: Option<String>,
}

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
    ) -> impl std::future::Future<Output = Result<AuthorityDidHistory, AuthorityHistoryUnavailable>> + Send;

    #[cfg(target_arch = "wasm32")]
    fn resolve_complete_history_async(
        &self,
        did: &Did,
    ) -> impl std::future::Future<Output = Result<AuthorityDidHistory, AuthorityHistoryUnavailable>>;
}

/// Supplies a complete offline method-native history. Implementations must finish all
/// pages themselves; returning a partial page is rejected by the verifier.
pub trait AuthorityDidHistoryResolver {
    fn resolve_complete_history(
        &self,
        did: &Did,
    ) -> Result<AuthorityDidHistory, AuthorityHistoryUnavailable>;
}
