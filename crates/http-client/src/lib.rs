//! HTTP transport bindings for Arkret v1 service endpoints.
//!
//! # TLS backend and PQ-hybrid requirement
//!
//! This crate is TLS-neutral by default: no TLS backend is compiled in, and
//! the deploying service picks its own (`reqwest/rustls-tls` or the
//! `tls-rustls` passthrough feature here / on the umbrella `arkret` crate).
//!
//! **PQ-hybrid TLS is a protocol MUST**: `arkret`
//! `transport-bindings` §5 (2026-06-13 ruling) requires post-quantum hybrid
//! key exchange (X25519MLKEM768) for **all** profiles, fail-closed — a
//! deployment MUST NOT fall back to classical-only key exchange. When using
//! rustls, configure a crypto provider whose `kx_groups` includes
//! `X25519MLKEM768` and excludes classical-only groups, e.g. via
//! `rustls::crypto::aws_lc_rs` (which ships X25519MLKEM768) and a
//! `ClientConfig` built with `with_kx_groups(&[&X25519MLKEM768])`. reqwest's
//! `use_preconfigured_tls` accepts such a `ClientConfig`. A connection-time
//! negotiated-group assertion is not provided by this crate (reqwest does
//! not expose the negotiated kx group); enforce the MUST at configuration
//! time as described.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use reqwest::Method;
#[cfg(any(not(target_arch = "wasm32"), test))]
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, RETRY_AFTER};
use url::Url;

pub mod account_subscribe;
mod builder;
mod client_internals;
mod endpoints;
mod error;
mod key_backup_client;
pub mod mimi_directory;
mod mls_join_delegation;
pub use mls_join_delegation::submit_reserved_membership;
pub mod own_station_device_results;
pub mod own_station_results;
mod request;
mod retry_budget;
mod service_method_resolution;
pub mod station_connection;
mod subscribe_body;
// Production reqwest + Tokio DID resolver. Leans on a live Tokio runtime,
// blocking off-thread scheduling, and reqwest's native transport, none of
// which exist on the wasm32 fetch backend — native-only.
#[cfg(not(target_arch = "wasm32"))]
pub mod http_did_resolver;
#[cfg(not(target_arch = "wasm32"))]
pub mod service_resolution_fetcher;
#[cfg(not(target_arch = "wasm32"))]
mod tls_roots;

pub use account_subscribe::AccountSubscribeFolder;
pub use builder::ClientBuilder;
#[cfg(not(target_arch = "wasm32"))]
pub use builder::RedirectPolicy;
// Re-exported at crate root so the in-crate test module (which references
// these via bare names through `use super::*`) and sibling endpoint modules
// can reach the internal helpers. `pub(crate)` keeps them out of the public
// API.
pub(crate) use client_internals::reject_path_segment;
#[cfg(test)]
pub(crate) use client_internals::validate_request_builder;
pub use endpoints::{
    AccountSubscribeFrameStream, BlobDownloadOptions, BlobDownloadResponse,
    BlobResumableUploadOptions, COMMITTED_EVENT_SUBSCRIBE_MAX_SELECTOR_ITEMS,
    CommittedEventSubscribeFrameStream, CommittedEventSubscribeOptions, RESUMABLE_UPLOAD_FEATURE,
    RESUMABLE_UPLOAD_THRESHOLD_BYTES, STREAM_SCAN_MAX_LIMIT, SessionGrantRevokeAttempt,
    SignalSendTransportObservation, SignalSubscribeFrameStream, blob_resumable_upload_base_url,
};
pub use error::{Error, Result, RetryAfterHint};
pub use key_backup_client::{KeyBackupClient, verify_sidecar_deposit};
#[cfg(not(target_arch = "wasm32"))]
pub use service_resolution_fetcher::{MaterializedServiceResolution, ServiceResolutionFetcher};
#[cfg(all(not(target_arch = "wasm32"), feature = "tls-rustls"))]
pub use tls_roots::{
    pq_hybrid_crypto_provider, pq_hybrid_rustls_client_config,
    pq_hybrid_rustls_client_config_with_roots,
};

pub const SERVICE_RESOLUTION_FETCH_MAX_BYTES: usize = 1024 * 1024;
pub const SERVICE_DESCRIBE_FETCH_MAX_BYTES: usize = 1024 * 1024;
pub const SERVICE_RESOLUTION_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

pub const HEADER_REQUEST_ID: &str = "X-Arkret-Request-Id";
pub const HEADER_WAIT_FOR: &str = "X-Arkret-Wait-For";
pub const HEADER_IDEMPOTENCY_KEY: &str = "Idempotency-Key";
pub const HEADER_SOURCE_SERVICE_ID: &str = "Source-Service-ID";
pub const HEADER_DESTINATION_SERVICE_ID: &str = "Destination-Service-ID";

/// Default total request timeout applied per request when
/// [`ClientBuilder::timeout`] is not called. reqwest itself defaults to
/// *no* timeout, which would let a hung server (SYN black hole,
/// never-ending body) suspend the caller forever; this crate is the
/// shared transport for all Arkret services, so the default must be
/// bounded. The long-lived NDJSON subscribe streams
/// (`account_subscribe_frames`, `committed_event_subscribe_frames`) are exempt — they
/// stay open by design. Override with [`ClientBuilder::timeout`] (an
/// explicit value applies client-wide, including streams).
/// Native-only — the browser owns timeouts on wasm32.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default connection-establishment (TCP + TLS) timeout applied when
/// [`ClientBuilder::connect_timeout`] is not called. Bounds the connect
/// phase for every request including subscribe streams. See
/// [`DEFAULT_REQUEST_TIMEOUT`] for rationale.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum bytes a single NDJSON subscribe frame (one line) may occupy
/// before [`Client::account_subscribe_batch`] aborts. Bounds memory while
/// waiting for the first newline on a hostile / misbehaving stream.
pub(crate) const MAX_SUBSCRIBE_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub enum Auth {
    Bearer(String),
    DeviceProof(String),
    ServiceSignature(String),
    Dpop(DpopAuth),
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer(_) => f.debug_tuple("Bearer").field(&"<redacted>").finish(),
            Self::DeviceProof(_) => f.debug_tuple("DeviceProof").field(&"<redacted>").finish(),
            Self::ServiceSignature(_) => f
                .debug_tuple("ServiceSignature")
                .field(&"<redacted>")
                .finish(),
            Self::Dpop(auth) => f.debug_tuple("Dpop").field(auth).finish(),
        }
    }
}

pub use arkret_signatures::DpopProofRequest;

type DpopProofCallback = dyn Fn(DpopProofRequest) -> Result<String> + Send + Sync + 'static;

#[derive(Clone)]
pub struct DpopAuth {
    access_token: Option<String>,
    proof: Arc<DpopProofCallback>,
}

impl std::fmt::Debug for DpopAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopAuth")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl DpopAuth {
    pub fn proof_only(
        proof: impl Fn(DpopProofRequest) -> Result<String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            access_token: None,
            proof: Arc::new(proof),
        }
    }

    /// Present a DPoP-bound credential using the RFC 9449
    /// `Authorization: DPoP <token>` scheme.
    pub fn with_dpop_token(
        dpop_token: impl Into<String>,
        proof: impl Fn(DpopProofRequest) -> Result<String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            access_token: Some(dpop_token.into()),
            proof: Arc::new(proof),
        }
    }

    #[must_use]
    pub fn access_token(&self) -> Option<&str> {
        self.access_token.as_deref()
    }

    /// Mint a fresh proof for a host-managed HTTP transport using this grant.
    pub fn proof_for(&self, method: &Method, url: &Url) -> Result<String> {
        let mut request =
            DpopProofRequest::new(method.as_str().to_ascii_uppercase(), dpop_htu(url));
        if let Some(access_token) = &self.access_token {
            request = request.access_token(access_token.clone());
        }
        (self.proof)(request)
    }
}

/// Optional RFC 9421 HTTP message signer for typed client requests.
///
/// The signer is applied immediately before a request is executed so retry
/// attempts get fresh `created` / `expires` values. It is intentionally
/// separate from [`Auth`]: account-client calls may present both a DPoP session
/// grant and an HTTP message signature, while service-to-service calls such as
/// public Push Gateway handoff must use this signer without forwarding the
/// account authorization.
#[derive(Clone)]
pub struct HttpMessageSigner {
    key_id: String,
    signing_key: Arc<SigningKey>,
    validity: Duration,
}

impl std::fmt::Debug for HttpMessageSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpMessageSigner")
            .field("key_id", &self.key_id)
            .field("validity", &self.validity)
            .finish_non_exhaustive()
    }
}

impl HttpMessageSigner {
    pub fn new(key_id: impl Into<String>, signing_key: SigningKey) -> Self {
        Self {
            key_id: key_id.into(),
            signing_key: Arc::new(signing_key),
            validity: Duration::from_secs(120),
        }
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub(crate) fn validity_seconds(&self) -> i64 {
        i64::try_from(self.validity.as_secs()).unwrap_or(i64::MAX)
    }
}

fn dpop_htu(url: &Url) -> String {
    let mut htu = url.clone();
    htu.set_query(None);
    htu.set_fragment(None);
    htu.to_string()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientRequestOptions {
    pub request_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub wait_for: Option<String>,
}

impl ClientRequestOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    pub fn idempotency_key(mut self, idempotency_key: impl Into<String>) -> Self {
        self.idempotency_key = Some(idempotency_key.into());
        self
    }

    pub fn wait_for(mut self, wait_for: impl Into<String>) -> Self {
        self.wait_for = Some(wait_for.into());
        self
    }
}

/// Status / transport retry policy applied by [`Client`]'s native `execute`
/// path.
///
/// # wasm32 behavior
///
/// Retry is **not implemented on wasm32**: the browser fetch backend has no
/// in-crate sleep primitive and no connect-error discrimination, so
/// `execute()` collapses to a single send there and this configuration is
/// ignored. Callers that need retry on wasm must layer it above the client
/// (e.g. via `wasm-bindgen-futures`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryConfig {
    pub max_retries: usize,
    pub retry_statuses: Vec<u16>,
    pub retry_network_errors: bool,
    pub base_delay: Duration,
    pub max_delay: Duration,
    /// Apply 0–20% additive random jitter to computed backoff delays
    /// (api-conventions.md §9 default backoff) before taking the maximum with
    /// a server-directed retry hint.
    pub jitter: bool,
}

impl RetryConfig {
    pub fn disabled() -> Self {
        Self {
            max_retries: 0,
            retry_statuses: standard_retry_statuses(),
            retry_network_errors: true,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            jitter: false,
        }
    }

    /// Spec-default backoff (api-conventions.md §9): first retry ≥ 1000 ms,
    /// factor 2, capped at 60 000 ms, 0–20% jitter, and at most
    /// five retries per invocation (`max_retries` is clamped).
    /// Native automatic retries also share a process-wide sliding window per
    /// actor, destination service DID and registered operation. See
    /// [`ClientBuilder::retry_identity`].
    pub fn standard(max_retries: usize) -> Self {
        Self {
            max_retries: max_retries.min(arkret_retry::SPEC_MAX_RETRIES as usize),
            retry_statuses: standard_retry_statuses(),
            retry_network_errors: true,
            base_delay: arkret_retry::SPEC_INITIAL_DELAY,
            max_delay: arkret_retry::SPEC_MAX_DELAY,
            jitter: true,
        }
    }

    pub fn with_jitter(mut self, jitter: bool) -> Self {
        self.jitter = jitter;
        self
    }

    #[cfg(any(not(target_arch = "wasm32"), test))]
    pub(crate) fn should_retry_status(&self, status: StatusCode) -> bool {
        self.retry_statuses.contains(&status.as_u16())
    }

    #[cfg(any(not(target_arch = "wasm32"), test))]
    pub(crate) fn retry_delay(&self, attempt: usize) -> Duration {
        self.retry_delay_with_seed(attempt, None, self.jitter_seed())
    }

    /// Next retry delay, honoring a server `Retry-After`.
    ///
    /// The local exponential delay (including its additive jitter) and the
    /// server hint are independent lower bounds. The effective delay is their
    /// maximum, so a short or elapsed hint never accelerates the local ladder
    /// and a long hint is never truncated by `max_delay`.
    #[cfg(any(not(target_arch = "wasm32"), test))]
    pub(crate) fn retry_delay_from_headers(
        &self,
        headers: &HeaderMap,
        attempt: usize,
    ) -> Option<Duration> {
        let hint = if headers.contains_key(RETRY_AFTER) {
            Some(Duration::from_millis(retry_after_ms(headers)?))
        } else {
            None
        };
        Some(self.retry_delay_with_seed(attempt, hint, self.jitter_seed()))
    }

    fn delay_for_failure(&self, attempt: usize, failure: &Error) -> Duration {
        let hint = match failure {
            Error::Api { error, .. } => error.retry_after_ms(),
            Error::HeadStatus { retry_after_ms, .. } => *retry_after_ms,
            _ => None,
        };
        self.retry_delay_with_seed(attempt, hint.map(Duration::from_millis), self.jitter_seed())
    }

    fn jitter_seed(&self) -> Option<u64> {
        if !self.jitter {
            return None;
        }
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes)
            .ok()
            .map(|()| u64::from_le_bytes(bytes))
    }

    fn retry_delay_with_seed(
        &self,
        attempt: usize,
        hint: Option<Duration>,
        seed: Option<u64>,
    ) -> Duration {
        let ceiling = if self.max_delay.is_zero() {
            Duration::MAX
        } else {
            self.max_delay
        };
        let policy = arkret_retry::RetryPolicy::exponential(self.base_delay.min(ceiling), ceiling);
        let mut jitter = seed
            .filter(|_| self.jitter)
            .map(arkret_retry::Jitter::from_seed);
        let retry = u32::try_from(attempt.saturating_sub(1)).unwrap_or(u32::MAX);
        policy.delay_with_hint(retry, jitter.as_mut(), hint)
    }
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self::disabled()
    }
}

#[derive(Clone, Debug)]
pub struct Client {
    pub(crate) base_url: Url,
    pub(crate) http: reqwest::Client,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) direct_blob_http: Option<reqwest::Client>,
    pub(crate) auth: Option<Auth>,
    pub(crate) own_station_context: Option<Arc<own_station_results::OwnStationContext>>,
    pub(crate) http_message_signer: Option<HttpMessageSigner>,
    pub(crate) service_signature_identity: Option<(arkret_wire::DidCoreId, arkret_wire::DidCoreId)>,
    pub(crate) mimi_provider_identity:
        Option<(arkret_wire::MimiUri, Option<arkret_wire::MimiRoomUri>)>,
    pub(crate) managed_device_signature_identity: Option<(
        arkret_models_applet::AppletManagedDeviceMetadata,
        arkret_wire::DidCoreId,
    )>,
    pub(crate) realm_actor_control_signature_identity: Option<(
        arkret_models_applet::RealmActorControlHttpMetadata,
        arkret_wire::DidCoreId,
    )>,
    pub(crate) allow_insecure_localhost: bool,
    pub(crate) loopback_method_scope: Option<service_method_resolution::LoopbackMethodScope>,
    pub(crate) retry: RetryConfig,
    pub(crate) retry_identity: Option<(arkret_wire::ActorId, arkret_wire::DidCoreId)>,
    pub(crate) user_agent: Option<String>,
    /// Per-request total timeout applied by [`Client::request`] when the
    /// builder did not set an explicit client-wide timeout and did not
    /// inject a pre-built `reqwest::Client`. `None` means the transport
    /// configuration is caller-owned. Subscribe streams skip this.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) default_timeout: Option<Duration>,
}

/// Parse the `Retry-After` header into milliseconds. Both RFC 9110 forms
/// are supported: delta-seconds and HTTP-date (IMF-fixdate). The HTTP-date
/// form is converted to a relative delay against the current wall clock as
/// a pure timestamp difference (no local-timezone lookup, wasm-safe); a
/// date in the past yields `Some(0)`. Used by
/// [`RetryConfig::retry_delay_from_headers`] and the error-envelope
/// hydration in `client_internals`.
pub(crate) fn retry_after_ms(headers: &HeaderMap) -> Option<u64> {
    let mut values = headers.get_all(RETRY_AFTER).iter();
    let value = values.next()?.to_str().ok()?.trim_matches([' ', '\t']);
    if values.next().is_some() || value.is_empty() {
        return None;
    }
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse::<u64>().ok()?.checked_mul(1000);
    }
    let target = jiff::fmt::rfc2822::DateTimeParser::new()
        .parse_timestamp(value)
        .ok()?;
    // The mail parser also accepts numeric offsets and comments. Only the
    // canonical HTTP form is an unambiguous server floor here.
    if jiff::fmt::rfc2822::DateTimePrinter::new()
        .timestamp_to_rfc9110_string(&target)
        .ok()?
        != value
    {
        return None;
    }
    let delta = arkret_canonical::Timestamp::from_jiff(target)
        .duration_since(arkret_canonical::Timestamp::now());
    u64::try_from(
        u128::try_from(delta.as_nanos().max(0))
            .ok()?
            .div_ceil(1_000_000),
    )
    .ok()
}

fn standard_retry_statuses() -> Vec<u16> {
    vec![408, 429, 500, 502, 503, 504]
}

#[cfg(test)]
mod tests;
