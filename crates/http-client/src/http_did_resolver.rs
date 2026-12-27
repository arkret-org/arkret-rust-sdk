//! Production reqwest-based [`AsyncDidResolver`] for `did:web` and `did:webvh`.
//!
//! HTTP fetch + caching layer on top of [`arkret_identity`]'s offline
//! helpers. Per `identity/identity-handles.md` §4 the resolver:
//!
//! - fetches `https://<host>/.well-known/did.json` for `did:web`,
//! - fetches `did.json`, `did.jsonl`, and, when declared, the separate `did-witness.json` for
//!   `did:webvh`, then validates the SCID, chain, controller proofs, and method-native witness
//!   threshold,
//! - caches results behind a configurable TTL (default 7d),
//! - applies the [`ResolverPolicy`] allow-list,
//! - bounds responses by [`DID_WEB_MAX_DOCUMENT_BYTES`] and rejects non-JSON content types.
//!
//! Concurrent callers await one fetch per DID and share the typed result.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arkret_canonical::Timestamp;
use arkret_egress_policy::OutboundPolicy;
use arkret_egress_reqwest::EgressGuard;
use arkret_identity::{
    AsyncDidResolver, DID_WEB_MAX_DOCUMENT_BYTES, DidResolver, DidWebDocumentHttpResponse,
    DidWebResolver, DidWebvhDocumentHttpResponse, DidWebvhLogHttpResponse, DidWebvhResolver,
    ResolvedDid, ResolverPolicy, W3cDidDocument,
};
use arkret_wire::Did;
use reqwest::Client as HttpClient;
use tokio::sync::OnceCell;

use crate::{Error, Result};

/// Default TTL applied to cached documents when the policy does not
/// override it.
pub const DEFAULT_HTTP_DID_RESOLVER_TTL_SECS: i64 = 60 * 60 * 24 * 7;

/// Default request timeout (2s) per spec recommendation.
pub const DEFAULT_HTTP_DID_RESOLVER_TIMEOUT_MS: u64 = 2_000;

/// Default maximum number of verified DID documents retained in memory.
pub const DEFAULT_HTTP_DID_RESOLVER_MAX_ENTRIES: usize = 1_024;

/// Cached entry in the HTTP DID resolver.
#[derive(Clone, Debug)]
struct CacheEntry {
    resolved: ResolvedDid,
    fetched_at: Timestamp,
    last_accessed_at: Timestamp,
}

type InflightResolution<T> = Arc<OnceCell<std::result::Result<T, Arc<Error>>>>;

/// Last externally visible resolver health signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpDidResolverHealthSignal {
    Healthy,
    DegradedHostingUnreachable,
    Untrusted,
}

/// Deduplicates concurrent fetches of the same key: the first caller runs
/// the fetch, every concurrent caller awaits the same [`OnceCell`] and
/// shares the result; the marker is removed once settled so later callers
/// start a fresh fetch (this is fetch-level dedup, not a cache).
///
/// All waiters retain the original error and its cause.
struct SingleFlight<T> {
    inflight: Mutex<BTreeMap<Did, InflightResolution<T>>>,
}

struct FlightGuard<'a, T> {
    owner: &'a SingleFlight<T>,
    key: &'a Did,
    cell: InflightResolution<T>,
}

impl<T> Drop for FlightGuard<'_, T> {
    fn drop(&mut self) {
        let mut inflight = self
            .owner
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Retain an unsettled cell while another caller can take over.
        if (self.cell.get().is_some() || Arc::strong_count(&self.cell) == 2)
            && inflight
                .get(self.key)
                .is_some_and(|c| Arc::ptr_eq(c, &self.cell))
        {
            inflight.remove(self.key);
        }
    }
}

impl<T: Clone> SingleFlight<T> {
    fn new() -> Self {
        Self {
            inflight: Mutex::new(BTreeMap::new()),
        }
    }

    async fn run<F, Fut>(&self, key: &Did, fetch: F) -> Result<T>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let cell = {
            let mut inflight = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inflight
                .entry(key.clone())
                .or_insert_with(|| Arc::new(OnceCell::new()))
                .clone()
        };
        // `get_or_init` runs at most one initializer at a time; if the
        // leading caller is cancelled mid-fetch, the next waiter's closure
        // takes over (tokio OnceCell semantics), so a cancelled leader never
        // wedges the flight.
        let flight = FlightGuard {
            owner: self,
            key,
            cell,
        };
        let outcome = flight
            .cell
            .get_or_init(|| async { fetch().await.map_err(Arc::new) })
            .await
            .clone();
        outcome.map_err(Error::Shared)
    }
}

/// Reqwest-backed DID resolver covering `did:web` and `did:webvh`.
///
/// Every fetch goes through the shared egress lock: the target URL is judged
/// before DNS, every resolved address is judged, and the validated answer set
/// is pinned into the per-target client so DNS cannot rebind between the
/// check and the connect. There is deliberately no way to build this resolver
/// without an [`OutboundPolicy`].
pub struct HttpDidResolver {
    egress_policy: OutboundPolicy,
    policy: ResolverPolicy,
    cache: Mutex<BTreeMap<Did, CacheEntry>>,
    max_cache_entries: usize,
    health_signal: Mutex<HttpDidResolverHealthSignal>,
    single_flight: SingleFlight<ResolvedDid>,
}

impl std::fmt::Debug for HttpDidResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpDidResolver")
            .field("policy", &self.policy)
            .field(
                "cached_dids",
                &self
                    .cache
                    .lock()
                    .map(|cache| cache.len())
                    .unwrap_or_default(),
            )
            .finish()
    }
}

impl HttpDidResolver {
    /// Build a resolver with default `reqwest` transport and policy.
    pub fn new() -> Result<Self> {
        Self::with_policy(ResolverPolicy::default())
    }

    /// Build a resolver with the supplied [`ResolverPolicy`].
    pub fn with_policy(policy: ResolverPolicy) -> Result<Self> {
        Self::with_policy_and_egress(policy, OutboundPolicy::public_https())
    }

    /// Build a resolver with the supplied resolution and outbound-target
    /// policies. Each request validates the URL before DNS resolution,
    /// validates every resolved address, pins the validated candidates into
    /// the connector, and rejects redirects.
    pub fn with_policy_and_egress(
        policy: ResolverPolicy,
        egress_policy: OutboundPolicy,
    ) -> Result<Self> {
        Self::build(policy, DEFAULT_HTTP_DID_RESOLVER_MAX_ENTRIES, egress_policy)
    }

    fn build(
        policy: ResolverPolicy,
        max_cache_entries: usize,
        egress_policy: OutboundPolicy,
    ) -> Result<Self> {
        if max_cache_entries == 0 {
            return Err(Error::Protocol(
                "HttpDidResolver cache limit must be greater than zero".to_owned(),
            ));
        }
        Ok(Self {
            egress_policy,
            policy,
            cache: Mutex::new(BTreeMap::new()),
            max_cache_entries,
            health_signal: Mutex::new(HttpDidResolverHealthSignal::Healthy),
            single_flight: SingleFlight::new(),
        })
    }

    async fn client_for_url(&self, url: &str) -> Result<HttpClient> {
        let target = EgressGuard::new(self.egress_policy)
            .lock_str_async(url, "did fetch")
            .await
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let builder = HttpClient::builder()
            .timeout(Duration::from_millis(DEFAULT_HTTP_DID_RESOLVER_TIMEOUT_MS))
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            // The validated IP lock must determine the actual connection;
            // ambient proxies could otherwise resolve a different target.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        let builder = crate::tls_roots::apply_explicit_tls_roots(builder)?;
        target
            .apply_to_client_builder(builder)
            .build()
            .map_err(|error| Error::Protocol(format!("failed to build pinned DID client: {error}")))
    }

    /// Read the active policy.
    pub fn policy(&self) -> &ResolverPolicy {
        &self.policy
    }

    /// Return the last health signal observed by resolution.
    pub fn health_signal(&self) -> HttpDidResolverHealthSignal {
        self.health_signal
            .lock()
            .map(|signal| *signal)
            .unwrap_or(HttpDidResolverHealthSignal::Untrusted)
    }

    /// Drop a single cached entry.
    pub fn invalidate(&self, did: &Did) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.remove(did);
        }
    }

    fn ttl_secs(&self) -> i64 {
        self.policy
            .ttl
            .map(|d| d.as_secs())
            .unwrap_or(DEFAULT_HTTP_DID_RESOLVER_TTL_SECS)
            .clamp(0, DEFAULT_HTTP_DID_RESOLVER_TTL_SECS)
    }

    fn set_health_signal(&self, signal: HttpDidResolverHealthSignal) {
        if let Ok(mut health_signal) = self.health_signal.lock() {
            *health_signal = signal;
        }
    }

    fn cached(&self, did: &Did) -> Option<ResolvedDid> {
        let mut cache = self.cache.lock().ok()?;
        let entry = cache.get_mut(did)?;
        let age = Timestamp::now().duration_since(entry.fetched_at).as_secs();
        if age >= 0 && age < self.ttl_secs() {
            entry.last_accessed_at = Timestamp::now();
            Some(entry.resolved.clone())
        } else {
            cache.remove(did);
            None
        }
    }

    fn cache_put(&self, did: &Did, resolved: &ResolvedDid) {
        if let Ok(mut cache) = self.cache.lock() {
            let now = Timestamp::now();
            if let Some(entry) = cache.get_mut(did) {
                *entry = CacheEntry {
                    resolved: resolved.clone(),
                    fetched_at: now,
                    last_accessed_at: now,
                };
                return;
            }
            if cache.len() >= self.max_cache_entries
                && let Some(lru_did) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_accessed_at)
                    .map(|(did, _)| did.clone())
            {
                cache.remove(&lru_did);
            }
            cache.insert(
                did.clone(),
                CacheEntry {
                    resolved: resolved.clone(),
                    fetched_at: now,
                    last_accessed_at: now,
                },
            );
        }
    }

    /// Fetch `url` with an enforced response-size ceiling.
    ///
    /// The body is read incrementally and the connection is dropped as
    /// soon as the accumulated size exceeds `max_bytes` — DID resolution
    /// is triggered by untrusted input (verifying a stranger's signature
    /// or invite), so a hostile `did:web` host must not be able to force
    /// an unbounded allocation before the size check runs. A declared
    /// `Content-Length` above the ceiling is rejected before any body
    /// byte is read.
    async fn fetch_bytes(&self, url: &str, max_bytes: usize) -> Result<(String, Vec<u8>)> {
        let client = self.client_for_url(url).await?;
        let mut response = client.get(url).send().await.map_err(Error::DidTransport)?;
        if !response.status().is_success() {
            return Err(Error::Protocol(format!(
                "did fetch returned status {}",
                response.status()
            )));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_owned();
        if response
            .content_length()
            .is_some_and(|len| len > max_bytes as u64)
        {
            return Err(Error::Protocol(
                "did response exceeds maximum size".to_owned(),
            ));
        }
        let mut body: Vec<u8> = Vec::new();
        loop {
            let chunk = response.chunk().await.map_err(Error::DidTransport)?;
            let Some(chunk) = chunk else { break };
            if body.len().saturating_add(chunk.len()) > max_bytes {
                return Err(Error::Protocol(
                    "did response exceeds maximum size".to_owned(),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        Ok((content_type, body))
    }

    async fn resolve_did_web(&self, did: &Did) -> Result<W3cDidDocument> {
        let url = DidWebResolver::document_url(did)?;
        let (content_type, body) = self.fetch_bytes(&url, DID_WEB_MAX_DOCUMENT_BYTES).await?;
        let mut resolver = DidWebResolver::new();
        let document = resolver.insert_from_https_response(
            did,
            DidWebDocumentHttpResponse {
                url,
                content_type,
                body,
            },
        )?;
        Ok(document)
    }

    async fn resolve_did_webvh(&self, did: &Did) -> Result<ResolvedDid> {
        let expected_core = arkret_wire::project_did_to_core_id(did)?;
        let mut current = did.clone();
        for _ in 0..4 {
            self.policy.validate(&current)?;
            let log_url = DidWebvhResolver::log_url(&current)?;
            let (log_ct, log_body) = self
                .fetch_bytes(&log_url, DID_WEB_MAX_DOCUMENT_BYTES.saturating_mul(32))
                .await?;
            let discovered =
                arkret_identity::discover_webvh_current_did(&expected_core, &log_body)?;
            if discovered == current {
                return self.resolve_did_webvh_at(&current, log_ct, log_body).await;
            }
            // An old authority's verified log is discovery only. Resolve the
            // destination afresh, including its native witness requirements.
            current = discovered;
        }
        Err(Error::Protocol(
            "did:webvh relocation exceeds discovery hop limit".to_owned(),
        ))
    }

    async fn resolve_did_webvh_at(
        &self,
        did: &Did,
        log_ct: String,
        log_body: Vec<u8>,
    ) -> Result<ResolvedDid> {
        let doc_url = DidWebvhResolver::document_url(did)?;
        let log_url = DidWebvhResolver::log_url(did)?;
        // Documents are capped at the spec document limit; the jsonl log
        // is deliberately wider (×32, matching `DidWebvhResolver::insert_verified`).
        let (doc_ct, doc_body) = self
            .fetch_bytes(&doc_url, DID_WEB_MAX_DOCUMENT_BYTES)
            .await?;
        let mut witness_declared = false;
        for line in log_body
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
        {
            let entry = arkret_canonical::canonical::parse_json_rejecting_duplicate_keys(line)
                .map_err(|error| {
                    Error::Protocol(format!("invalid did:webvh log entry: {error}"))
                })?;
            witness_declared |= entry.pointer("/parameters/witness").is_some();
        }
        let witness_body = if witness_declared {
            let witness_url = DidWebvhResolver::witness_url(did)?;
            let (witness_ct, witness_body) = self
                .fetch_bytes(&witness_url, DID_WEB_MAX_DOCUMENT_BYTES.saturating_mul(32))
                .await?;
            if !is_json_content_type(&witness_ct) {
                return Err(Error::Protocol(format!(
                    "did witness response content type is not JSON: {witness_ct}"
                )));
            }
            Some(witness_body)
        } else {
            None
        };
        let mut resolver = DidWebvhResolver::new();
        resolver.insert_verified(
            did,
            DidWebvhDocumentHttpResponse {
                url: doc_url,
                content_type: doc_ct,
                body: doc_body,
            },
            DidWebvhLogHttpResponse {
                url: log_url,
                content_type: log_ct,
                body: log_body,
            },
            witness_body.as_deref(),
        )?;
        resolver.resolve_did(did).map_err(Error::Identity)
    }

    /// Fetch (and validate) the resolution for `did`, without cache or
    /// fail-mode handling.
    async fn fetch_resolution(&self, did: &Did) -> Result<ResolvedDid> {
        match did.method() {
            // Bare `did:web` publishes no log and no witness set, so its
            // resolution is proofless by the method's own construction.
            "web" => self.resolve_did_web(did).await.map(ResolvedDid::proofless),
            "webvh" => self.resolve_did_webvh(did).await,
            other => Err(Error::Protocol(format!(
                "HttpDidResolver does not support did:{other}"
            ))),
        }
    }

    /// General resolution lacks the operation context required to authorize
    /// low-risk offline reads. Expired entries are never live evidence.
    fn finish_resolution(&self, did: &Did, fetched: Result<ResolvedDid>) -> Result<ResolvedDid> {
        match fetched {
            Ok(resolved) => {
                self.cache_put(did, &resolved);
                self.set_health_signal(HttpDidResolverHealthSignal::Healthy);
                Ok(resolved)
            }
            Err(error) => {
                let health = match &error {
                    Error::Shared(source) if matches!(source.as_ref(), Error::DidTransport(e) if e.is_timeout() || e.is_connect()) => {
                        HttpDidResolverHealthSignal::DegradedHostingUnreachable
                    }
                    _ => HttpDidResolverHealthSignal::Untrusted,
                };
                self.set_health_signal(health);
                Err(error)
            }
        }
    }
}

fn is_json_content_type(content_type: &str) -> bool {
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    media_type == "application/json" || media_type.ends_with("+json")
}

impl AsyncDidResolver for HttpDidResolver {
    type Error = Error;
    fn supports(&self, did: &Did) -> bool {
        self.policy.permits(did) && matches!(did.method(), "web" | "webvh")
    }
    async fn resolve_did_async(&self, did: &Did) -> Result<ResolvedDid> {
        self.policy.validate(did)?;
        if let Some(cached) = self.cached(did) {
            return Ok(cached);
        }
        self.resolve_fresh(did).await
    }

    async fn resolve_fresh(&self, did: &Did) -> Result<ResolvedDid> {
        self.policy.validate(did)?;
        let fetched = self
            .single_flight
            .run(did, || self.fetch_resolution(did))
            .await;
        self.finish_resolution(did, fetched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(did: Did) -> W3cDidDocument {
        W3cDidDocument {
            id: did,
            verification_methods: BTreeMap::new(),
            also_known_as: Vec::new(),
            updated_at: None,
            raw_properties: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn resolver_rejects_unsupported_method() {
        let resolver = HttpDidResolver::with_policy(ResolverPolicy {
            allowed_methods: vec!["did:web:".to_owned(), "did:webvh:".to_owned()],
            ..ResolverPolicy::default()
        })
        .unwrap();
        let did = Did::new("did:key:z6MkfZ6S2cYbVdXBgnYzQwHgKZ4ApZRzELZ8R6PqQVqzDqXY").unwrap();
        assert!(!resolver.supports(&did));
        assert!(resolver.resolve_did_async(&did).await.is_err());
    }

    #[tokio::test]
    async fn default_transport_rejects_private_targets_before_connecting() {
        let resolver = HttpDidResolver::new().unwrap();
        let error = resolver
            .client_for_url("https://127.0.0.1/.well-known/did.json")
            .await
            .unwrap_err();
        let Error::Protocol(detail) = error else {
            panic!("private DID target returned the wrong error class");
        };
        assert!(
            detail.contains("egress address 127.0.0.1 is denied: loopback address"),
            "unexpected egress rejection: {detail}"
        );
    }

    #[test]
    fn pinned_did_transport_ignores_ambient_proxies() {
        const CHILD: &str = "ARKRET_DID_PROXY_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // A child owns these transport settings; parallel tests and the
            // host's proxy configuration remain untouched.
            let outcome = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "http_did_resolver::tests::pinned_did_transport_ignores_ambient_proxies",
                    "--exact",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("HTTP_PROXY", "http://127.0.0.1:9")
                .env("HTTPS_PROXY", "http://127.0.0.1:9")
                .env("ALL_PROXY", "http://127.0.0.1:9")
                .env("NO_PROXY", "")
                .env("http_proxy", "http://127.0.0.1:9")
                .env("https_proxy", "http://127.0.0.1:9")
                .env("all_proxy", "http://127.0.0.1:9")
                .env("no_proxy", "")
                .output()
                .unwrap();
            assert!(
                outcome.status.success(),
                "child transport failed: {} {}",
                String::from_utf8_lossy(&outcome.stdout),
                String::from_utf8_lossy(&outcome.stderr)
            );
            assert!(
                String::from_utf8_lossy(&outcome.stdout).contains("1 passed"),
                "child did not execute its transport test"
            );
            return;
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/did.json", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = [0u8; 4096];
                let size = socket.read(&mut bytes).await.unwrap();
                assert!(String::from_utf8_lossy(&bytes[..size]).starts_with("GET /did.json "));
                socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin",
                    )
                    .await
                    .unwrap();
            });
            let resolver = HttpDidResolver::with_policy_and_egress(
                ResolverPolicy::default(),
                OutboundPolicy::local_development(),
            )
            .unwrap();
            let client = resolver.client_for_url(&url).await.unwrap();
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(response.text().await.unwrap(), "origin");
            server.await.unwrap();
        });
    }

    #[tokio::test]
    async fn resolver_invalidates_cache() {
        let resolver = HttpDidResolver::new().unwrap();
        // Using `did:web` form with an unreachable host so the failure
        // path is exercised; we only check cache invalidation API works.
        let did = Did::new("did:web:nonexistent.invalid").unwrap();
        resolver.invalidate(&did);
    }

    #[tokio::test]
    async fn resolver_cache_is_bounded_and_removes_expired_entries() {
        let resolver =
            HttpDidResolver::build(ResolverPolicy::default(), 2, OutboundPolicy::public_https())
                .unwrap();
        let first = Did::new("did:web:first.example").unwrap();
        let second = Did::new("did:web:second.example").unwrap();
        let third = Did::new("did:web:third.example").unwrap();
        resolver.cache_put(&first, &ResolvedDid::proofless(document(first.clone())));
        resolver.cache_put(&second, &ResolvedDid::proofless(document(second.clone())));
        resolver.cache_put(&third, &ResolvedDid::proofless(document(third.clone())));
        assert_eq!(resolver.cache.lock().unwrap().len(), 2);

        let expired = resolver
            .cache
            .lock()
            .unwrap()
            .keys()
            .next()
            .cloned()
            .unwrap();
        resolver
            .cache
            .lock()
            .unwrap()
            .get_mut(&expired)
            .unwrap()
            .fetched_at = Timestamp::now() - jiff::SignedDuration::from_hours((9) * 24);
        assert!(resolver.cached(&expired).is_none());
        assert_eq!(resolver.cache.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn single_flight_deduplicates_concurrent_fetches() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let flight = SingleFlight::<u32>::new();
        let calls = AtomicUsize::new(0);
        let did = Did::new("did:webvh:QmScid:resolver.invalid").unwrap();
        let fetch = || {
            calls.fetch_add(1, Ordering::SeqCst);
            async {
                // Yield so the concurrent callers below get polled while the
                // leader's fetch is still in flight.
                tokio::task::yield_now().await;
                Ok(7_u32)
            }
        };
        let (a, b, c) = tokio::join!(
            flight.run(&did, fetch),
            flight.run(&did, fetch),
            flight.run(&did, fetch),
        );
        assert_eq!(a.unwrap(), 7);
        assert_eq!(b.unwrap(), 7);
        assert_eq!(c.unwrap(), 7);
        // Three concurrent resolutions, exactly one fetch.
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // The flight marker is removed once settled: a later resolution
        // starts a fresh fetch (this is dedup, not a cache).
        assert_eq!(flight.run(&did, fetch).await.unwrap(), 7);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn single_flight_shares_errors_without_caching_them() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let flight = SingleFlight::<u32>::new();
        let calls = AtomicUsize::new(0);
        let did = Did::new("did:webvh:QmScid:resolver.invalid").unwrap();
        let fetch = || {
            calls.fetch_add(1, Ordering::SeqCst);
            async {
                tokio::task::yield_now().await;
                Err::<u32, _>(Error::Protocol("boom".to_owned()))
            }
        };
        let (a, b) = tokio::join!(flight.run(&did, fetch), flight.run(&did, fetch));
        assert!(a.is_err());
        assert!(b.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // Errors are not cached: the next resolution retries.
        assert!(flight.run(&did, fetch).await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn async_path_fails_closed_for_unreachable_host() {
        let resolver = HttpDidResolver::new().unwrap();
        let did = Did::new("did:web:nonexistent.invalid").unwrap();
        // `.invalid` is reserved (RFC 2606): DNS resolution fails, the
        // fail-closed default policy surfaces the error, and nothing hangs.
        assert!(resolver.resolve_did_async(&did).await.is_err());
        assert_eq!(
            resolver.health_signal(),
            HttpDidResolverHealthSignal::Untrusted
        );
    }

    // Caller-closure gate: every network fetch must pass through the shared
    // egress lock. `fetch_bytes` is the single dispatch point and its first
    // step is the address-pinning `client_for_url`; a future "derive a URL,
    // then reqwest it directly" path fails here instead of reopening the
    // SSRF gap that the derivation-layer decoupling moved to this layer.
    #[test]
    fn every_fetch_dispatches_through_the_pinned_egress_client() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/http_did_resolver.rs");
        let text = std::fs::read_to_string(&path).expect("http_did_resolver.rs source");
        let production = text.split("\n#[cfg(test)]").next().unwrap_or(&text);
        let sends = production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//") && line.contains(".send()"))
            .count();
        assert_eq!(sends, 1, "fetch_bytes must remain the only dispatch point");
        assert!(
            production.contains("let client = self.client_for_url(url).await?;"),
            "fetch_bytes must pin the locked egress target before dispatch"
        );
    }
}
