//! Arkret v1 outbound egress guard bound to `reqwest`.
//!
//! [`arkret_egress_policy`] is the judgment primitive: it answers whether one
//! scheme, one host, one address or one DNS answer set is admissible. This
//! crate owns the composition that sits on top of it and that every Arkret
//! service otherwise reassembles by hand:
//!
//! 1. parse the target URL,
//! 2. judge its scheme and host before any lookup,
//! 3. resolve the host,
//! 4. judge every answer — one denied answer rejects the target,
//! 5. bind the surviving answers to the `reqwest` client, so a second lookup between validation and
//!    connect cannot rebind the host.
//!
//! [`EgressGuard::apply_to_client_builder`] installs the connect-time resolver
//! for clients that dispatch to many targets; [`LockedEgressUrl`] is the
//! per-target token for callers that pre-resolve one URL. A redirect is a new
//! target and must repeat the whole sequence, so both builder methods disable
//! automatic redirects and ambient proxies.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use arkret_egress_policy::{OutboundPolicy, PolicyError};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{ClientBuilder, Url};
use thiserror::Error;

#[cfg(all(not(target_arch = "wasm32"), feature = "tls-rustls"))]
mod tls_roots;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls-rustls"))]
pub use tls_roots::apply_explicit_tls_roots;

/// Disable implicit destinations and replays for a request bound to one URL.
/// The caller still owns destination validation, DNS policy and TLS roots.
pub fn direct_single_attempt(builder: ClientBuilder) -> ClientBuilder {
    builder
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
}

/// Keep wire bytes and headers intact even if another crate enables codecs.
pub fn preserve_content_encoding(builder: ClientBuilder) -> ClientBuilder {
    builder.no_gzip().no_brotli().no_deflate().no_zstd()
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Port assumed when a URL carries neither an explicit port nor a scheme with a
/// known default.
const FALLBACK_PORT: u16 = 443;
const DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_ANSWERS: usize = 64;

/// Which host names a deployment lets resolve to loopback addresses, beyond
/// what the base [`OutboundPolicy`] already permits.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum LoopbackHostScope {
    /// No host-scoped exception; the base policy decides alone.
    #[default]
    PolicyOnly,
    /// The named hosts may resolve *wholly* to loopback. A mixed answer, a
    /// private address, or an unnamed host falls back to the base policy, so
    /// this can never widen the reachable address set for anything else.
    Trusted(Arc<HashSet<String>>),
    /// Only `localhost` and loopback IP literals are reachable at all, and they
    /// must resolve wholly to loopback. Used by debug and test-harness clients
    /// that must not be able to leave the machine.
    LoopbackOnly,
    /// Only explicit loopback hosts plus the named deployment hosts are
    /// reachable, and every named host must resolve wholly to loopback.
    LoopbackOnlyTrusted(Arc<HashSet<String>>),
    /// A client explicitly permits loopback endpoints or a development DNS
    /// namespace. Other targets keep the production public-address policy.
    ScopedDevelopment {
        allow_loopback: bool,
        namespace: Option<String>,
    },
}

/// Structured, auditable egress rejection carrying the caller's purpose.
#[derive(Debug, Error)]
#[error("{purpose}: {kind}")]
pub struct EgressError {
    purpose: String,
    #[source]
    kind: EgressErrorKind,
}

impl EgressError {
    fn new(purpose: &str, kind: EgressErrorKind) -> Self {
        Self {
            purpose: purpose.to_owned(),
            kind,
        }
    }

    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    #[must_use]
    pub fn kind(&self) -> &EgressErrorKind {
        &self.kind
    }
}

/// Why an outbound target was rejected.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EgressErrorKind {
    #[error("invalid URL: {0}")]
    InvalidUrl(#[source] url::ParseError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("DNS resolution for {host} failed: {source}")]
    Dns {
        host: String,
        #[source]
        source: std::io::Error,
    },
    #[error("egress host {host:?} is denied: only loopback destinations are reachable")]
    LoopbackOnlyHost { host: String },
    #[error("egress host {host:?} is denied: it did not resolve wholly to loopback")]
    LoopbackBinding { host: String },
}

/// The parse/judge/resolve/bind sequence for one outbound posture.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EgressGuard {
    policy: OutboundPolicy,
    loopback_hosts: LoopbackHostScope,
}

impl EgressGuard {
    /// Build a guard around an explicit policy.
    #[must_use]
    pub const fn new(policy: OutboundPolicy) -> Self {
        Self {
            policy,
            loopback_hosts: LoopbackHostScope::PolicyOnly,
        }
    }

    /// Production posture: HTTPS and globally routable addresses only.
    #[must_use]
    pub const fn public_https() -> Self {
        Self::new(OutboundPolicy::public_https())
    }

    /// Local development posture: plain HTTP permitted, loopback added to the
    /// production address set.
    #[must_use]
    pub const fn local_development() -> Self {
        Self::new(OutboundPolicy::local_development())
    }

    /// Name the hosts that may resolve wholly to loopback while every other
    /// host keeps the base posture.
    ///
    /// This is a deployment configuration item, not a per-service exemption: it
    /// exists because an operator-run reverse proxy commonly terminates TLS for
    /// a stable name such as `auth.local.host` on the same machine. An empty
    /// list is exactly [`LoopbackHostScope::PolicyOnly`], so the default
    /// changes nothing.
    #[must_use]
    pub fn with_trusted_loopback_https_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let hosts: HashSet<String> = hosts
            .into_iter()
            .map(|host| normalize_host(host.as_ref()))
            .filter(|host| !host.is_empty())
            .collect();
        self.loopback_hosts = if hosts.is_empty() {
            LoopbackHostScope::PolicyOnly
        } else {
            LoopbackHostScope::Trusted(Arc::new(hosts))
        };
        self
    }

    /// Restrict this guard to loopback destinations only.
    #[must_use]
    pub fn loopback_only(mut self) -> Self {
        self.loopback_hosts = LoopbackHostScope::LoopbackOnly;
        self
    }

    /// Restrict this guard to loopback destinations while admitting an exact
    /// allowlist of stable host names that resolve wholly to loopback.
    #[must_use]
    pub fn loopback_only_with_trusted_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let hosts = hosts
            .into_iter()
            .map(|host| normalize_host(host.as_ref()))
            .filter(|host| !host.is_empty())
            .collect();
        self.loopback_hosts = LoopbackHostScope::LoopbackOnlyTrusted(Arc::new(hosts));
        self
    }

    #[must_use]
    pub const fn policy(&self) -> OutboundPolicy {
        self.policy
    }

    /// Public HTTPS by default, with explicit development host exceptions.
    /// A matching local name must always resolve wholly to loopback.
    #[must_use]
    pub fn scoped_development(allow_loopback: bool, namespace: Option<&str>) -> Self {
        Self {
            policy: if allow_loopback {
                OutboundPolicy::local_development()
            } else {
                OutboundPolicy::public_https()
            },
            loopback_hosts: LoopbackHostScope::ScopedDevelopment {
                allow_loopback,
                namespace: namespace.map(normalize_host),
            },
        }
    }

    fn is_scoped_local_host(&self, host: &str) -> bool {
        let LoopbackHostScope::ScopedDevelopment {
            allow_loopback,
            namespace,
        } = &self.loopback_hosts
        else {
            return false;
        };
        let host = normalize_host(host);
        (*allow_loopback && is_explicit_loopback_host(&host))
            || namespace.as_ref().is_some_and(|namespace| {
                host == *namespace
                    || (namespace != "127.0.0.1"
                        && host
                            .strip_suffix(namespace)
                            .is_some_and(|prefix| prefix.ends_with('.')))
            })
    }

    fn policy_for_host(&self, host: &str) -> OutboundPolicy {
        if matches!(
            self.loopback_hosts,
            LoopbackHostScope::ScopedDevelopment { .. }
        ) {
            if self.is_scoped_local_host(host) {
                OutboundPolicy::local_development()
            } else {
                OutboundPolicy::public_https()
            }
        } else {
            self.policy
        }
    }

    /// Judge a URL's scheme and host before any lookup.
    pub fn validate_url(&self, url: &Url, purpose: &str) -> Result<(), EgressError> {
        self.check_url(url)
            .map_err(|kind| EgressError::new(purpose, kind))
    }

    /// Judge a bare host name, as a connect-time DNS resolver sees it.
    pub fn validate_host(&self, host: &str, purpose: &str) -> Result<(), EgressError> {
        self.check_host(host)
            .map_err(|kind| EgressError::new(purpose, kind))
    }

    /// Judge a resolved answer set for `host`. One denied answer rejects the
    /// whole target, so a retry cannot hide a policy hit as DNS churn.
    pub fn validate_addresses(
        &self,
        host: &str,
        addresses: &[SocketAddr],
        purpose: &str,
    ) -> Result<(), EgressError> {
        self.check_addresses(host, addresses)
            .map_err(|kind| EgressError::new(purpose, kind))
    }

    /// Parse, judge, resolve and lock `raw_url` with the blocking system
    /// resolver.
    /// Blocking. In async code use `lock_str_async`.
    pub fn lock_str(&self, raw_url: &str, purpose: &str) -> Result<LockedEgressUrl, EgressError> {
        let url = parse_url(raw_url).map_err(|kind| EgressError::new(purpose, kind))?;
        self.lock_url(&url, purpose)
    }

    /// Judge, resolve and lock `url` with the blocking system resolver.
    /// Never call from an async executor thread. Use `lock_url_async` there.
    pub fn lock_url(&self, url: &Url, purpose: &str) -> Result<LockedEgressUrl, EgressError> {
        let plan = self
            .plan(url)
            .map_err(|kind| EgressError::new(purpose, kind))?;
        let (host, port) = match plan {
            Plan::Literal { host, address } => {
                return self.bind(url, &host, None, vec![address], purpose);
            }
            Plan::Lookup { host, port } => (host, port),
        };
        let addresses = blocking_lookup(&host, port).map_err(|source| {
            EgressError::new(
                purpose,
                EgressErrorKind::Dns {
                    host: host.clone(),
                    source,
                },
            )
        })?;
        self.bind(url, &host, Some(host.clone()), addresses, purpose)
    }

    /// Parse, judge, resolve and lock `raw_url` on the async resolver.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn lock_str_async(
        &self,
        raw_url: &str,
        purpose: &str,
    ) -> Result<LockedEgressUrl, EgressError> {
        let url = parse_url(raw_url).map_err(|kind| EgressError::new(purpose, kind))?;
        self.lock_url_async(&url, purpose).await
    }

    /// Judge, resolve and lock `url` on the async resolver.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn lock_url_async(
        &self,
        url: &Url,
        purpose: &str,
    ) -> Result<LockedEgressUrl, EgressError> {
        let plan = self
            .plan(url)
            .map_err(|kind| EgressError::new(purpose, kind))?;
        let (host, port) = match plan {
            Plan::Literal { host, address } => {
                return self.bind(url, &host, None, vec![address], purpose);
            }
            Plan::Lookup { host, port } => (host, port),
        };
        let addresses: Vec<SocketAddr> = async_lookup(&host, port).await.map_err(|source| {
            EgressError::new(
                purpose,
                EgressErrorKind::Dns {
                    host: host.clone(),
                    source,
                },
            )
        })?;
        self.bind(url, &host, Some(host.clone()), addresses, purpose)
    }

    /// Judge, resolve and lock `url` using a caller-supplied resolver.
    ///
    /// Deployments that resolve through their own stub resolver, or tests that
    /// inject a fixed answer set, still get the full judgment sequence.
    pub fn lock_url_with<F>(
        &self,
        url: &Url,
        purpose: &str,
        resolve: F,
    ) -> Result<LockedEgressUrl, EgressError>
    where
        F: FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>>,
    {
        let plan = self
            .plan(url)
            .map_err(|kind| EgressError::new(purpose, kind))?;
        let (host, port) = match plan {
            Plan::Literal { host, address } => {
                return self.bind(url, &host, None, vec![address], purpose);
            }
            Plan::Lookup { host, port } => (host, port),
        };
        let addresses = resolve(&host, port).map_err(|source| {
            EgressError::new(
                purpose,
                EgressErrorKind::Dns {
                    host: host.clone(),
                    source,
                },
            )
        })?;
        self.bind(url, &host, Some(host.clone()), addresses, purpose)
    }

    /// The connect-time DNS resolver enforcing this guard.
    #[must_use]
    pub fn resolver(&self) -> Arc<GuardedDnsResolver> {
        Arc::new(GuardedDnsResolver {
            guard: self.clone(),
        })
    }

    /// Install this guard's scheme restriction and connect-time resolver.
    pub fn apply_to_client_builder(&self, builder: ClientBuilder) -> ClientBuilder {
        direct_single_attempt(builder)
            .https_only(!self.policy.allows_http())
            .dns_resolver(self.resolver())
    }

    fn check_url(&self, url: &Url) -> Result<(), EgressErrorKind> {
        let host = url
            .host_str()
            .filter(|host| !host.trim().is_empty())
            .ok_or(PolicyError::MissingHost)?;
        if self.loopback_only_denies_host(host) {
            return Err(EgressErrorKind::LoopbackOnlyHost {
                host: host.to_owned(),
            });
        }
        self.policy_for_host(host).validate_url(url)?;
        Ok(())
    }

    fn check_host(&self, host: &str) -> Result<(), EgressErrorKind> {
        if self.loopback_only_denies_host(host) {
            return Err(EgressErrorKind::LoopbackOnlyHost {
                host: host.to_owned(),
            });
        }
        self.policy_for_host(host).validate_host(host)?;
        Ok(())
    }

    fn check_addresses(&self, host: &str, addresses: &[SocketAddr]) -> Result<(), EgressErrorKind> {
        if addresses.len() > MAX_ANSWERS {
            return Err(EgressErrorKind::Dns {
                host: host.into(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "too many DNS answers",
                ),
            });
        }
        match &self.loopback_hosts {
            LoopbackHostScope::LoopbackOnly | LoopbackHostScope::LoopbackOnlyTrusted(_) => {
                if addresses.is_empty() {
                    return Err(PolicyError::NoAddresses.into());
                }
                if addresses.iter().any(|address| !address.ip().is_loopback()) {
                    return Err(EgressErrorKind::LoopbackBinding {
                        host: host.to_owned(),
                    });
                }
                return Ok(());
            }
            // A named host that resolves wholly to loopback is admitted here.
            // Anything else — an unnamed host, an empty answer, a mixed answer
            // or a private address — falls through to the base policy, which is
            // why this scope can never widen the reachable address set.
            LoopbackHostScope::Trusted(hosts)
                if hosts.contains(&normalize_host(host))
                    && !addresses.is_empty()
                    && addresses.iter().all(|address| address.ip().is_loopback()) =>
            {
                return Ok(());
            }
            _ => {}
        }
        if self.is_scoped_local_host(host)
            && (addresses.is_empty() || addresses.iter().any(|address| !address.ip().is_loopback()))
        {
            return Err(EgressErrorKind::LoopbackBinding {
                host: host.to_owned(),
            });
        }
        self.policy_for_host(host)
            .validate_resolved_addresses(addresses)?;
        Ok(())
    }

    fn loopback_only_denies_host(&self, host: &str) -> bool {
        match &self.loopback_hosts {
            LoopbackHostScope::LoopbackOnly => !is_explicit_loopback_host(host),
            LoopbackHostScope::LoopbackOnlyTrusted(hosts) => {
                !is_explicit_loopback_host(host) && !hosts.contains(&normalize_host(host))
            }
            LoopbackHostScope::PolicyOnly
            | LoopbackHostScope::Trusted(_)
            | LoopbackHostScope::ScopedDevelopment { .. } => false,
        }
    }

    fn plan(&self, url: &Url) -> Result<Plan, EgressErrorKind> {
        self.check_url(url)?;
        let host = url.host_str().ok_or(PolicyError::MissingHost)?.to_owned();
        let port = url.port_or_known_default().unwrap_or(FALLBACK_PORT);
        match literal_host_ip(url) {
            Some(ip) => Ok(Plan::Literal {
                host,
                address: SocketAddr::new(ip, port),
            }),
            None => Ok(Plan::Lookup { host, port }),
        }
    }

    fn bind(
        &self,
        url: &Url,
        host: &str,
        resolve_host: Option<String>,
        addresses: Vec<SocketAddr>,
        purpose: &str,
    ) -> Result<LockedEgressUrl, EgressError> {
        self.check_addresses(host, &addresses)
            .map_err(|kind| EgressError::new(purpose, kind))?;
        Ok(LockedEgressUrl {
            guard: self.clone(),
            url: url.clone(),
            resolve_host,
            addresses,
        })
    }
}

enum Plan {
    Literal { host: String, address: SocketAddr },
    Lookup { host: String, port: u16 },
}

/// A judged URL plus the complete validated answer set to pin to a client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockedEgressUrl {
    guard: EgressGuard,
    url: Url,
    /// `None` for address literals, which need no DNS override.
    resolve_host: Option<String>,
    addresses: Vec<SocketAddr>,
}

impl LockedEgressUrl {
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Every validated address for the target, including the literal address of
    /// an IP-literal URL.
    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// The host and answer set to pin, or `None` when the URL was an address
    /// literal and no override is needed.
    #[must_use]
    pub fn dns_override(&self) -> Option<(&str, &[SocketAddr])> {
        match self.resolve_host.as_deref() {
            Some(host) if !self.addresses.is_empty() => Some((host, &self.addresses)),
            _ => None,
        }
    }

    /// Pin the validated answer set so a second lookup cannot rebind the host.
    pub fn apply_to_client_builder(&self, builder: ClientBuilder) -> ClientBuilder {
        let builder = self
            .guard
            .apply_to_client_builder(builder)
            .https_only(self.url.scheme() == "https");
        match self.dns_override() {
            Some((host, addresses)) => builder.resolve_to_addrs(host, addresses),
            None => builder,
        }
    }
}

/// Connect-time resolver that judges the host before lookup and every answer
/// after it.
#[derive(Clone, Debug)]
pub struct GuardedDnsResolver {
    guard: EgressGuard,
}

impl GuardedDnsResolver {
    #[must_use]
    pub fn new(guard: EgressGuard) -> Self {
        Self { guard }
    }
}

impl Resolve for GuardedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let guard = self.guard.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            guard
                .check_host(&host)
                .map_err(|kind| boxed(EgressError::new("egress DNS resolver", kind)))?;
            let addresses: Vec<SocketAddr> = async_lookup(&host, 0).await.map_err(|source| {
                boxed(EgressError::new(
                    "egress DNS resolver",
                    EgressErrorKind::Dns {
                        host: host.clone(),
                        source,
                    },
                ))
            })?;
            guard
                .check_addresses(&host, &addresses)
                .map_err(|kind| boxed(EgressError::new("egress DNS resolver", kind)))?;
            let resolved: Addrs = Box::new(addresses.into_iter());
            Ok(resolved)
        })
    }
}

/// The address literal in `url`'s host, if the host is one.
#[must_use]
pub fn literal_host_ip(url: &Url) -> Option<IpAddr> {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
        _ => None,
    }
}

/// Lower-case a host and drop its root label so comparisons are stable.
#[must_use]
pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_explicit_loopback_host(host: &str) -> bool {
    let host = normalize_host(host);
    host == "localhost"
        || host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(&host)
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn parse_url(raw_url: &str) -> Result<Url, EgressErrorKind> {
    Url::parse(raw_url).map_err(EgressErrorKind::InvalidUrl)
}

// Documentation and test names can be handled by an injected fixture
// resolver, but must not leak from the system resolver.
fn validate_system_name(host: &str) -> std::io::Result<()> {
    if matches!(
        normalize_host(host).rsplit('.').next(),
        Some("test" | "example")
    ) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reserved DNS suffix",
        ));
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
async fn async_lookup(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    validate_system_name(host)?;
    let answers = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
    Ok(answers.take(MAX_ANSWERS + 1).collect())
}

fn blocking_lookup(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    use std::io::{Error, ErrorKind};
    use std::sync::atomic::{AtomicUsize, Ordering};
    // OS lookups cannot be cancelled on timeout. Keep the permit until
    // the worker actually exits, even if the caller has already returned.
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    struct Permit;
    impl Drop for Permit {
        fn drop(&mut self) {
            ACTIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }
    validate_system_name(host)?;
    ACTIVE
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < 32).then_some(n + 1)
        })
        .map_err(|_| Error::from(ErrorKind::WouldBlock))?;
    let permit = Permit;
    let host = host.to_owned();
    let (send, recv) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let _permit = permit;
        let result = (host.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.take(MAX_ANSWERS + 1).collect());
        let _ = send.send(result);
    })?;
    recv.recv_timeout(DNS_TIMEOUT).map_err(|err| match err {
        std::sync::mpsc::RecvTimeoutError::Timeout => Error::from(ErrorKind::TimedOut),
        std::sync::mpsc::RecvTimeoutError::Disconnected => Error::other("resolver unavailable"),
    })?
}

fn boxed(error: EgressError) -> BoxError {
    Box::new(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(raw: &str) -> SocketAddr {
        raw.parse().expect("socket address")
    }

    #[test]
    fn production_rejects_http_and_non_public_targets() {
        let guard = EgressGuard::public_https();
        for raw in [
            "http://93.184.216.34/path",
            "https://127.0.0.1:8080/sink",
            "https://10.0.0.2/.well-known/did.json",
            "https://169.254.169.254/latest/meta-data",
            "https://[fd00::1]/sink",
            "https://198.18.0.1/path",
            "https://192.0.2.1/path",
            "https://localhost/sink",
            "https://metadata.google.internal/sink",
        ] {
            let url = Url::parse(raw).unwrap();
            assert!(guard.validate_url(&url, "test").is_err(), "{raw}");
        }
    }

    #[test]
    fn production_rejects_all_transition_forms() {
        let guard = EgressGuard::public_https();
        for raw in [
            "https://[64:ff9b::a9fe:a9fe]/latest/meta-data",
            "https://[2002:0a00:0001::]/sink",
            "https://[::ffff:10.0.0.1]/sink",
            "https://[2001:0000:7f00:0001:0000:0000:3f57:fefe]/sink",
        ] {
            let url = Url::parse(raw).unwrap();
            assert!(guard.validate_url(&url, "test").is_err(), "{raw}");
        }
    }

    #[test]
    fn development_only_adds_http_loopback() {
        let guard = EgressGuard::local_development();
        assert!(
            guard
                .validate_url(&Url::parse("http://127.0.0.1:8080/sink").unwrap(), "test")
                .is_ok()
        );
        assert!(
            guard
                .validate_url(&Url::parse("http://10.0.0.1:8080/sink").unwrap(), "test")
                .is_err()
        );
    }

    #[test]
    fn error_message_carries_the_caller_purpose() {
        let guard = EgressGuard::public_https();
        let error = guard
            .validate_url(
                &Url::parse("https://127.0.0.1/x").unwrap(),
                "did resolution",
            )
            .unwrap_err();
        let rendered = error.to_string();
        assert!(rendered.starts_with("did resolution: "), "{rendered}");
        assert!(rendered.contains("loopback address"), "{rendered}");
    }

    #[test]
    fn ip_literal_needs_no_dns_override() {
        let guard = EgressGuard::public_https();
        let url = Url::parse("https://93.184.216.34/path").unwrap();
        let target = guard.lock_url(&url, "test").unwrap();

        assert_eq!(target.url().as_str(), "https://93.184.216.34/path");
        assert!(target.dns_override().is_none());
        assert_eq!(target.addresses(), [addr("93.184.216.34:443")]);
    }

    #[test]
    fn injected_resolver_answers_are_judged_individually() {
        let guard = EgressGuard::public_https();
        let url = Url::parse("https://relay.example/federation").unwrap();

        let ok = guard
            .lock_url_with(&url, "test", |_host, port| {
                Ok(vec![SocketAddr::new(
                    "93.184.216.34".parse().unwrap(),
                    port,
                )])
            })
            .unwrap();
        assert_eq!(ok.dns_override().unwrap().0, "relay.example");

        let error = guard
            .lock_url_with(&url, "test", |_host, port| {
                Ok(vec![
                    SocketAddr::new("93.184.216.34".parse().unwrap(), port),
                    SocketAddr::new("127.0.0.1".parse().unwrap(), port),
                ])
            })
            .unwrap_err();
        assert!(error.to_string().contains("loopback"), "{error}");

        let empty = guard
            .lock_url_with(&url, "test", |_host, _port| Ok(Vec::new()))
            .unwrap_err();
        assert!(empty.to_string().contains("no addresses"), "{empty}");
    }

    #[test]
    fn trusted_host_admits_only_exact_name_and_whole_loopback_answer() {
        let guard = EgressGuard::public_https().with_trusted_loopback_https_hosts(["local.host"]);
        let loopback = [addr("127.0.0.1:443")];

        assert!(
            guard
                .validate_addresses("LOCAL.HOST.", &loopback, "test")
                .is_ok()
        );
        assert!(
            guard
                .validate_addresses("other.host", &loopback, "test")
                .is_err()
        );
        assert!(
            guard
                .validate_addresses("local.host", &[addr("192.168.1.10:443")], "test")
                .is_err()
        );
        assert!(
            guard
                .validate_addresses(
                    "local.host",
                    &[addr("127.0.0.1:443"), addr("8.8.8.8:443")],
                    "test",
                )
                .is_err()
        );
        assert!(guard.validate_addresses("local.host", &[], "test").is_err());
    }

    #[test]
    fn trusted_host_that_resolves_publicly_keeps_the_base_posture() {
        let guard = EgressGuard::public_https().with_trusted_loopback_https_hosts(["auth.example"]);
        assert!(
            guard
                .validate_addresses("auth.example", &[addr("93.184.216.34:443")], "test")
                .is_ok()
        );
    }

    #[test]
    fn trusted_hosts_never_admit_a_denied_host_class() {
        let guard = EgressGuard::public_https()
            .with_trusted_loopback_https_hosts(["gateway.internal", "localhost"]);
        assert!(guard.validate_host("gateway.internal", "test").is_err());
        assert!(guard.validate_host("localhost", "test").is_err());
    }

    #[test]
    fn empty_trusted_list_is_the_default_scope() {
        let guard =
            EgressGuard::public_https().with_trusted_loopback_https_hosts(Vec::<String>::new());
        let url = Url::parse("http://127.0.0.1:8080/").unwrap();
        assert!(guard.validate_url(&url, "test").is_err());
    }

    #[test]
    fn sdk_development_scope_restricts_local_dns_without_weakening_public_targets() {
        let guard = EgressGuard::scoped_development(true, Some("local.host"));
        let loopback = [addr("127.0.0.1:443")];
        let public = [addr("8.8.8.8:443")];
        assert!(
            guard
                .validate_addresses("station.local.host", &loopback, "test")
                .is_ok()
        );
        assert!(
            guard
                .validate_addresses("station.local.host", &public, "test")
                .is_err()
        );
        assert!(
            guard
                .validate_addresses("attacker.example", &loopback, "test")
                .is_err()
        );
        assert!(
            guard
                .validate_addresses("attacker.example", &public, "test")
                .is_ok()
        );
        assert!(
            guard
                .validate_url(&Url::parse("https://169.254.169.254/").unwrap(), "test")
                .is_err()
        );
    }

    #[test]
    fn loopback_only_scope_admits_nothing_off_machine() {
        let guard = EgressGuard::local_development().loopback_only();

        assert!(
            guard
                .validate_url(&Url::parse("http://127.0.0.1:8080/x").unwrap(), "test")
                .is_ok()
        );
        assert!(
            guard
                .validate_url(&Url::parse("http://localhost:8080/x").unwrap(), "test")
                .is_ok()
        );
        assert!(
            guard
                .validate_url(&Url::parse("http://example.com/x").unwrap(), "test")
                .is_err()
        );
        assert!(guard.validate_host("example.com", "test").is_err());
        assert!(
            guard
                .validate_addresses("localhost", &[addr("8.8.8.8:80")], "test")
                .is_err()
        );
        assert!(
            guard
                .validate_addresses("localhost", &[addr("127.0.0.1:80")], "test")
                .is_ok()
        );
    }

    #[test]
    fn loopback_only_trusted_scope_admits_exact_stable_local_names() {
        let guard = EgressGuard::local_development()
            .loopback_only_with_trusted_hosts(["auth.local.host", "local.host"]);

        assert!(
            guard
                .validate_url(
                    &Url::parse("http://AUTH.LOCAL.HOST.:7080/x").unwrap(),
                    "test"
                )
                .is_ok()
        );
        assert!(guard.validate_host("local.host", "test").is_ok());
        assert!(guard.validate_host("attacker.local.host", "test").is_err());
        assert!(
            guard
                .validate_addresses("auth.local.host", &[addr("127.0.0.1:7080")], "test")
                .is_ok()
        );
        assert!(
            guard
                .validate_addresses("auth.local.host", &[addr("8.8.8.8:7080")], "test")
                .is_err()
        );
        assert!(
            guard
                .validate_addresses(
                    "auth.local.host",
                    &[addr("127.0.0.1:7080"), addr("8.8.8.8:7080")],
                    "test",
                )
                .is_err()
        );
    }

    #[tokio::test]
    async fn async_lock_pins_a_loopback_development_target() {
        let guard = EgressGuard::local_development();
        let url = Url::parse("http://localhost:8080/sink").unwrap();
        let target = guard.lock_url_async(&url, "test").await.unwrap();

        let (host, addresses) = target.dns_override().expect("named host is pinned");
        assert_eq!(host, "localhost");
        assert!(addresses.iter().all(|address| address.ip().is_loopback()));
        assert!(addresses.iter().any(|address| address.port() == 8080));
    }
}
