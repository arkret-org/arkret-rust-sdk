//! Shared automatic retries, api-conventions §§6.2 and 9.
//! Account credentials and server base URLs can rotate inside a window.
//! Share one ledger across clones and fresh clients in this process.

use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};

use arkret_retry::{SPEC_MAX_RETRIES, SPEC_RETRY_WINDOW};
use arkret_wire::{ActorId, DidCoreId, ServiceOperationId};
#[cfg(not(target_arch = "wasm32"))]
use reqwest::{Method, Request};
use web_time::Instant;

use crate::{Client, Error, Result};

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct RetryKey {
    actor: ActorId,
    destination: DidCoreId,
    operation: ServiceOperationId,
}

impl Client {
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn retry_key(
        &self,
        operation: ServiceOperationId,
        request: &Request,
        protocol_replay_safe: bool,
    ) -> Option<RetryKey> {
        // A frozen body or an extra header cannot override an explicit
        // prohibition. For eligible operations keep the endpoint's existing
        // exact-replay requirement, including read-only POSTs.
        let safe = match (
            operation.descriptor().retry_safe,
            operation.idempotency_carrier(),
        ) {
            (Some(false), _) => false,
            (_, Some(arkret_wire::IdempotencyCarrier::Header(name))) => {
                request.headers().contains_key(name)
            }
            _ => {
                protocol_replay_safe
                    || matches!(*request.method(), Method::GET | Method::HEAD | Method::PUT)
                    || request
                        .headers()
                        .contains_key(crate::HEADER_IDEMPOTENCY_KEY)
            }
        };
        if !safe {
            return None;
        }
        self.operation_retry_key(operation)
    }

    pub(crate) fn operation_retry_key(&self, operation: ServiceOperationId) -> Option<RetryKey> {
        let (actor, destination) = if let Some((source, destination)) =
            &self.service_signature_identity
        {
            (ActorId::service(source.clone()), destination.clone())
        } else if let Some((metadata, destination)) = &self.managed_device_signature_identity {
            (metadata.actor_id.clone(), destination.clone())
        } else if let Some((metadata, destination)) = &self.realm_actor_control_signature_identity {
            (metadata.actor_id.clone(), destination.clone())
        } else {
            self.retry_identity.clone()?
        };
        Some(RetryKey {
            actor,
            destination,
            operation,
        })
    }
}

impl RetryKey {
    pub(super) fn reserve(&self) -> Result<()> {
        static BUDGET: LazyLock<Mutex<Window>> = LazyLock::new(Mutex::default);
        // Sample time inside the lock to preserve timestamp ordering. The
        // caller has finished signing and will not await before dispatch.
        let mut window = BUDGET.lock().unwrap_or_else(|err| err.into_inner());
        window.reserve(self, Instant::now())
    }
}

#[derive(Default)]
struct Window {
    retries: HashMap<RetryKey, VecDeque<Instant>>,
    last_sweep: Option<Instant>,
}

impl Window {
    fn reserve(&mut self, key: &RetryKey, now: Instant) -> Result<()> {
        let expired = |time: &Instant| now.duration_since(*time) >= SPEC_RETRY_WINDOW;
        if self.last_sweep.as_ref().is_none_or(expired) {
            self.retries
                .retain(|_, times| times.back().is_some_and(|last| !expired(last)));
            self.last_sweep = Some(now);
        }
        let times = self.retries.entry(key.clone()).or_default();
        while times.front().is_some_and(expired) {
            times.pop_front();
        }
        if times.len() >= SPEC_MAX_RETRIES as usize {
            let remaining = SPEC_RETRY_WINDOW - now.duration_since(times[0]);
            return Err(Error::RetryBudgetExhausted {
                operation: key.operation,
                retry_after_ms: remaining.as_nanos().div_ceil(1_000_000) as u64,
            });
        }
        times.push_back(now);
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::RetryConfig;

    fn did(name: &str) -> DidCoreId {
        DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap()
    }

    fn key() -> RetryKey {
        RetryKey {
            actor: ActorId::service(did("source")),
            destination: did("target"),
            operation: ServiceOperationId::from_http_request("GET", "/_arkret/describe").unwrap(),
        }
    }

    #[test]
    fn sliding_boundaries_and_idle_reclamation() {
        let start = Instant::now();
        let mut window = Window::default();
        let at = |s| start + Duration::from_secs(s);
        let key = key();
        for s in [0, 1, 2, 3, 299] {
            window.reserve(&key, at(s)).unwrap();
        }
        assert!(matches!(
            window.reserve(&key, at(299)),
            Err(Error::RetryBudgetExhausted {
                retry_after_ms: 1000,
                ..
            })
        ));
        window.reserve(&key, at(300)).unwrap();
        assert!(window.reserve(&key, at(300)).is_err());
        window.reserve(&key, at(301)).unwrap();
        assert!(window.reserve(&key, at(301)).is_err());
        let other = RetryKey {
            destination: did("other"),
            ..key.clone()
        };
        window.reserve(&other, at(601)).unwrap();
        assert_eq!(window.retries.len(), 1);
        assert!(!window.retries.contains_key(&key));
    }

    #[test]
    fn concurrent_reservations_are_atomic_and_isolated_by_all_three_coordinates() {
        let barrier = Arc::new(Barrier::new(6));
        let workers: Vec<_> = (0..6)
            .map(|_| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let key = key();
                    barrier.wait();
                    key.reserve()
                })
            })
            .collect();
        let granted = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .filter(Result::is_ok)
            .count();
        assert_eq!(granted, 5);
        RetryKey {
            actor: ActorId::service(did("other")),
            ..key()
        }
        .reserve()
        .unwrap();
        RetryKey {
            destination: did("other"),
            ..key()
        }
        .reserve()
        .unwrap();
        RetryKey {
            operation: ServiceOperationId::SelfEventsCommandSubmitV1,
            ..key()
        }
        .reserve()
        .unwrap();
    }

    #[tokio::test]
    async fn retry_after_outside_the_call_budget_returns_original_response() {
        for hint in ["301", "18446744073709551616"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}/mount/", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0; 2048];
                let n = stream.read(&mut buf).await.unwrap();
                assert!(buf[..n].starts_with(b"GET /mount/_arkret/describe?view=bounded "));
                let body = r#"{"type":"https://arkret.org/problems/rate_limited","title":"rate limited","status":429,"detail":"original rate limit"}"#;
                let response = format!(
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\nContent-Type: application/problem+json\r\nRetry-After: {hint}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), listener.accept())
                        .await
                        .is_err(),
                    "SDK resent a request after it should have returned"
                );
            });
            let client = Client::builder(base.parse().unwrap())
                .allow_insecure_localhost()
                .retry(RetryConfig {
                    base_delay: Duration::ZERO,
                    ..RetryConfig::standard(1).with_jitter(false)
                })
                .retry_identity(
                    ActorId::service(did("bounded-client")),
                    did("bounded-service"),
                )
                .build()
                .unwrap();
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                client.get::<serde_json::Value>("/_arkret/describe?view=bounded"),
            )
            .await
            .expect("out-of-budget hint must return without waiting");
            assert!(matches!(response, Err(Error::Api { status: 429, .. })));
            let error = response.unwrap_err();
            assert!(error.to_string().contains("original rate limit"));
            let retained = error.retry_after_hint().expect("raw hint retained");
            assert!(retained.as_bytes() == hint.as_bytes());
            assert_eq!(retained.delay_ms(), (hint == "301").then_some(301_000));
            assert!(!format!("{retained:?}").contains(hint));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn only_resends_count_across_resources_clones_and_rebuilt_clients() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/mount/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut count = 0;
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0; 2048];
                let n = stream.read(&mut buf).await.unwrap();
                assert!(buf[..n].starts_with(b"GET /mount/_arkret/self/account-data/"));
                count += 1;
                stream.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 2\r\nContent-Type: application/problem+json\r\nConnection: close\r\n\r\n{}").await.unwrap();
                if count == 13 {
                    return count;
                }
            }
        });
        let make = || {
            Client::builder(base.parse().unwrap())
                .allow_insecure_localhost()
                .retry(RetryConfig {
                    base_delay: Duration::ZERO,
                    ..RetryConfig::standard(1)
                })
        };
        let bound = || {
            make()
                .retry_identity(ActorId::service(did("client")), did("service"))
                .build()
                .unwrap()
        };
        let client = bound();
        let send = async |client: Client, id| {
            client
                .get::<serde_json::Value>(&format!("/_arkret/self/account-data/{id}?view={id}"))
                .await
        };
        // A missing identity must never authorize an unmetered resend.
        assert!(matches!(
            send(make().build().unwrap(), 0).await,
            Err(Error::Api { status: 503, .. })
        ));
        for id in 1..=5 {
            let c = if id % 2 == 0 { bound() } else { client.clone() };
            assert!(matches!(
                send(c, id).await,
                Err(Error::Api { status: 503, .. })
            ));
        }
        for id in [6, 7] {
            assert!(matches!(
                send(bound(), id).await,
                Err(Error::RetryBudgetExhausted { .. })
            ));
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap(),
            13
        );
    }
}
