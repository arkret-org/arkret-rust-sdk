//! Integration-style unit tests for the crate root, kept in a sibling
//! module per repository convention (`#[cfg(test)] mod tests;`).

use reqwest::Method;
use reqwest::header::{HeaderValue, USER_AGENT};

use super::*;
use crate::Error;

#[test]
fn auth_debug_redacts_all_credentials() {
    for (auth, secret) in [
        (Auth::Bearer("bearer-secret".to_owned()), "bearer-secret"),
        (
            Auth::DeviceProof("device-secret".to_owned()),
            "device-secret",
        ),
        (
            Auth::ServiceSignature("service-secret".to_owned()),
            "service-secret",
        ),
    ] {
        let debug = format!("{auth:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(secret));
    }
}

#[test]
fn builds_relative_api_url() {
    let client = Client::new(Url::parse("https://alice.example/arkret/").unwrap()).unwrap();
    let request = client
        .request(Method::GET, "/_arkret/describe")
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        request.url().as_str(),
        "https://alice.example/arkret/_arkret/describe"
    );
}

#[test]
fn rejects_remote_http_by_default() {
    let error = Client::new(Url::parse("http://alice.example/arkret/").unwrap()).unwrap_err();
    assert!(matches!(error, Error::InsecureUrl(_)));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn allows_insecure_localhost_when_explicit() {
    let client = Client::builder(Url::parse("http://127.0.0.1:8080/").unwrap())
        .allow_insecure_localhost()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert_eq!(client.base_url().scheme(), "http");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn json_rejects_content_encoding_before_decoding_success_or_problem() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    for (status, encoding) in [("200 OK", "gzip"), ("503 Unavailable", "identity")] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut lines = BufReader::new(&mut socket).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.is_empty() {
                    break;
                }
                assert!(!line.to_ascii_lowercase().starts_with("accept-encoding:"));
            }
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Encoding: {encoding}\r\nContent-Length: 2\r\n\r\n{{}}"
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
        });
        let mut builder = Client::builder(base).allow_insecure_localhost();
        if status.starts_with("503") {
            // Exercise the retry path before it consumes a Problem or resends.
            builder = builder.retry(RetryConfig::standard(1)).retry_identity(
                arkret_wire::ActorId::service("ak:did_core:web:client.example".parse().unwrap()),
                "ak:did_core:web:station.example".parse().unwrap(),
            );
        }
        let client = builder.build().unwrap();
        let path = "/_arkret/describe";
        let request = client
            .request(Method::GET, path)
            .unwrap()
            .header("Content-Encoding", "identity");
        assert!(
            matches!(client.execute(request).await, Err(Error::Protocol(msg)) if msg.contains("Content-Encoding"))
        );
        let response = client.get::<serde_json::Value>(path).await;
        assert!(matches!(response, Err(Error::Protocol(msg)) if msg.contains("Content-Encoding")));
        server.await.unwrap();
    }
}

#[test]
fn rejects_absolute_request_paths() {
    let client = Client::new(Url::parse("https://alice.example/arkret/").unwrap()).unwrap();
    let error = client
        .request(Method::GET, "https://evil.example/api")
        .unwrap_err();
    assert!(matches!(error, Error::Protocol(_)));
}

#[test]
fn rejects_header_unsafe_auth_material() {
    let error = Client::builder(Url::parse("https://alice.example/arkret/").unwrap())
        .auth(Auth::Bearer("token\r\nX-Evil: true".to_owned()))
        .build()
        .unwrap_err();
    assert!(matches!(error, Error::Protocol(_)));
}

#[test]
fn dpop_auth_adds_dpop_token_and_per_request_proof() {
    let secret = arkret_wire::SessionGrantSecret::from_bytes([42; 32]);
    let expected_secret = secret.as_str().to_owned();
    let callback_secret = expected_secret.clone();
    let client = Client::builder(Url::parse("https://alice.example/arkret/").unwrap())
        .auth(Auth::Dpop(DpopAuth::with_dpop_token(
            secret.into_string(),
            move |req| {
                assert_eq!(req.method, "POST");
                assert_eq!(req.htu, "https://alice.example/arkret/_arkret/self/events");
                assert_eq!(req.access_token.as_deref(), Some(callback_secret.as_str()));
                Ok("proof.jwt".to_owned())
            },
        )))
        .build()
        .unwrap();
    let request = client
        .request(Method::POST, "/_arkret/self/events?cursor=ignored")
        .unwrap()
        .build()
        .unwrap();

    assert_eq!(
        request.headers()["authorization"].to_str().unwrap(),
        format!("DPoP {expected_secret}")
    );
    assert!(request.headers()["authorization"].is_sensitive());
    assert!(!format!("{:?}", request.headers()).contains(&expected_secret));
    assert_eq!(request.headers()["dpop"], "proof.jwt");
}

#[test]
fn pairing_uses_one_gate_suffix_and_signs_the_effective_mount() {
    for gate in [
        "https://auth.example/_arkret/gate/account",
        "https://station.example/b/_arkret/gate/account/",
        "https://auth.example/tenant/a/_arkret/gate/account",
    ] {
        for (suffix, path) in [
            (
                "device-pairings/approve",
                "/_arkret/gate/account/device-pairings/approve",
            ),
            ("device-pairings", "/_arkret/gate/account/device-pairings"),
            (
                "device-pairings/claim-code",
                "/_arkret/gate/account/device-pairings/claim-code",
            ),
        ] {
            let expected = format!("{}/{suffix}", gate.trim_end_matches('/'));
            let htu = expected.clone();
            let client = Client::builder(Url::parse("https://station.example/a/").unwrap())
                .auth(Auth::Dpop(DpopAuth::with_dpop_token(
                    "grant.jwt",
                    move |req| {
                        assert_eq!(req.htu, htu);
                        Ok("authority.proof.jwt".to_owned())
                    },
                )))
                .build()
                .unwrap();
            let request = client
                .with_account_gate(gate)
                .unwrap()
                .request(Method::POST, path)
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(request.url().as_str(), expected);
            assert_eq!(request.headers()["dpop"], "authority.proof.jwt");
            assert!(client.with_account_gate("https://auth.example/b").is_err());
            assert_eq!(client.base_url().as_str(), "https://station.example/a/");
        }
    }
}

#[test]
fn rebased_authenticated_client_signs_the_authority_request_url() {
    let client = Client::builder(Url::parse("https://station.example/").unwrap())
        .auth(Auth::Dpop(DpopAuth::with_dpop_token("grant.jwt", |req| {
            assert_eq!(req.method, "POST");
            assert_eq!(
                req.htu,
                "https://account.example/_arkret/gate/account/device-pairings/approve"
            );
            assert_eq!(req.access_token.as_deref(), Some("grant.jwt"));
            Ok("authority.proof.jwt".to_owned())
        })))
        .build()
        .unwrap();
    let authority = client
        .with_base_url(Url::parse("https://account.example/").unwrap())
        .unwrap();
    let request = authority
        .request(
            Method::POST,
            "/_arkret/gate/account/device-pairings/approve",
        )
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(request.headers()["authorization"], "DPoP grant.jwt");
    assert_eq!(request.headers()["dpop"], "authority.proof.jwt");
    assert_eq!(client.base_url().as_str(), "https://station.example/");
    assert!(matches!(
        client.with_base_url(Url::parse("http://account.example/").unwrap()),
        Err(Error::InsecureUrl(_))
    ));
}

#[test]
fn account_handoff_auth_uses_the_same_dpop_authorization_scheme() {
    let client = Client::builder(Url::parse("https://alice.example/arkret/").unwrap())
        .auth(Auth::Dpop(DpopAuth::with_dpop_token(
            "handoff-secret",
            |req| {
                assert_eq!(req.method, "POST");
                assert_eq!(
                    req.htu,
                    "https://alice.example/arkret/_arkret/gate/account/register"
                );
                assert_eq!(req.access_token.as_deref(), Some("handoff-secret"));
                Ok("handoff-proof.jwt".to_owned())
            },
        )))
        .build()
        .unwrap();
    let request = client
        .request(Method::POST, "/_arkret/gate/account/register")
        .unwrap()
        .build()
        .unwrap();

    assert_eq!(request.headers()["authorization"], "DPoP handoff-secret");
    assert_eq!(request.headers()["dpop"], "handoff-proof.jwt");
}

#[test]
fn dpop_auth_supports_proof_only_kickoff() {
    let client = Client::builder(Url::parse("https://alice.example/arkret/").unwrap())
        .auth(Auth::Dpop(DpopAuth::proof_only(|req| {
            assert_eq!(req.method, "POST");
            assert_eq!(req.access_token, None);
            Ok("kickoff.proof.jwt".to_owned())
        })))
        .build()
        .unwrap();
    let request = client
        .request(Method::POST, "/_arkret/gate/account/session-grants")
        .unwrap()
        .build()
        .unwrap();

    assert!(!request.headers().contains_key("authorization"));
    assert_eq!(request.headers()["dpop"], "kickoff.proof.jwt");
}

#[test]
fn rejects_encoded_path_separator_segments() {
    let error = reject_path_segment("txn_%2Fescape").unwrap_err();
    assert!(matches!(error, Error::Protocol(_)));
}

#[test]
fn request_options_add_standard_headers() {
    let client = Client::builder(Url::parse("https://alice.example/arkret/").unwrap())
        .user_agent("arkret-sdk-test/1")
        .build()
        .unwrap();
    let options = ClientRequestOptions::new()
        .request_id("req-1")
        .idempotency_key("idem-1")
        .wait_for("ak:cursor:MDE");
    let request = client
        .apply_request_options(
            client
                .request(Method::POST, "/_arkret/self/account/subscribe")
                .unwrap(),
            &options,
        )
        .unwrap()
        .build()
        .unwrap();

    assert_eq!(request.headers()[USER_AGENT], "arkret-sdk-test/1");
    assert_eq!(request.headers()[HEADER_REQUEST_ID], "req-1");
    assert_eq!(request.headers()[HEADER_IDEMPOTENCY_KEY], "idem-1");
    assert_eq!(request.headers()[HEADER_WAIT_FOR], "ak:cursor:MDE");
}

#[test]
fn request_options_reject_header_injection() {
    let client = Client::new(Url::parse("https://alice.example/arkret/").unwrap()).unwrap();
    let options = ClientRequestOptions::new().request_id("req\r\nX-Evil: true");

    let error = client
        .apply_request_options(
            client.request(Method::GET, "/_arkret/describe").unwrap(),
            &options,
        )
        .unwrap_err();
    assert!(matches!(error, Error::Protocol(_)));
}

#[test]
fn wait_for_rejects_unregistered_and_duplicate_carriers() {
    let client = Client::new(Url::parse("https://alice.example/").unwrap()).unwrap();
    let options = ClientRequestOptions::new().wait_for("ak:cursor:MDE");
    for request in [
        client
            .request(Method::POST, "/_arkret/self/events")
            .unwrap(),
        client
            .request(Method::POST, "/_arkret/self/account/subscribe")
            .unwrap()
            .header(HEADER_WAIT_FOR, "ak:cursor:MDE"),
    ] {
        assert!(matches!(
            client.apply_request_options(request, &options),
            Err(Error::Protocol(_))
        ));
    }
}

#[test]
fn rejects_query_auth_on_base_path_and_built_request() {
    assert!(
        Client::new(Url::parse("https://alice.example/arkret/?access_token=secret").unwrap())
            .is_err()
    );

    let client = Client::new(Url::parse("https://alice.example/arkret/").unwrap()).unwrap();
    let builder = client
        .request(Method::GET, "/_arkret/self/account/viewer")
        .unwrap()
        .query(&[("access_token", "secret")]);

    let error = validate_request_builder(&builder).unwrap_err();
    assert!(matches!(error, Error::Protocol(_)));
}

#[test]
fn retry_after_seconds_are_reported_as_millis() {
    let mut headers = HeaderMap::new();
    headers.insert(RETRY_AFTER, HeaderValue::from_static("3"));

    assert_eq!(retry_after_ms(&headers), Some(3000));
}

#[test]
fn standard_retry_config_covers_transient_statuses() {
    let retry = RetryConfig::standard(2);

    assert!(retry.should_retry_status(StatusCode::TOO_MANY_REQUESTS));
    assert!(retry.should_retry_status(StatusCode::SERVICE_UNAVAILABLE));
    assert!(!retry.should_retry_status(StatusCode::BAD_REQUEST));
}

#[test]
fn retry_config_uses_bounded_exponential_backoff() {
    let retry = RetryConfig::standard(4).with_jitter(false);

    assert_eq!(retry.retry_delay(1), Duration::from_millis(1000));
    assert_eq!(retry.retry_delay(2), Duration::from_millis(2000));
    assert_eq!(retry.retry_delay(3), Duration::from_millis(4000));
}

#[test]
fn retry_config_defaults_match_spec_backoff_policy() {
    // api-conventions.md §9: base ≥ 1000 ms, factor 2, cap ≥ 60 000 ms,
    // jitter on, at most 5 retries.
    let retry = RetryConfig::standard(10);

    assert_eq!(retry.max_retries, 5);
    assert_eq!(retry.base_delay, Duration::from_millis(1000));
    assert_eq!(retry.max_delay, Duration::from_secs(60));
    assert!(retry.jitter);
}

#[test]
fn retry_delay_jitter_stays_within_twenty_percent() {
    let retry = RetryConfig::standard(3);
    for attempt in 1..=3 {
        let base = Duration::from_millis(1000 * (1 << (attempt - 1)));
        let delay = retry.retry_delay(attempt);
        assert!(delay >= base, "attempt {attempt}: {delay:?} < {base:?}");
        assert!(
            delay <= base.mul_f64(1.2),
            "attempt {attempt}: {delay:?} > {:?}",
            base.mul_f64(1.2)
        );
    }
}

#[test]
fn retry_after_overrides_max_delay_cap() {
    // api-conventions.md §9: a server Retry-After is authoritative and
    // MUST NOT be truncated by the client's own max_delay.
    let mut headers = HeaderMap::new();
    headers.insert(RETRY_AFTER, HeaderValue::from_static("3"));
    let retry = RetryConfig::standard(2).with_jitter(false);

    assert_eq!(
        retry.retry_delay_from_headers(&headers, 1).unwrap(),
        Duration::from_secs(3)
    );
}

#[test]
fn retry_after_is_combined_with_local_backoff_as_a_lower_bound() {
    let retry = RetryConfig::standard(5).with_jitter(false);
    for (attempt, hint, expected) in [
        (1, "0", Duration::from_secs(1)),
        (4, "1", Duration::from_secs(8)),
        (4, "30", Duration::from_secs(30)),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static(hint));
        assert_eq!(
            retry.retry_delay_from_headers(&headers, attempt),
            Some(expected)
        );
    }
}

#[test]
fn retry_after_http_date_form_is_parsed_as_relative_delay() {
    // Future IMF-fixdate → positive delay near the actual delta.
    let target = arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(30);
    let mut headers = HeaderMap::new();
    headers.insert(
        RETRY_AFTER,
        HeaderValue::from_str(
            &jiff::fmt::rfc2822::DateTimePrinter::new()
                .timestamp_to_rfc9110_string(&target.to_jiff().unwrap())
                .unwrap(),
        )
        .unwrap(),
    );
    let ms = retry_after_ms(&headers).expect("HTTP-date Retry-After must parse");
    assert!((20_000..=31_000).contains(&ms), "unexpected delay: {ms}");

    // Past HTTP-date → clamped to zero, not an error / fallback.
    let past = arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let mut headers = HeaderMap::new();
    headers.insert(
        RETRY_AFTER,
        HeaderValue::from_str(
            &jiff::fmt::rfc2822::DateTimePrinter::new()
                .timestamp_to_rfc9110_string(&past.to_jiff().unwrap())
                .unwrap(),
        )
        .unwrap(),
    );
    assert_eq!(retry_after_ms(&headers), Some(0));

    // An unusable explicit server hint stops automatic retries.
    let mut headers = HeaderMap::new();
    headers.insert(RETRY_AFTER, HeaderValue::from_static("not-a-date"));
    assert_eq!(retry_after_ms(&headers), None);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn explicit_transport_timeout_replaces_the_per_request_default() {
    let client = Client::builder(Url::parse("https://alice.example/arkret/").unwrap())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(5))
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(8)
        .build()
        .unwrap();

    assert_eq!(client.default_timeout, None);
    let default = Client::new(client.base_url().clone()).unwrap();
    assert_eq!(default.default_timeout, Some(DEFAULT_REQUEST_TIMEOUT));
}

#[test]
fn sdk_base_and_rebase_fail_closed_on_untrusted_private_targets() {
    let client = Client::new(Url::parse("https://station.example/").unwrap()).unwrap();
    for target in [
        "https://127.0.0.1/",
        "https://169.254.169.254/",
        "https://10.1.2.3/",
        "https://[::1]/",
        "https://metadata.google.internal/",
        "https://station.example/#fragment",
        "https://user:secret@station.example/",
    ] {
        let target = Url::parse(target).unwrap();
        assert!(Client::new(target.clone()).is_err());
        assert!(client.with_base_url(target).is_err());
    }
    let local = Client::builder(Url::parse("https://station.local.host:8443/").unwrap())
        .loopback_service_discovery("local.host", 8443)
        .unwrap()
        .build()
        .unwrap();
    assert!(
        local
            .with_base_url(Url::parse("https://station.local.host:8444/").unwrap())
            .is_err()
    );
}

#[test]
fn explicit_local_account_gate_rebases_only_to_its_trusted_loopback_origin() {
    let station = Url::parse("https://127.0.0.1:8443/").unwrap();
    let authority = "http://127.0.0.1:9001/_arkret/gate/account";
    let local = Client::builder(station.clone())
        .allow_insecure_localhost()
        .loopback_service_discovery("127.0.0.1", 8443)
        .unwrap()
        .build()
        .unwrap();
    assert!(
        local
            .with_base_url(Url::parse("http://127.0.0.1:9001/").unwrap())
            .is_err()
    );
    let authority_client = local.with_account_gate(authority).unwrap();
    assert_eq!(
        authority_client.base_url().as_str(),
        "http://127.0.0.1:9001/"
    );
    assert_eq!(local.base_url(), &station);
    assert!(
        authority_client
            .with_base_url(Url::parse("http://127.0.0.1:9002/").unwrap())
            .is_err()
    );
    let strict = Client::builder(station)
        .loopback_service_discovery("127.0.0.1", 8443)
        .unwrap()
        .build()
        .unwrap();
    assert!(strict.with_account_gate(authority).is_err());
    let tls_authority = "https://127.0.0.1:9001/_arkret/gate/account";
    assert!(
        strict
            .with_base_url(Url::parse("https://127.0.0.1:9001/").unwrap())
            .is_err()
    );
    assert_eq!(
        strict
            .with_account_gate(tls_authority)
            .unwrap()
            .base_url()
            .as_str(),
        "https://127.0.0.1:9001/"
    );
}

#[test]
fn http_retry_uses_the_shared_policy_for_seeded_delays_and_server_floors() {
    let config = RetryConfig::standard(5);
    for seed in [0, 7, u64::MAX] {
        for attempt in [0usize, 1, 2, 6, 32, usize::MAX] {
            for hint in [
                None,
                Some(Duration::ZERO),
                Some(Duration::from_secs(3)),
                Some(Duration::from_secs(3_600)),
            ] {
                let mut jitter = arkret_retry::Jitter::from_seed(seed);
                let retry = u32::try_from(attempt.saturating_sub(1)).unwrap_or(u32::MAX);
                let expected = arkret_retry::RetryPolicy::arkret_default().delay_with_hint(
                    retry,
                    Some(&mut jitter),
                    hint,
                );
                assert_eq!(
                    config.retry_delay_with_seed(attempt, hint, Some(seed)),
                    expected
                );
            }
        }
    }
}

#[test]
fn missing_entropy_keeps_the_local_floor_and_never_truncates_a_hint() {
    let config = RetryConfig::standard(5);
    for (attempt, hint, expected) in [
        (1, None, Duration::from_secs(1)),
        (4, Some(Duration::from_secs(1)), Duration::from_secs(8)),
        (
            9,
            Some(Duration::from_secs(3_600)),
            Duration::from_secs(3_600),
        ),
    ] {
        assert_eq!(config.retry_delay_with_seed(attempt, hint, None), expected);
        assert_eq!(
            config
                .clone()
                .with_jitter(false)
                .retry_delay_with_seed(attempt, hint, Some(7)),
            expected
        );
    }
}

#[test]
fn custom_retry_caps_and_zero_delay_keep_their_existing_meaning() {
    let mut config = RetryConfig::standard(5).with_jitter(false);
    config.max_delay = Duration::ZERO;
    assert_eq!(
        config.retry_delay_with_seed(9, None, None),
        Duration::from_secs(256)
    );
    config.base_delay = Duration::from_secs(8);
    config.max_delay = Duration::from_secs(1);
    assert_eq!(
        config.retry_delay_with_seed(1, None, None),
        Duration::from_secs(1)
    );
    assert_eq!(
        config.retry_delay_with_seed(9, None, None),
        Duration::from_secs(1)
    );
    let disabled = RetryConfig::disabled();
    assert_eq!(disabled.max_retries, 0);
    assert_eq!(
        disabled.retry_delay_with_seed(usize::MAX, None, None),
        Duration::ZERO
    );
    assert_eq!(
        disabled.retry_delay_with_seed(1, Some(Duration::from_secs(3)), None),
        Duration::from_secs(3)
    );
}

#[test]
fn response_retry_hints_are_consistent_across_transports() {
    use reqwest::header::{HeaderMap, RETRY_AFTER};
    for status in [429, 503] {
        let code = if status == 429 {
            "rate_limited"
        } else {
            "temporarily_unavailable"
        };
        let problem =
            arkret_wire::Problem::new(code, status, "wait").with_retry_after_ms(Some(200));
        let body = serde_json::to_vec(&problem).unwrap();
        for (raw, expected) in [
            (None, Some(200)),
            (Some("8"), Some(8000)),
            (Some("0"), None),
            (Some("18446744073709551616"), None),
            (Some("bad"), None),
        ] {
            let mut headers = HeaderMap::new();
            if let Some(raw) = raw {
                headers.insert(RETRY_AFTER, HeaderValue::from_static(raw));
            }
            for payload in [body.as_slice(), b"", b"invalid"] {
                let failure = client_internals::api_error(status, &headers, payload);
                let hint = match raw {
                    Some("0") => RetryHint::FloorMs(0),
                    Some("8") => RetryHint::FloorMs(8_000),
                    None if payload == body => RetryHint::FloorMs(200),
                    None if status == 503 => RetryHint::Absent,
                    _ => RetryHint::MalformedOrOverflow,
                };
                assert_eq!(failure.retry_hint(), hint);
                let Error::Api {
                    error, retry_after, ..
                } = failure
                else {
                    panic!("lost API status")
                };
                assert_eq!(
                    retry_after.as_ref().map(|h| h.as_bytes()),
                    raw.map(str::as_bytes)
                );
                assert_eq!(
                    error.retry_after_ms(),
                    if raw.is_none() && payload != body {
                        None
                    } else {
                        expected
                    }
                );
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn completion_dpop_binds_frozen_request_and_keeps_other_operations_unbound() {
    let kat = arkret_schema_conformance::spec_json_artifact(
        "fixtures/security-transaction-resilience-fixture.json",
    )
    .unwrap();
    let request: arkret_models_identity::RecoveryCompletionGrantRequestBody =
        serde_json::from_value(kat["single_submit_recovery_kat"]["completion_request"].clone())
            .unwrap();
    let observations = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = observations.clone();
    let client = Client::builder(Url::parse("https://gate.example/").unwrap())
        .auth(Auth::Dpop(DpopAuth::with_dpop_token(
            "handoff",
            move |proof| {
                captured
                    .lock()
                    .unwrap()
                    .push((proof.jti.clone(), proof.canonical_request_digest.clone()));
                Err(Error::Protocol("stop before network".into()))
            },
        )))
        .build()
        .unwrap();
    for _ in 0..2 {
        assert!(
            client
                .issue_recovery_completion_grant(&request)
                .await
                .is_err()
        );
    }
    assert!(
        client
            .request(Method::POST, "/_arkret/gate/account/register")
            .is_err()
    );
    let proofs = observations.lock().unwrap();
    assert_eq!(proofs.len(), 3);
    assert_ne!(proofs[0].0, proofs[1].0);
    assert_eq!(
        proofs[0].1.as_ref(),
        Some(&request.canonical_request_digest().unwrap())
    );
    assert_eq!(proofs[0].1, proofs[1].1);
    assert!(proofs[2].1.is_none());
}

#[test]
fn inbound_json_rejects_ambiguous_and_out_of_profile_values() {
    use serde_json::Value;

    use crate::client_internals::decode_json;
    for invalid in [
        r#"{"a":{"k":1,"\u006b":2}}"#,
        r#"{"a":"\ufeff"}"#,
        r#"{"a":1.0}"#,
        r#"{"a":"e\u0301"}"#,
        r#"{"a":9007199254740992}"#,
    ] {
        assert!(
            decode_json::<Value>(invalid.as_bytes()).is_err(),
            "{invalid}"
        );
    }
    let deep = format!("{}0{}", "[".repeat(65), "]".repeat(65));
    assert!(decode_json::<Value>(deep.as_bytes()).is_err());
    assert_eq!(
        decode_json::<Value>(br#" { "z":1, "a":2 } "#).unwrap()["a"],
        2
    );
    let large = format!(r#"{{"v":"{}"}}"#, "x".repeat(1_048_576));
    assert!(decode_json::<Value>(large.as_bytes()).is_ok());
}
