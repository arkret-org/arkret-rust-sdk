use arkret_models_collaboration::sync_frames::account_subscribe::AccountFilter;
use url::Url;

use super::*;
fn client() -> Client {
    Client::new(Url::parse("https://alice.example/").unwrap()).unwrap()
}

fn empty_request() -> AccountSubscribeParameters {
    AccountSubscribeParameters {
        after: None,
        catchup: None,
        filter: None,

        realm_list_parameters: None,
        replace_filter: None,
        include_authority_signatures: None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn split_request(raw: &[u8]) -> (String, String, Vec<u8>) {
    let idx = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    let head = std::str::from_utf8(&raw[..idx]).unwrap();
    let body = raw[idx + 4..].to_vec();
    let mut lines = head.splitn(2, "\r\n");
    let request_line = lines.next().unwrap_or("").to_owned();
    let headers = lines.next().unwrap_or("").to_owned();
    (request_line, headers, body)
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
    use tokio::io::AsyncReadExt;

    let mut raw = Vec::new();
    let mut buffer = [0u8; 2048];
    loop {
        let count = socket.read(&mut buffer).await.unwrap();
        if count == 0 {
            break;
        }
        raw.extend_from_slice(&buffer[..count]);
        let Some(header_end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
            continue;
        };
        let headers = std::str::from_utf8(&raw[..header_end]).unwrap();
        let content_length = headers
            .lines()
            .find_map(|line| {
                line.split_once(':').and_then(|(name, value)| {
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
            })
            .unwrap_or(0);
        if raw.len() >= header_end + 4 + content_length {
            break;
        }
    }
    raw
}

/// Built from the wire structs rather than a JSON literal: the literal this
/// replaced still carried a retired `nonce` member and no `issued_at`, and
/// nothing failed until the body was actually deserialized at run time.
#[cfg(not(target_arch = "wasm32"))]
fn session_grant_request() -> SessionGrantRequestBody {
    AgentSessionGrantSigningInput {
        agent_account_id: arkret_wire::AccountId::new(
            "ak:did_core:web:agent.example".parse().unwrap(),
            "ak:did_core:web:service.example".parse().unwrap(),
        ),
        requested_scope: vec!["ak.message.create".to_owned()],
        agent_key_authorization_ref: arkret_wire::EventId::new(
            "ak:event:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g",
        )
        .unwrap(),
        agent_scope_request: RequestedAgentSessionGrantScope {
            realm_ids: Vec::new(),
            strand_ids: Vec::new(),
            track_names: Vec::new(),
        },
        approval_evidence_refs: None,
        target: AgentSessionGrantTarget {
            holder_jkt: "A".repeat(43),
            issuer_id: arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            canonical_target_uri: "https://station.example/session-grants".to_owned(),
        },
        proof: AgentSessionGrantProofInput {
            challenge: arkret_wire::base64url::base64url_encode([0u8; 16]),
            audience_id: arkret_wire::DidCoreId::new("ak:did_core:web:service.example").unwrap(),
            issued_at: "2026-08-08T12:00:00.000Z".parse().unwrap(),
            expires_at: "2026-08-08T12:04:00.000Z".parse().unwrap(),
            verification_method: arkret_wire::DidUrl::new("did:web:agent.example#runtime-key-1")
                .unwrap(),
        },
    }
    .attach_signature(arkret_wire::NonEmptyString::new("detached.jws").unwrap())
    .unwrap()
}

#[cfg(not(target_arch = "wasm32"))]
fn session_grant_outcome_json() -> String {
    serde_json::json!({
        "account_id": {
            "principal_id": "ak:did_core:web:alice.example",
            "station_id": "ak:did_core:web:service.example"
        },
        "issuer_id": "ak:did_core:web:authority.example",
        "session_grant": arkret_wire::SessionGrantSecret::from_bytes([42; 32]),
        "expires_at": "2026-08-08T12:04:00.000Z",
        "session_grant_id": "ak:session_grant:0190c6aa-1234-7000-8000-000000000001",
        "session_public_key": r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
        "audience_id": "ak:did_core:web:service.example",
        "granted_scope": []
    })
    .to_string()
}

#[cfg(not(target_arch = "wasm32"))]
fn session_grant_refresh_request() -> SessionGrantRefreshRequestBody {
    let mut value = serde_json::json!({
        "device_id": "ak:device:01964137-0000-7000-8000-000000000041",
        "audience_id": "ak:did_core:web:service.example",
        "accepted_device_possession_proof": {
            "context": "ak.session_grant_accepted_device_possession_proof.v1",
            "purpose": "session_grant_refresh",
            "predecessor_session_grant_ref": {"issuer_id":"ak:did_core:web:authority.example","id":"ak:session_grant:0190c6aa-1234-7000-8000-000000000001"},
            "account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:service.example"
            },
            "device_id": "ak:device:01964137-0000-7000-8000-000000000041",
            "audience_id": "ak:did_core:web:service.example",
            "holder_jkt": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "session_intent_digest": format!("sha256:{}", "11".repeat(32)),
            "issued_at": "2026-08-08T11:59:00.000Z",
            "expires_at": "2026-08-08T12:04:00.000Z",
            "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "verification_method": "did:web:alice.example#device-1"
        }
    });
    let proof = &value["accepted_device_possession_proof"];
    let digest = arkret_models_kernel::session_grant_bodies::session_grant_refresh_request_digest(
        &arkret_wire::SessionGrantSecret::from_bytes([42; 32]),
        &serde_json::from_value(proof["predecessor_session_grant_ref"].clone()).unwrap(),
        &serde_json::from_value(proof["account_id"]["principal_id"].clone()).unwrap(),
        &serde_json::from_value(proof["device_id"].clone()).unwrap(),
        &serde_json::from_value(proof["audience_id"].clone()).unwrap(),
        proof["holder_jkt"].as_str().unwrap(),
    )
    .unwrap();
    value["accepted_device_possession_proof"]["session_intent_digest"] =
        serde_json::to_value(digest).unwrap();
    serde_json::from_value(value).unwrap()
}

#[cfg(not(target_arch = "wasm32"))]
fn session_grant_refresh_outcome_json() -> String {
    serde_json::json!({
        "session_grant_id": "ak:session_grant:0190c6aa-1234-7000-8000-000000000002",
        "account_id": {
            "principal_id": "ak:did_core:web:alice.example",
            "station_id": "ak:did_core:web:service.example"
        },
        "issuer_id": "ak:did_core:web:authority.example",
        "session_grant": arkret_wire::SessionGrantSecret::from_bytes([43; 32]),
        "session_public_key": r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
        "expires_at": "2026-08-08T12:04:00.000Z",
        "audience_id": "ak:did_core:web:service.example",
        "granted_scope": [],
        "previous_session_grant_id": "ak:session_grant:0190c6aa-1234-7000-8000-000000000001"
    })
    .to_string()
}

#[cfg(not(target_arch = "wasm32"))]
async fn start_exact_replay_server(
    success_body: String,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<(Vec<u8>, Vec<u8>)>,
) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let first_raw = read_http_request(&mut first).await;
        {
            let body = serde_json::json!({
                "type": "https://arkret.org/problems/checkpoint_unavailable",
                "title": "Checkpoint unavailable",
                "status": 503,
                "detail": "retry",
                "instance": "attempt-1"
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            first.write_all(response.as_bytes()).await.unwrap();
        }
        drop(first);

        let (mut second, _) = listener.accept().await.unwrap();
        let second_raw = read_http_request(&mut second).await;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            success_body.len(),
            success_body
        );
        second.write_all(response.as_bytes()).await.unwrap();
        (first_raw, second_raw)
    });
    (addr, server)
}

#[cfg(not(target_arch = "wasm32"))]
async fn start_timeout_replay_server(
    success_body: String,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<(Vec<u8>, Vec<u8>)>,
    tokio::sync::oneshot::Receiver<()>,
) {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (received_tx, received_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut first, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                .await
                .expect("first replay request did not connect")
                .unwrap();
        let first_raw = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            read_http_request(&mut first),
        )
        .await
        .expect("first replay request body did not arrive");
        received_tx.send(()).unwrap();
        // Keep the first committed request open until the actual timeout
        // causes a retry. No server sleep competes with its response budget.
        // This budget must exceed the 31-second virtual-clock advance
        // used below to expire the committed first attempt.
        let (mut second, _) =
            tokio::time::timeout(std::time::Duration::from_secs(90), listener.accept())
                .await
                .expect("committed request was not retried")
                .unwrap();
        let second_raw = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            read_http_request(&mut second),
        )
        .await
        .expect("retried request body did not arrive");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            success_body.len(),
            success_body
        );
        second.write_all(response.as_bytes()).await.unwrap();
        drop(first);
        (first_raw, second_raw)
    });
    (addr, server, received_rx)
}

#[cfg(not(target_arch = "wasm32"))]
async fn expire_committed_attempt<T: std::fmt::Debug>(
    received: tokio::sync::oneshot::Receiver<()>,
    request: &mut tokio::task::JoinHandle<T>,
) {
    tokio::select! {
        biased;
        observed = tokio::time::timeout(std::time::Duration::from_secs(5), received) => {
            observed.expect("first committed request was not observed")
                .expect("replay server ended before receiving a request");
        }
        outcome = request => {
            panic!("request ended before the server observed its first body: {outcome:?}");
        }
    }
    // Freeze only after real TCP/request progress: a paused runtime must
    // not auto-advance the deadline while the socket is still connecting.
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    tokio::time::resume();
}

#[cfg(not(target_arch = "wasm32"))]
fn replay_builder(addr: std::net::SocketAddr) -> crate::ClientBuilder {
    use arkret_wire::{AccountId, ActorId, DidCoreId};
    Client::builder(Url::parse(&format!("http://{addr}/")).unwrap())
        .allow_insecure_localhost()
        .retry_identity(
            ActorId::account(AccountId::new(
                DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                DidCoreId::new("ak:did_core:web:service.example").unwrap(),
            )),
            DidCoreId::new("ak:did_core:web:authority.example").unwrap(),
        )
        .retry(crate::RetryConfig {
            base_delay: std::time::Duration::from_millis(1),
            ..crate::RetryConfig::standard(1).with_jitter(false)
        })
}

#[cfg(not(target_arch = "wasm32"))]
fn exact_replay_client(addr: std::net::SocketAddr, timeout_ms: u64) -> Client {
    replay_builder(addr)
        .timeout(std::time::Duration::from_millis(timeout_ms))
        .build()
        .unwrap()
}

#[cfg(not(target_arch = "wasm32"))]
fn assert_exact_replay_capture(first: &[u8], second: &[u8], expected_path: &str) {
    let (first_line, first_headers, first_body) = split_request(first);
    let (second_line, second_headers, second_body) = split_request(second);
    assert!(first_line.starts_with(&format!("POST {expected_path} ")));
    assert!(second_line.starts_with(&format!("POST {expected_path} ")));
    assert_eq!(first_body, second_body);
    assert!(
        !first_headers
            .to_ascii_lowercase()
            .contains("idempotency-key:")
    );
    assert!(
        !second_headers
            .to_ascii_lowercase()
            .contains("idempotency-key:")
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn session_grant_retry_after_commit_timeout_reuses_exact_body_without_idempotency_key() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration as StdDuration;

    let (addr, server, received) = start_timeout_replay_server(session_grant_outcome_json()).await;

    let proof_calls = Arc::new(AtomicUsize::new(0));
    let proof_calls_for_auth = Arc::clone(&proof_calls);
    let client = replay_builder(addr)
        .auth(crate::Auth::Dpop(crate::DpopAuth::proof_only(move |_| {
            Ok(format!(
                "outer-proof-{}",
                proof_calls_for_auth.fetch_add(1, Ordering::SeqCst)
            ))
        })))
        .timeout(StdDuration::from_secs(30))
        .build()
        .unwrap();

    let mut request = tokio::spawn(async move {
        client
            .auth_issue_session_grant(&session_grant_request())
            .await
    });
    expire_committed_attempt(received, &mut request).await;
    tokio::time::timeout(StdDuration::from_secs(5), request)
        .await
        .expect("retried issuance did not finish")
        .unwrap()
        .unwrap();
    let (first, second) = tokio::time::timeout(StdDuration::from_secs(5), server)
        .await
        .expect("issuance replay server did not finish")
        .unwrap();
    let (_, first_headers, first_body) = split_request(&first);
    let (_, second_headers, second_body) = split_request(&second);
    assert_eq!(first_body, second_body);
    assert!(
        !first_headers
            .to_ascii_lowercase()
            .contains("idempotency-key:")
    );
    assert!(
        !second_headers
            .to_ascii_lowercase()
            .contains("idempotency-key:")
    );
    let dpop = |headers: &str| {
        headers
            .lines()
            .find_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.eq_ignore_ascii_case("dpop"))
                    .map(|(_, value)| value.trim().to_owned())
            })
            .unwrap()
    };
    assert_eq!(dpop(&first_headers), "outer-proof-0");
    assert_eq!(dpop(&second_headers), "outer-proof-1");
    assert_eq!(proof_calls.load(Ordering::SeqCst), 2);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn session_grant_refresh_timeout_reuses_exact_body_without_idempotency_key() {
    let (addr, server, received) =
        start_timeout_replay_server(session_grant_refresh_outcome_json()).await;
    let client = exact_replay_client(addr, 30_000);
    let mut request = tokio::spawn(async move {
        client
            .auth_refresh_session_grant(&session_grant_refresh_request())
            .await
    });
    expire_committed_attempt(received, &mut request).await;
    tokio::time::timeout(std::time::Duration::from_secs(5), request)
        .await
        .expect("retried refresh did not finish")
        .unwrap()
        .unwrap();
    let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("refresh replay server did not finish")
        .unwrap();
    assert_exact_replay_capture(
        &first,
        &second,
        "/_arkret/gate/account/session-grants/refresh",
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn session_grant_issue_and_refresh_replay_exact_body_after_5xx() {
    let (addr, server) = start_exact_replay_server(session_grant_outcome_json()).await;
    exact_replay_client(addr, 1_000)
        .auth_issue_session_grant(&session_grant_request())
        .await
        .unwrap();
    let (first, second) = server.await.unwrap();
    assert_exact_replay_capture(&first, &second, "/_arkret/gate/account/session-grants");

    let (addr, server) = start_exact_replay_server(session_grant_refresh_outcome_json()).await;
    exact_replay_client(addr, 1_000)
        .auth_refresh_session_grant(&session_grant_refresh_request())
        .await
        .unwrap();
    let (first, second) = server.await.unwrap();
    assert_exact_replay_capture(
        &first,
        &second,
        "/_arkret/gate/account/session-grants/refresh",
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn terminal_session_grant_replay_is_not_automatically_reissued() {
    use std::time::Duration as StdDuration;

    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = read_http_request(&mut socket).await;
        let body = serde_json::json!({
            "type": "https://arkret.org/problems/duplicate_conflict",
            "reason_code": "session_grant_replay_terminal",
            "recovery_class": "fail_terminal_no_retry",
            "title": "Session grant replay terminal",
            "status": 409,
            "detail": "recorded grant is superseded",
            "instance": "request-1",
            "session_grant_id": "ak:session_grant:0190c6aa-1234-7000-8000-000000000001",
            "state": "superseded"
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 409 Conflict\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        drop(socket);

        tokio::time::timeout(StdDuration::from_millis(80), listener.accept())
            .await
            .is_ok()
    });

    let client = replay_builder(addr).build().unwrap();
    let error = client
        .auth_issue_session_grant(&session_grant_request())
        .await
        .unwrap_err();
    match error {
        Error::Api { error, .. } => assert!(
            error
                .session_grant_replay_terminal_details()
                .unwrap()
                .is_some()
        ),
        other => panic!("unexpected error: {other}"),
    }
    assert!(
        !server.await.unwrap(),
        "terminal outcome must not be retried"
    );
}

#[test]
fn account_subscribe_body_preserves_canonical_empty_filter_and_false() {
    let request = AccountSubscribeParameters {
        after: Some("ak:cursor:cmVzdW1l".to_owned()),
        filter: Some(
            serde_json::from_value(
                serde_json::json!({"realm_ids":[],"member_lazy_loading_requested":false}),
            )
            .unwrap(),
        ),
        realm_list_parameters: Some(Default::default()),
        replace_filter: Some(true),
        ..empty_request()
    };
    let built = client()
        .account_subscribe_parameters(&request, "application/x-ndjson")
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(built.method(), reqwest::Method::POST);
    assert!(built.url().query().is_none());
    let body = built.body().unwrap().as_bytes().unwrap();
    assert_eq!(
        body,
        arkret_canonical::canonical_json_bytes(&AccountSubscribeParameters {
            include_authority_signatures: Some(true),
            ..request.clone()
        })
        .unwrap()
    );
    let value: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(value["filter_replaced"], true);
    assert_eq!(value["realm_list_parameters"], serde_json::json!({}));
    assert_eq!(
        value["filter"],
        serde_json::json!({"member_lazy_loading_requested":false,"realm_ids":[]})
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn auth_account_logout_posts_canonical_path_with_dpop() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::{Auth, DpopAuth};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let capture = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = socket.read(&mut buf).await.unwrap();
        let raw = buf[..n].to_vec();
        let body = r#"{"revoked":true}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        socket.shutdown().await.ok();
        raw
    });

    let expected_htu = format!("http://{addr}/_arkret/gate/account/logout");
    let secret = arkret_wire::SessionGrantSecret::from_bytes([42; 32]);
    let expected_secret = secret.as_str().to_owned();
    let callback_secret = expected_secret.clone();
    let client = Client::builder(Url::parse(&format!("http://{addr}/")).unwrap())
        .allow_insecure_localhost()
        .auth(Auth::Dpop(DpopAuth::with_dpop_token(
            secret.into_string(),
            move |request| {
                assert_eq!(request.method, "POST");
                assert_eq!(request.htu, expected_htu);
                assert_eq!(
                    request.access_token.as_deref(),
                    Some(callback_secret.as_str())
                );
                Ok("proof.jwt".to_owned())
            },
        )))
        .build()
        .unwrap();

    let outcome = client.auth_account_logout().await.unwrap();
    assert!(outcome.revoked);

    let raw = capture.await.unwrap();
    let (request_line, headers, body) = split_request(&raw);
    assert!(
        request_line.starts_with("POST /_arkret/gate/account/logout "),
        "unexpected request line: {request_line}"
    );
    assert!(
        headers.lines().any(|line| line
            .split_once(':')
            .is_some_and(|(name, value)| name.eq_ignore_ascii_case("authorization")
                && value.trim_start() == format!("DPoP {expected_secret}"))),
        "missing Authorization header: {headers}"
    );
    assert!(
        headers
            .lines()
            .any(|line| line.eq_ignore_ascii_case("dpop: proof.jwt")),
        "missing DPoP header: {headers}"
    );
    assert_eq!(body, b"{}");
}

#[test]
fn account_subscribe_request_rejects_unregistered_subscriptions() {
    for value in [
        serde_json::json!({"subscriptions": {}}),
        serde_json::json!({"subscriptions": null}),
    ] {
        assert!(serde_json::from_value::<AccountSubscribeParameters>(value).is_err());
    }
}

#[test]
fn account_subscribe_request_options_attach_wait_for_header() {
    use crate::client_internals::REVERSE_LOOKUPS;
    REVERSE_LOOKUPS.with(|count| count.set(0));
    let options = ClientRequestOptions::new().wait_for("ak:cursor:01904100");
    let built = client()
        .account_subscribe_parameters(&empty_request(), "application/x-ndjson")
        .and_then(|request| client().apply_request_options(request, &options))
        .unwrap()
        .build()
        .unwrap();

    assert_eq!(
        built
            .headers()
            .get(crate::HEADER_WAIT_FOR)
            .and_then(|value| value.to_str().ok()),
        Some("ak:cursor:01904100")
    );
    let count = REVERSE_LOOKUPS.with(|count| count.get());
    eprintln!("typed account subscribe with wait-for: {count} registry reverse lookups");
    assert_eq!(count, 0);
}

#[test]
fn account_subscribe_filter_extensions_are_closed_at_parse() {
    assert!(
        serde_json::from_value::<AccountFilter>(serde_json::json!({"custom":{"nested":true}}))
            .is_err()
    );
    assert!(serde_json::from_value::<AccountFilter>(serde_json::json!({"realms":[]})).is_err());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn account_subscribe_batch_returns_buffered_deltas_when_dropped_follows() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut request_count = 0usize;
        for body in [
            concat!(
                "{\"kind\":\"delta\",\"cursor\":\"ak:cursor:ZDE\"}\n",
                "{\"kind\":\"delta\",\"cursor\":\"ak:cursor:ZDI\"}\n",
                "{\"kind\":\"dropped\",\"cursor\":\"ak:cursor:drop\",\"reconnect_after_ms\":500}\n"
            ),
            "{\"kind\":\"dropped\",\"cursor\":\"ak:cursor:drop\",\"reconnect_after_ms\":500}\n",
        ] {
            request_count += 1;
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.shutdown().await.ok();
        }
        request_count
    });

    let client = Client::builder(Url::parse(&format!("http://{addr}/")).unwrap())
        .allow_insecure_localhost()
        .build()
        .unwrap();
    let first = client
        .account_subscribe_batch(&AccountSubscribeParameters {
            after: Some("ak:cursor:init".to_owned()),
            catchup: Some(true),
            filter: None,
            realm_list_parameters: None,
            replace_filter: None,
            include_authority_signatures: None,
        })
        .await
        .unwrap();
    assert_eq!(first.frames.len(), 2);
    assert_eq!(first.cursor, "ak:cursor:ZDI");
    assert_eq!(first.reconnect_after_ms, Some(500));

    let second = client
        .account_subscribe_batch(&AccountSubscribeParameters {
            after: Some(first.cursor),
            catchup: Some(true),
            filter: None,
            realm_list_parameters: None,
            replace_filter: None,
            include_authority_signatures: None,
        })
        .await;
    assert!(matches!(
        second,
        Err(Error::AccountStreamInterrupt(
            arkret_models_collaboration::sync_frames::account_subscribe::AccountStreamInterrupt::Dropped { .. }
        ))
    ));
    assert_eq!(server.await.unwrap(), 2);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn erasure_expiry_renews_once_without_forwarding_the_session() {
    use arkret_models_identity::{
        AccountErasureRecoverRequestBody, AccountRequestErasureResponseBody, ErasureRecoveryPurpose,
    };
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Client::builder(
        Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap(),
    )
    .allow_insecure_localhost()
    .auth(crate::Auth::Dpop(crate::DpopAuth::with_dpop_token(
        "unrelated-session",
        |_| Ok("proof.jwt".into()),
    )))
    .build()
    .unwrap();
    let application = serde_json::json!({
        "account_id":{"station_id":"ak:did_core:web:home.example","principal_id":"ak:did_core:web:alice.example"},
        "request_id":"ak:request:0196419b-0000-7000-8000-00000000000a",
        "recorded_at":"2026-01-01T00:00:00.000Z","retention_expires_at":"2026-01-30T00:00:00.000Z"
    });
    let grant = |token: &str| serde_json::json!({"application":application,"read_grant":{"erasure_status_token":token,"expires_at":"2026-01-01T00:05:00.000Z"}});
    let mut accepted: AccountRequestErasureResponseBody =
        serde_json::from_value(grant(&"A".repeat(43))).unwrap();
    let replacement = grant(&"E".repeat(43));
    let receipt = |issuer: &str| {
        serde_json::json!({
            "schema":"ak.schema.erasure_receipt.v1",
            "receipt_id":"ak:receipt:01970e58-0004-7000-8000-000000000001",
            "trigger":{"kind":"account_status_record","account_status_record_id":"ak:account_status_record:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g"},
            "subject":{"kind":"principal","subject_ref":"ak:did_core:web:alice.example"},
            "issuer_id":format!("ak:did_core:web:{issuer}.example"),
            "applicable_storage_boundaries":["blob_store"],
            "scope":{"storage_boundary":"blob_store"},
            "outcome":"completed","erased_classes":[],"completed_at":"2026-01-01T00:01:00.000Z",
            "proofs":[{"verification_method":format!("did:web:{issuer}.example#assertion"),"signature":"A".repeat(86)}]
        })
    };
    let receipts = [receipt("home"), receipt("issuer")];
    let mut first = serde_json::json!({
        "application":application,"erasure_state":"erasure_pending","peers":[],
        "total_receipt_count":2,"receipts_digest":arkret_canonical::canonical::canonical_sha256(&receipts).unwrap(),
        "receipts":[receipts[0]],"has_more":true,"next_cursor":"ak:cursor:b3RoZXI"
    });
    let first_page = first.to_string();
    first.as_object_mut().unwrap().remove("next_cursor");
    first["has_more"] = serde_json::json!(false);
    first["receipts"] = serde_json::json!([receipts[1]]);
    let terminal = first;
    let expired = arkret_wire::Problem::from_code("auth_expired", "read grant expired")
        .with_extension("reason_code", "erasure_status_token_expired".into());
    let server = tokio::spawn(async move {
        for (index, (status, kind, body)) in [
            ("200 OK", "application/json", first_page),
            (
                "401 Unauthorized",
                "application/problem+json",
                serde_json::to_string(&expired).unwrap(),
            ),
            ("200 OK", "application/json", replacement.to_string()),
            ("200 OK", "application/json", terminal.to_string()),
        ]
        .into_iter()
        .enumerate()
        {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (line, headers, _) = split_request(&read_http_request(&mut socket).await);
            assert!(!headers.contains("unrelated-session"));
            if index == 2 {
                assert!(line.starts_with("POST /_arkret/gate/account/erasure-requests/recover "));
                assert!(!headers.to_ascii_lowercase().contains("authorization:"));
            } else {
                assert!(line.starts_with("GET /_arkret/gate/account/erasure-requests/"));
                assert_eq!(line.contains("?cursor=ak%3Acursor%3Ab3RoZXI "), index != 0);
                let token = if index < 2 { "A" } else { "E" }.repeat(43);
                assert!(headers.contains(&format!("authorization: DPoP {token}")));
            }
            let wire = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(wire.as_bytes()).await.unwrap();
        }
    });
    let first = client.account_erasure_status(&accepted).await.unwrap();
    assert!(first.has_more);
    let result = client
        .account_erasure_status_page_with_recovery(
            &mut accepted,
            first.next_cursor.as_ref(),
            |original| async move {
                Ok(AccountErasureRecoverRequestBody {
                    purpose: ErasureRecoveryPurpose::Recover,
                    target_service_id: "ak:did_core:web:issuer.example".parse().unwrap(),
                    account_id: original.account_id,
                    request_id: original.request_id,
                    issued_at: original.recorded_at,
                    holder_public_key: "A".repeat(43),
                    signature: "A".repeat(86),
                })
            },
        )
        .await
        .unwrap();
    server.await.unwrap();
    assert_eq!(result.application, accepted.application);
    let evidence =
        arkret_models_kernel::governance::erasure::AccountErasureStatusResponseBody::assemble(
            vec![first, result],
        )
        .unwrap();
    assert_eq!(evidence.receipts.len(), 2);
    assert_eq!(accepted.read_grant.erasure_status_token, "E".repeat(43));
}
