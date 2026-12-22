//! Real transport and request/response binding for registered Realm reads.
#![cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Write};

use arkret_http_client::{Auth, Client, DpopAuth};
use arkret_models_kernel::governance::realm_governance::{RealmLinkDirection, RealmLinkKind};
use arkret_wire::RealmId;
use serde_json::{Value, json};
const REALM: &str = "ak:realm:ATYL-87CDhaLQem29G2JQCXbZ_8zuu7khej2MbrsGLK6";
const OTHER: &str = "ak:realm:AS1N4QnbZ6JgVObAF-yTx1GWoK2XnO_vUaZ2qe0WCyQV";
fn server(
    path: String,
    _operation: &'static str,
    body: Value,
) -> (Client, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut bytes = Vec::new();
        while !bytes.windows(4).any(|v| v == b"\r\n\r\n") {
            let mut chunk = [0; 4096];
            let count = socket.read(&mut chunk).unwrap();
            assert!(count > 0);
            bytes.extend_from_slice(&chunk[..count]);
        }
        let original = String::from_utf8_lossy(&bytes);
        assert!(
            original.starts_with(&format!("GET {path} HTTP/1.1")),
            "{original}"
        );
        let head = original.to_ascii_lowercase();
        assert!(head.contains("authorization: dpop session-token"));
        assert!(head.contains("dpop: request-proof"));
        let body = body.to_string();
        write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    });
    let client = Client::builder(url::Url::parse(&format!("http://{address}")).unwrap())
        .allow_insecure_localhost()
        .auth(Auth::Dpop(DpopAuth::with_dpop_token(
            "session-token",
            |_| Ok("request-proof".into()),
        )))
        .build()
        .unwrap();
    (client, handle)
}
#[tokio::test]
async fn links_canonicalize_filters_and_bind_direction_endpoints_and_uniqueness() {
    let realm = RealmId::new(REALM).unwrap();
    let link = json!({"realm_id":REALM,"target_realm_id":OTHER,"link_kind":"governed_by","status":"active","created_at":"2026-10-20T00:00:00.000Z","updated_at":"2026-10-20T00:00:00.000Z"});
    let mut inbound = link.clone();
    inbound["realm_id"] = json!(OTHER);
    inbound["target_realm_id"] = json!(REALM);
    let mut wrong_kind = link.clone();
    wrong_kind["link_kind"] = json!("mirror_of");
    let mut null_label = link.clone();
    null_label["label"] = Value::Null;
    let mut null_commitment = link.clone();
    null_commitment["commitment"] = Value::Null;
    let mut long_label = link.clone();
    long_label["label"] = json!("x".repeat(257));
    let mut multiline = link.clone();
    multiline["label"] = json!("first\nsecond");
    for (direction, links, expected) in [
        ("outbound", vec![link.clone()], true),
        ("both", vec![], false),
        ("outbound", vec![inbound], false),
        ("outbound", vec![link.clone(), link], false),
        ("outbound", vec![wrong_kind], false),
        ("outbound", vec![null_label], false),
        ("outbound", vec![null_commitment], false),
        ("outbound", vec![long_label], false),
        ("outbound", vec![multiline], false),
    ] {
        let (client, handle) = server(
            format!(
                "/_arkret/self/realms/{REALM}/links?direction=outbound&allowed_link_kinds=governed_by"
            ),
            "ak.self.realm_link.read.list.v1",
            {
                let mut body = json!({"has_more":false,"links":links});
                if direction != "outbound" {
                    body["direction"] = json!(direction);
                }
                body
            },
        );
        let result = client
            .realm_links_list(
                &realm,
                RealmLinkDirection::Outbound,
                Some(&[
                    RealmLinkKind::parse("governed_by").unwrap(),
                    RealmLinkKind::parse("governed_by").unwrap(),
                ]),
            )
            .await;
        handle.join().unwrap();
        assert_eq!(result.is_ok(), expected, "{result:?}");
    }
}

#[test]
fn navigation_checks_order_and_nonempty_continuations() {
    use arkret_models_kernel::governance::realm_governance::{
        RealmLinkPage, RealmOrganizationRelationshipPage,
    };
    let row = |kind: &str| {
        json!({"realm_id":REALM,"target_realm_id":OTHER,"link_kind":kind,
        "status":"active","created_at":"2026-10-20T00:00:00.000Z","updated_at":"2026-10-20T00:00:00.000Z"})
    };
    let a = row("governed_by");
    let b = row("mirror_of");
    for (links, valid) in [
        (vec![a.clone(), b.clone()], true),
        (vec![b, a], false),
        (vec![], false),
    ] {
        let page: RealmLinkPage = serde_json::from_value(
            json!({"links":links,"has_more":true,"next_cursor":"ak:cursor:e30"}),
        )
        .unwrap();
        assert_eq!(page.validate().is_ok(), valid);
    }
    let page: RealmOrganizationRelationshipPage = serde_json::from_value(
        json!({"relationships":[],"has_more":true,"next_cursor":"ak:cursor:e30"}),
    )
    .unwrap();
    assert!(page.validate().is_err());
    let end: RealmLinkPage = serde_json::from_value(json!({"links":[],"has_more":false})).unwrap();
    end.validate().unwrap();
}

#[tokio::test]
async fn unending_unique_cursors_stop_at_aggregate_page_budget() {
    check_link_pages(1024, "page budget exceeded").await;
}

#[tokio::test]
async fn duplicate_link_across_pages_fails_before_following_another_cursor() {
    check_link_pages(2, "page order regressed").await;
}

async fn check_link_pages(count: u64, expected: &str) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for index in 0..count {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            while !bytes.windows(4).any(|part| part == b"\r\n\r\n") {
                let mut buffer = [0; 4096];
                let count = socket.read(&mut buffer).await.unwrap();
                assert!(count > 0);
                bytes.extend_from_slice(&buffer[..count]);
            }
            let next = format!(
                "ak:cursor:{}",
                arkret_canonical::base64url_encode(index.to_be_bytes())
            );
            let target = if count == 2 {
                OTHER.to_owned()
            } else {
                format!("{}{:04}", &OTHER[..OTHER.len() - 4], index)
            };
            let body = json!({
                "has_more": true,
                "next_cursor": next,
                "links": [{"realm_id": REALM, "target_realm_id": target,
                    "link_kind": "governed_by", "status": "active",
                    "created_at": "2026-10-20T00:00:00.000Z", "updated_at": "2026-10-20T00:00:00.000Z"}],
            }).to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });
    let client = Client::builder(url::Url::parse(&format!("http://{address}")).unwrap())
        .allow_insecure_localhost()
        .auth(Auth::Dpop(DpopAuth::with_dpop_token(
            "session-token",
            |_| Ok("request-proof".into()),
        )))
        .build()
        .unwrap();
    let result = client
        .realm_links_list(
            &RealmId::new(REALM).unwrap(),
            RealmLinkDirection::Outbound,
            None,
        )
        .await;
    assert!(
        matches!(result, Err(arkret_http_client::Error::Protocol(message)) if message.contains(expected))
    );
    server.await.unwrap();
}
