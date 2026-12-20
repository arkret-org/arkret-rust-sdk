use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use arkret_models_applet::AppletManagedDeviceMetadata;
use arkret_signatures::http_signature::{
    HttpSignatureScenario, SignatureVerificationPolicy, verify_signed_canonical_json_message,
};
use arkret_signatures::{
    Ed25519DetachedJwsSigner, EventProofBuilder, PublicKeyMaterial, SignEventOptions, sign_event,
    verify_ed25519_detached_jws_proof_with_digest_suite,
};
use arkret_wire::{
    AccountId, ActorId, AppletId, AuthoredEvent, DeviceId, DidCoreId, Event,
    EventAdmissionSubmission, EventId, EventKind, ScopeRef, StrandId,
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::Operation;
use crate::{Client, ClientRequestOptions, HttpMessageSigner, RetryConfig};

async fn read_request(
    stream: &mut tokio::net::TcpStream,
) -> (String, Vec<(String, String)>, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let count = stream.read(&mut chunk).await.unwrap();
        assert!(count > 0);
        bytes.extend_from_slice(&chunk[..count]);
        if let Some(offset) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            break offset + 4;
        }
        assert!(bytes.len() < 64 * 1024);
    };
    let head = std::str::from_utf8(&bytes[..header_end]).unwrap();
    let mut lines = head.split("\r\n");
    let line = lines.next().unwrap().to_owned();
    let headers: Vec<_> = lines
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    let length: usize = header(&headers, "content-length").parse().unwrap();
    while bytes.len() < header_end + length {
        let count = stream.read(&mut chunk).await.unwrap();
        assert!(count > 0);
        bytes.extend_from_slice(&chunk[..count]);
    }
    assert_eq!(bytes.len(), header_end + length);
    (line, headers, bytes[header_end..].to_vec())
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    let values: Vec<_> = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .collect();
    assert_eq!(values.len(), 1, "exactly one {name}");
    values[0].1.as_str()
}

#[tokio::test]
async fn realm_control_retry_refreshes_only_transport_nonce_and_rejects_business_operations() {
    use arkret_models_applet::{RealmActorControlHttpMetadata, RealmActorMaterialRequestBody};
    use arkret_wire::{
        CommittedEventRef, CurrentSelector, RealmActorId, RealmId, StreamCommitId, StreamRef,
    };
    let key = SigningKey::from_bytes(&[91; 32]);
    let method = "did:webvh:zcontrol:applet.example#managed-controller";
    let public = key.verifying_key();
    let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [92; 32]);
    let realm = RealmId::from_event_id(&event);
    let actor = ActorId::realm(
        RealmActorId::new(
            realm.clone(),
            DidCoreId::new("ak:did_core:webvh:zcontrol").unwrap(),
        )
        .unwrap(),
    );
    let station = DidCoreId::new("ak:did_core:webvh:zgovernor").unwrap();
    let metadata = RealmActorControlHttpMetadata {
        actor_id: actor.clone(),
        control_ref: CommittedEventRef {
            event_id: event,
            commit_id: StreamCommitId::from_digest([93; 32]),
            stream_ref: StreamRef::RealmControl { realm_id: realm },
            stream_position: 7,
        },
    };
    let body = RealmActorMaterialRequestBody::Current {
        actor_id: actor.clone(),
        request_nonce: arkret_canonical::base64url_encode([95; 32]),
        selectors: vec![CurrentSelector::RealmActorControl { actor_id: actor }],
    };
    let expected_body = arkret_canonical::canonical_json_bytes(&body).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let expected = metadata.clone();
    let receiver = tokio::spawn(async move {
        let path = "/_arkret/self/realm-actors/material/resolve";
        let target = format!("http://{address}{path}");
        let policy = SignatureVerificationPolicy::for_scenario(
            HttpSignatureScenario::RealmActorDirectV1,
            &["content-digest", "idempotency-key"],
        )
        .unwrap();
        let mut nonces = BTreeSet::new();
        for attempt in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (line, headers, body) = read_request(&mut socket).await;
            assert_eq!(line, format!("POST {path} HTTP/1.1"));
            assert_eq!(body, expected_body);
            assert_eq!(header(&headers, "idempotency-key"), "exact-control-query");
            assert!(!headers.iter().any(|(name, _)| matches!(
                name.as_str(),
                "authorization" | "dpop" | "source-service-id" | "arkret-managed-device"
            )));
            let verified = verify_signed_canonical_json_message(
                "POST",
                &target,
                &address.to_string(),
                path,
                headers.iter().map(|(name, value)| (name, value)),
                false,
                &body,
                &public,
                &policy,
                arkret_canonical::Timestamp::now().as_second(),
            )
            .unwrap();
            assert_eq!(verified.signature_input.key_id, method);
            let presented = RealmActorControlHttpMetadata::from_header_value(header(
                &headers,
                RealmActorControlHttpMetadata::HEADER,
            ))
            .unwrap();
            assert_eq!(presented.actor_id, expected.actor_id);
            assert_eq!(presented.control_ref, expected.control_ref);
            assert!(nonces.insert(verified.signature_input.nonce.clone()));
            let mut changed = headers.clone();
            changed
                .iter_mut()
                .find(|(name, _)| name == "destination-service-id")
                .unwrap()
                .1 = "ak:did_core:webvh:zanother".into();
            assert!(
                verify_signed_canonical_json_message(
                    "POST",
                    &target,
                    &address.to_string(),
                    path,
                    changed.iter().map(|(name, value)| (name, value)),
                    false,
                    &body,
                    &public,
                    &policy,
                    arkret_canonical::Timestamp::now().as_second()
                )
                .is_err()
            );
            let status = if attempt == 0 {
                "503 Service Unavailable"
            } else {
                "200 OK"
            };
            socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnull").as_bytes()).await.unwrap();
        }
    });
    let client = Client::builder(format!("http://{address}").parse().unwrap())
        .allow_insecure_localhost()
        .timeout(Duration::from_secs(5))
        .retry(
            RetryConfig {
                base_delay: Duration::from_millis(1),
                ..RetryConfig::standard(1)
            }
            .with_jitter(false),
        )
        .build()
        .unwrap()
        .with_realm_actor_control_http_signer(
            metadata,
            station,
            HttpMessageSigner::new(method, key),
        )
        .unwrap();
    for (method, path) in [
        (
            reqwest::Method::POST,
            "/_arkret/self/keys/keypackages/claim",
        ),
        (
            reqwest::Method::POST,
            "/_arkret/self/keys/keypackages/upload",
        ),
        (reqwest::Method::GET, "/_arkret/self/device-messages"),
    ] {
        assert!(
            arkret_wire::ServiceOperationId::from_http_request(method.as_str(), path).is_some()
        );
        assert!(
            client.request(method, path).is_err(),
            "control key must not authenticate {path}"
        );
    }
    let result: Value = client
        .send_operation_with_options(
            Operation::SelfRealmActorMaterialReadResolveV1,
            &body,
            &ClientRequestOptions::new().idempotency_key("exact-control-query"),
        )
        .await
        .unwrap();
    assert!(result.is_null());
    receiver.await.unwrap();
}

#[tokio::test]
async fn managed_device_attempts_refresh_nonce_without_changing_original_event_or_idempotency() {
    for retries in [0, 1] {
        let device_key = SigningKey::from_bytes(&[81; 32]);
        let public_key = device_key.verifying_key();
        let fingerprint =
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(public_key.as_bytes());
        let method = format!("did:key:{fingerprint}#{fingerprint}");
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let account = AccountId::new(
            DidCoreId::new("ak:did_core:webvh:zmanaged").unwrap(),
            station.clone(),
        );
        let realm = arkret_wire::RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [82; 32],
        ));
        let scope = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let applet_id = AppletId::new("ak:applet:01964137-0000-7000-8000-000000000081").unwrap();
        let metadata = AppletManagedDeviceMetadata {
            actor_id: ActorId::realm(
                arkret_wire::RealmActorId::new(
                    scope.require_realm_id().unwrap().clone(),
                    account.principal_id.clone(),
                )
                .unwrap(),
            ),
            device_id: DeviceId::new("ak:device:01964137-0000-7000-8000-000000000081").unwrap(),
            authorization_event_id: EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [83; 32],
            ),
            applet_id: applet_id.clone(),
            effective_scope: scope.clone(),
        };
        // D4-3 removes the second nonce from the covered metadata. Even a
        // canonical, correctly sized legacy nonce must not be ignored.
        let mut legacy = serde_json::to_value(&metadata).unwrap();
        assert_eq!(legacy.as_object().unwrap().len(), 5);
        legacy["nonce"] = arkret_canonical::base64url_encode([84; 16]).into();
        let legacy_header = arkret_canonical::base64url_encode(
            arkret_canonical::canonical_json_bytes(&legacy).unwrap(),
        );
        assert!(AppletManagedDeviceMetadata::from_header_value(&legacy_header).is_err());
        let event = Event {
            event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [85; 32]),
            kind: EventKind::MessageCreate,
            scope_ref: scope,
            actor_id: metadata.actor_id.clone(),
            created_at: "2026-10-17T00:00:00.000Z".parse().unwrap(),
            semantic_refs: Vec::new(),
            payload: serde_json::from_value(json!({
                "strand_id": StrandId::from_event_id(&EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [86; 32])),
                "track_name": "discussion",
                "content": {"kind": "ak.content.text", "body": "one immutable Device original"}
            })).unwrap(),
            executed_by: None,
            authorization_ref: Some(arkret_wire::GrantId::from_event_id(&EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [87; 32])).into()),
            applet_id: Some(applet_id),
            external_ref: None,
            producer_proof: None,
        };
        let mut authored =
            AuthoredEvent::finalize_with_digest_suite(event, arkret_canonical::DigestSuite::Sha256)
                .unwrap();
        sign_event(
            &mut authored,
            &Ed25519DetachedJwsSigner::new(
                device_key.clone(),
                format!("did:webvh:zmanaged:managed.example#{}", metadata.device_id),
            ),
            SignEventOptions::new().with_created_at("2026-10-17T00:00:00.000Z".parse().unwrap()),
        )
        .unwrap();
        let submission = EventAdmissionSubmission::new(authored.into_event());
        let original = arkret_canonical::canonical::canonical_json_bytes(&submission).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let target = format!("http://{address}/_arkret/self/events");
        let expected_station = station.clone();
        let expected_metadata = metadata.clone();
        let expected_body = original.clone();
        let expected_method = method.clone();
        // This receiver tests transport signatures and replay identity. It
        // does not fabricate Realm admission, Commit or authorization state.
        let receiver = tokio::spawn(async move {
            let mut nonces = BTreeSet::new();
            let mut originals = BTreeMap::new();
            let mut signatures = BTreeSet::new();
            let policy = SignatureVerificationPolicy::for_scenario(
                HttpSignatureScenario::AppletManagedDeviceV1,
                &["content-digest", "idempotency-key"],
            )
            .unwrap();
            for attempt in 0..=retries {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (line, headers, body) = read_request(&mut stream).await;
                assert_eq!(line, "POST /_arkret/self/events HTTP/1.1");
                assert_eq!(body, expected_body);
                assert_eq!(
                    header(&headers, "destination-service-id"),
                    expected_station.as_str()
                );
                assert!(!headers.iter().any(|(name, _)| matches!(
                    name.as_str(),
                    "authorization" | "dpop" | "source-service-id"
                )));
                let verified = verify_signed_canonical_json_message(
                    "POST",
                    &target,
                    &address.to_string(),
                    "/_arkret/self/events",
                    headers.iter().map(|(name, value)| (name, value)),
                    false,
                    &body,
                    &public_key,
                    &policy,
                    arkret_canonical::Timestamp::now().as_second(),
                )
                .unwrap();
                assert_eq!(verified.signature_input.key_id, expected_method);
                let presented = AppletManagedDeviceMetadata::from_header_value(header(
                    &headers,
                    AppletManagedDeviceMetadata::HEADER,
                ))
                .unwrap();
                assert_eq!(presented, expected_metadata);
                let nonce = &verified.signature_input.nonce;
                assert_eq!(arkret_canonical::base64url_decode(nonce).unwrap().len(), 16);
                assert!(
                    nonces.insert(nonce.clone()),
                    "a consumed HTTP nonce cannot authenticate a retry"
                );
                assert!(signatures.insert(header(&headers, "signature").to_owned()));
                let received: EventAdmissionSubmission = serde_json::from_slice(&body).unwrap();
                let event = &received.event;
                assert_eq!(event.actor_id, expected_metadata.actor_id);
                assert!(
                    event
                        .producer_proof
                        .as_ref()
                        .unwrap()
                        .verification_method
                        .as_str()
                        .ends_with(expected_metadata.device_id.as_str())
                );
                verify_ed25519_detached_jws_proof_with_digest_suite(
                    event.producer_proof.as_ref().unwrap(),
                    &EventProofBuilder::new().envelope_bytes(event).unwrap(),
                    &event.actor_id,
                    &PublicKeyMaterial::Ed25519Raw {
                        bytes: public_key.to_bytes().to_vec(),
                    },
                    arkret_canonical::DigestSuite::Sha256,
                )
                .unwrap();
                let key = header(&headers, "idempotency-key").to_owned();
                if let Some(original) = originals.get(&key) {
                    assert_eq!(original, &body);
                } else {
                    originals.insert(key, body.clone());
                }
                // Altering the stable authorization invalidates the transport signature.
                let mut altered = headers.clone();
                let mut altered_metadata = presented;
                altered_metadata.authorization_event_id =
                    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [84; 32]);
                altered
                    .iter_mut()
                    .find(|(name, _)| {
                        name.eq_ignore_ascii_case(AppletManagedDeviceMetadata::HEADER)
                    })
                    .unwrap()
                    .1 = altered_metadata.to_header_value().unwrap();
                assert!(
                    verify_signed_canonical_json_message(
                        "POST",
                        &target,
                        &address.to_string(),
                        "/_arkret/self/events",
                        altered.iter().map(|(name, value)| (name, value)),
                        false,
                        &body,
                        &public_key,
                        &policy,
                        arkret_canonical::Timestamp::now().as_second()
                    )
                    .is_err()
                );
                let status = if attempt < retries {
                    "503 Service Unavailable"
                } else {
                    "200 OK"
                };
                stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnull").as_bytes()).await.unwrap();
            }
            assert_eq!(nonces.len(), retries + 1);
            assert_eq!(originals.len(), 1);
        });
        let client = Client::builder(url::Url::parse(&format!("http://{address}/")).unwrap())
            .allow_insecure_localhost()
            .timeout(Duration::from_secs(10))
            .retry(
                RetryConfig {
                    base_delay: Duration::from_millis(1),
                    ..RetryConfig::standard(retries)
                }
                .with_jitter(false),
            )
            .build()
            .unwrap()
            .with_managed_device_http_signer(
                metadata,
                station,
                HttpMessageSigner::new(method, device_key),
            )
            .unwrap();
        let answer: Value = client
            .send_operation_with_options(
                Operation::SelfEventsCommandSubmitV1,
                &submission,
                &ClientRequestOptions::new().idempotency_key("same-original-device-event"),
            )
            .await
            .unwrap();
        assert!(answer.is_null());
        receiver.await.unwrap();
        assert_eq!(
            arkret_canonical::canonical::canonical_json_bytes(&submission).unwrap(),
            original
        );
    }
}
#[tokio::test]
async fn managed_device_claim_retries_original_body_with_fresh_transport_nonce() {
    use arkret_models_crypto::{KeyPackagesClaimRequestBody, PeerKeyPackageRequesterAuthorization};
    use ed25519_dalek::Signer as _;
    let key = SigningKey::from_bytes(&[92; 32]);
    let public = key.verifying_key();
    let fingerprint = arkret_canonical::ed25519_pubkey_to_did_key_multibase(public.as_bytes());
    let transport_method = format!("did:key:{fingerprint}#{fingerprint}");
    let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let account = AccountId::new(
        DidCoreId::new("ak:did_core:webvh:zmanaged").unwrap(),
        station.clone(),
    );
    let device = DeviceId::new("ak:device:01964137-0000-7000-8000-000000000092").unwrap();
    let authorization = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [93; 32]);
    let scope = ScopeRef::Realm {
        realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [94; 32],
        )),
    };
    let metadata = AppletManagedDeviceMetadata {
        actor_id: ActorId::realm(
            arkret_wire::RealmActorId::new(
                scope.require_realm_id().unwrap().clone(),
                account.principal_id.clone(),
            )
            .unwrap(),
        ),
        device_id: device.clone(),
        authorization_event_id: authorization.clone(),
        applet_id: AppletId::new("ak:applet:01964137-0000-7000-8000-000000000092").unwrap(),
        effective_scope: scope.clone(),
    };
    let method = format!("did:webvh:zmanaged:managed.example#{device}");
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut entropy = [0u8; 32];
    getrandom::fill(&mut entropy).unwrap();
    let id = arkret_canonical::base64url_encode(entropy);
    let mut body:KeyPackagesClaimRequestBody=serde_json::from_value(json!({
        "claim_request_id":id,"target_actor_id":metadata.actor_id,"requester_actor_id":metadata.actor_id,"intended_scope":scope,"mls_group_id":scope.canonical_mls_group_id().unwrap(),"claim_kind":"realm_membership","required_capabilities":["ak.content.v1"],
        "expires_at":arkret_canonical::format_timestamp_canonical(at+jiff::SignedDuration::from_mins(1)),"target_device_ids":[device],"service_binding":{"source_id":station,"destination_id":station},
        "requester_authorization":{"kind":"realm_device","verification_method":method,"requester_device_id":device,"device_authorize_event_id":authorization,"signed_at":arkret_canonical::format_timestamp_canonical(at),"signature":{"verification_method":method,"signature":"AA"}}
    })).unwrap();
    let input = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &body.unsigned_request(),
        &body.service_binding,
        &body.requester_authorization,
    )
    .unwrap();
    let PeerKeyPackageRequesterAuthorization::RealmDevice { signature, .. } =
        &mut body.requester_authorization
    else {
        unreachable!()
    };
    *signature = arkret_signatures::keypackages::keypackage_signature_from_bytes(
        &method,
        &key.sign(&input).to_bytes(),
    )
    .unwrap();
    body.validate_shape().unwrap();
    let original = arkret_canonical::canonical_json_bytes(&body).unwrap();
    let expected = original.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let expected_metadata = metadata.clone();
    let receiver = tokio::spawn(async move {
        let policy = SignatureVerificationPolicy::for_scenario(
            HttpSignatureScenario::AppletManagedDeviceV1,
            &["content-digest", "idempotency-key"],
        )
        .unwrap();
        // A lost outcome permits only the same signed claim and idempotency key.
        let mut previous_nonce = None;
        for _ in 0..2 {
            let (mut stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
                .await
                .expect("missing managed claim attempt")
                .unwrap();
            let (line, headers, bytes) = read_request(&mut stream).await;
            assert_eq!(line, "POST /_arkret/self/keys/keypackages/claim HTTP/1.1");
            assert_eq!(bytes, expected);
            assert_eq!(header(&headers, "idempotency-key"), id);
            assert!(!headers.iter().any(|(name, _)| matches!(
                name.as_str(),
                "authorization" | "dpop" | "source-service-id"
            )));
            let verified = verify_signed_canonical_json_message(
                "POST",
                &format!("http://{address}/_arkret/self/keys/keypackages/claim"),
                &address.to_string(),
                "/_arkret/self/keys/keypackages/claim",
                headers.iter().map(|(k, v)| (k, v)),
                false,
                &bytes,
                &public,
                &policy,
                arkret_canonical::Timestamp::now().as_second(),
            )
            .unwrap();
            let received: KeyPackagesClaimRequestBody = serde_json::from_slice(&bytes).unwrap();
            let input = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
                &received.unsigned_request(),
                &received.service_binding,
                &received.requester_authorization,
            )
            .unwrap();
            let PeerKeyPackageRequesterAuthorization::RealmDevice {
                verification_method,
                signature,
                ..
            } = &received.requester_authorization
            else {
                unreachable!()
            };
            arkret_signatures::keypackages::verify_keypackage_signing_input(
                public.as_bytes(),
                verification_method.as_str(),
                &input,
                signature,
            )
            .unwrap();
            let metadata = AppletManagedDeviceMetadata::from_header_value(header(
                &headers,
                AppletManagedDeviceMetadata::HEADER,
            ))
            .unwrap();
            assert_eq!(metadata, expected_metadata);
            let nonce = verified.signature_input.nonce;
            assert_eq!(
                arkret_canonical::base64url_decode(&nonce).unwrap().len(),
                16
            );
            assert_ne!(previous_nonce.as_ref(), Some(&nonce));
            previous_nonce = Some(nonce);
            let status = "503 Service Unavailable";
            stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/problem+json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").as_bytes()).await.unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(300), listener.accept())
                .await
                .is_err()
        );
    });
    let client = Client::builder(url::Url::parse(&format!("http://{address}/")).unwrap())
        .allow_insecure_localhost()
        .timeout(Duration::from_secs(10))
        .retry(
            RetryConfig {
                base_delay: Duration::from_millis(1),
                ..RetryConfig::standard(1)
            }
            .with_jitter(false),
        )
        .build()
        .unwrap()
        .with_managed_device_http_signer(
            metadata,
            station,
            HttpMessageSigner::new(transport_method, key),
        )
        .unwrap();
    assert!(matches!(
        client.keypackages_claim(&body).await,
        Err(crate::Error::Api { status: 503, .. })
    ));
    receiver.await.unwrap();
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&body).unwrap(),
        original
    );
}
