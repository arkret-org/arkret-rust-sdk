use arkret_models_crypto::{
    KeyPackageConsumeReceipt, KeyPackageConsumeReceiptProjection, KeyPackageConsumeSigningKey,
};
use serde_json::json;

use super::*;
use crate::ClientBuilder;

fn consume_fixture() -> KeyPackageConsumeReceipt {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    serde_json::from_value(
        fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["case_id"] == "consume_receipt_single_source_coordinates")
            .unwrap()["signed_receipt"]
            .clone(),
    )
    .unwrap()
}

fn make_response(
    receipt: &mut KeyPackageConsumeReceipt,
    method: &str,
) -> KeyPackagesConsumeResponseBody {
    let seed = [71; 32];
    let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
    receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &seed,
        method,
        &receipt.canonical_signing_bytes().unwrap(),
    )
    .unwrap();
    KeyPackagesConsumeResponseBody {
        consume_receipt: KeyPackageConsumeReceiptProjection::from_receipt(receipt),
        consume_signing_key: KeyPackageConsumeSigningKey {
            verification_method: arkret_wire::DidUrl::new(method).unwrap(),
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(signer.verifying_key().as_bytes()),
            )
            .unwrap(),
        },
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn invalid_consume_request_fails_before_transport() {
    let client = ClientBuilder::new(Url::parse("http://127.0.0.1:1/").unwrap())
        .allow_insecure_localhost()
        .retry(crate::RetryConfig::disabled())
        .build()
        .unwrap();
    let receipt = consume_fixture();
    let mut request = receipt.recipient_durable_receipt;
    request.domain = receipt.domain;
    let expected = request.validate_shape().unwrap_err();
    assert!(matches!(
        client.keypackages_consume(&request).await,
        Err(Error::Protocol(message)) if message == expected
    ));
}

#[test]
fn compact_consume_response_binds_frozen_request_station_and_response_key() {
    let mut receipt = consume_fixture();
    let request = receipt.recipient_durable_receipt.clone();
    let method = receipt.signature.kid.to_string();
    let response = make_response(&mut receipt, &method);
    verify_consume_response(&request, &response).unwrap();
    let mut changed = request.clone();
    changed.mls_epoch += 1;
    assert!(verify_consume_response(&changed, &response).is_err());
    let mut wrong_key = response.clone();
    wrong_key.consume_signing_key.public_key_base64url =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0; 32])).unwrap();
    assert!(verify_consume_response(&request, &wrong_key).is_err());
    let mut wrong_method = response;
    wrong_method.consume_signing_key.verification_method =
        arkret_wire::DidUrl::new(format!("{method}-other")).unwrap();
    assert!(verify_consume_response(&request, &wrong_method).is_err());
    let foreign = make_response(&mut receipt, "did:web:foreign.example#key");
    assert!(verify_consume_response(&request, &foreign).is_err());
}

#[test]
fn realm_consume_replay_keeps_original_claim_station_and_first_consume_key() {
    use arkret_wire::{ActorId, DeviceId, DidCoreId, DidUrl, Hash, RealmActorId};

    let mut receipt = consume_fixture();
    let request = &mut receipt.recipient_durable_receipt;
    let actor = RealmActorId::new(
        request.effective_scope.require_realm_id().unwrap().clone(),
        arkret_wire::BotId::new("ak:bot:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB").unwrap(),
    )
    .unwrap();
    let method = DidUrl::new("did:webvh:zRealmActorFixture:applet.example#runtime").unwrap();
    request.recipient = arkret_models_crypto::RecipientMlsDurableSigner::RealmDevice {
        recipient_actor_id: ActorId::realm(actor),
        recipient_device_id: DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001")
            .unwrap(),
        device_verification_method: method.clone(),
    };
    request.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[43; 32],
        method.as_str(),
        &request.canonical_signing_bytes().unwrap(),
    )
    .unwrap();
    request.validate_shape().unwrap();
    receipt.request_digest =
        Hash::new(arkret_canonical::canonical_sha256(&request).unwrap()).unwrap();
    let frozen = request.clone();
    // The authenticated route and historical authority are checked by the caller.
    // This layer verifies the exact compact projection against the frozen request.
    let response = make_response(&mut receipt, "did:web:g2.example#key");
    let wire = serde_json::to_value(&response).unwrap();
    assert_eq!(wire.as_object().unwrap().len(), 2);
    assert_eq!(wire["consume_receipt"].as_object().unwrap().len(), 4);
    let mut replay: KeyPackagesConsumeResponseBody = serde_json::from_value(wire).unwrap();
    verify_consume_response(&frozen, &replay).unwrap();
    assert_eq!(
        replay
            .consume_receipt
            .reconstruct(frozen.clone())
            .unwrap()
            .canonical_signing_bytes()
            .unwrap(),
        receipt.canonical_signing_bytes().unwrap()
    );
    let mut rewritten = frozen.clone();
    rewritten.recipient_id = DidCoreId::new("ak:did_core:web:g3.example").unwrap();
    assert!(verify_consume_response(&rewritten, &replay).is_err());
    let replacement = ed25519_dalek::SigningKey::from_bytes(&[72; 32]);
    replay.consume_signing_key.public_key_base64url = arkret_wire::Base64UrlString::new(
        arkret_canonical::base64url_encode(replacement.verifying_key().as_bytes()),
    )
    .unwrap();
    assert!(verify_consume_response(&frozen, &replay).is_err());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn blob_get_and_head_use_separate_body_and_error_contracts() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let other_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_location = format!(
        "http://{}/forbidden?token=short-secret",
        other_origin.local_addr().unwrap()
    );
    let foreign_redirect = format!(
        "HTTP/1.1 308 Permanent Redirect\r\nLocation: {other_location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let ok_with_location = format!(
        "HTTP/1.1 200 OK\r\nLocation: {other_location}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    );
    let task = tokio::spawn(async move {
        for (method, response) in [
            (
                "HEAD",
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 17\r\nConnection: close\r\n\r\n",
            ),
            (
                "HEAD",
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nConnection: close\r\n\r\n",
            ),
            (
                "GET",
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: /forbidden?token=short-secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            ("GET", foreign_redirect.as_str()),
            ("GET", ok_with_location.as_str()),
            (
                "GET",
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-1/4\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            ),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            while !raw.ends_with(b"\r\n\r\n") {
                raw.push(stream.read_u8().await.unwrap());
            }
            let request = String::from_utf8(raw).unwrap().to_ascii_lowercase();
            assert!(request.starts_with(&format!(
                    "{} /_arkret/self/blobs/{}",
                    method.to_ascii_lowercase(),
                    BlobRef::from_bytes(b"formal Blob transport fixture")
                        .as_str()
                        .to_ascii_lowercase()
                )));
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    let client = ClientBuilder::new(Url::parse(&base).unwrap())
        .allow_insecure_localhost()
        .retry(crate::RetryConfig::disabled())
        .build()
        .unwrap();
    let blob = BlobRef::from_bytes(b"formal Blob transport fixture");
    let options = ClientRequestOptions::new();
    let headers = client
        .blob_head(&blob, Some("media_inline"), &options)
        .await
        .unwrap();
    assert_eq!(headers["content-type"], "application/octet-stream");
    assert!(matches!(
        client.blob_head(&blob, None, &options).await,
        Err(Error::HeadStatus {
            status: 429,
            retry_after_ms: Some(5000),
            ..
        })
    ));
    for status in [307, 308] {
        let redirect = client.blob_download(&blob, None).await.unwrap_err();
        assert!(
            matches!(redirect, Error::Protocol(ref message) if message.contains(&status.to_string()))
        );
        assert!(!format!("{redirect:?}").contains("short-secret"));
    }
    assert_eq!(client.blob_download(&blob, None).await.unwrap(), b"ok");
    let range = BlobDownloadOptions::new().range("bytes=0-1");
    let partial = client
        .blob_download_response_with_options(&blob, &range, &options)
        .await
        .unwrap();
    assert_eq!(partial.status(), 206);
    assert_eq!(partial.headers()["content-range"], "bytes 0-1/4");
    assert_eq!(partial.bytes().await.unwrap().as_ref(), b"ok");
    task.await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), other_origin.accept())
            .await
            .is_err()
    );
}

#[test]
fn resumable_metadata_values_use_standard_base64() {
    assert_eq!(b64_metadata_value("file_transfer"), "ZmlsZV90cmFuc2Zlcg==");
    assert_eq!(b64_metadata_value("true"), "dHJ1ZQ==");
}

#[tokio::test]
async fn ciphertext_uploads_reject_plaintext_metadata_before_transport() {
    use arkret_models_collaboration::objects::blob::BlobStorageEncryptionScheme;
    let client = ClientBuilder::new(Url::parse("https://server.example/").unwrap())
        .build()
        .unwrap();
    let encryption = Some(BlobStorageEncryption {
        scheme: BlobStorageEncryptionScheme::StreamV1,
    });
    let metadata = BlobUploadMetadata {
        scope_ref: None,
        content_digest: None,
        size_bytes: 1,
        media_type: Some("image/png".to_owned()),
        filename: None,
        encryption,
    };
    assert!(matches!(
        client.blob_upload_bytes(&metadata, vec![0]).await,
        Err(Error::Protocol(_))
    ));
    for options in [
        BlobResumableUploadOptions::new(encryption).metadata("media_type", "image/png"),
        BlobResumableUploadOptions::new(encryption).metadata("filename", "private.png"),
        BlobResumableUploadOptions::new(None).metadata("purpose", "file_transfer"),
        BlobResumableUploadOptions::new(None).metadata("encryption", "null"),
    ] {
        assert!(matches!(
            client
                .blob_upload_resumable(
                    Url::parse("https://server.example/uploads").unwrap(),
                    &[0],
                    &options
                )
                .await,
            Err(Error::Protocol(_))
        ));
    }
}

#[test]
fn resumable_upload_base_url_requires_feature_and_operation() {
    let mut description: ServiceDescribe = serde_json::from_value(json!({
        "protocol_version": "1.0",
        "service_kind": "station",
        "service_id": "ak:did_core:web:server.local",
        "service_resolution": {
            "did": "did:web:server.local",
            "method_history_head": "sha256:fixture",
            "version_id": "fixture-v1"
        },
        "trust_domain": "ak:trust_domain:server.local",
        "supported_profiles": [],
        "supported_operation_bundles": [
            "ak.operation_bundle.station.tus_upload.v1"
        ],
        "transport_bindings": [{
            "kind": "http_json",
            "base_url": "https://server.local",
            "extension_profile_required": null
        }, {
            "kind": "tus",
            "base_url": "https://server.example/uploads/",
            "extension_profile_required": null,
            "tus_version": ["1.0.0"],
            "tus_extensions": ["creation"]
        }],
        "supported_features": [RESUMABLE_UPLOAD_FEATURE],
        "authentication_metadata": {"methods": []},
        "limits": {},
        "plaintext_visibility": {"data_classes": [], "max_visibility": "none"},
        "verified_profiles": [],
        "interop_surfaces": [],
        "development_only": false,
        "rate_limit_policy": {"policy_tag": "1", "entries": []}
    }))
    .unwrap();

    assert_eq!(
        blob_resumable_upload_base_url(&description)
            .map(|url| url.to_string())
            .as_deref(),
        Some("https://server.example/uploads/")
    );

    description.supported_features.clear();
    assert!(blob_resumable_upload_base_url(&description).is_none());
}

#[test]
fn resumable_requests_reject_cross_origin_and_unapproved_plaintext_localhost() {
    let client = ClientBuilder::new(Url::parse("https://server.example/").unwrap())
        .build()
        .unwrap();
    assert!(
        client
            .tus_request(
                Method::POST,
                Url::parse("https://attacker.example/uploads").unwrap(),
            )
            .is_err()
    );
    assert!(
        client
            .tus_request(
                Method::POST,
                Url::parse("http://127.0.0.1:9999/uploads").unwrap(),
            )
            .is_err()
    );

    let local = ClientBuilder::new(Url::parse("http://127.0.0.1:8787/").unwrap())
        .allow_insecure_localhost()
        .build()
        .unwrap();
    assert!(
        local
            .tus_request(
                Method::POST,
                Url::parse("http://127.0.0.1:8787/uploads").unwrap(),
            )
            .is_ok()
    );
}
