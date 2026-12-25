//! Push gateway endpoint methods on [`Client`].

use arkret_push::{
    PushNotifyRequestBody, PushNotifyResponseBody, PushRegisterDeviceRequestBody,
    PushRegisterDeviceResponseBody, PushRegistrationHandoffRequestBody,
    PushRegistrationHandoffResponseBody, validate_push_notify_contract_shape,
};
use arkret_signatures::http_signature::HttpSignatureScenario;
use arkret_wire::{DidCoreId, ServiceOperationId as Operation};
use reqwest::header::CONTENT_TYPE;

use crate::{
    Client, Error, HEADER_DESTINATION_SERVICE_ID, HEADER_IDEMPOTENCY_KEY, HEADER_SOURCE_SERVICE_ID,
    Result,
};

impl Client {
    fn require_push_holder(&self) -> Result<()> {
        if matches!(&self.auth, Some(crate::Auth::Dpop(auth)) if auth.access_token().is_some_and(|value| !value.trim().is_empty()))
        {
            return Ok(());
        }
        Err(Error::Protocol(
            "push registration requires a DPoP-bound account grant".into(),
        ))
    }

    pub async fn push_register_device(
        &self,
        request: &PushRegisterDeviceRequestBody,
    ) -> Result<PushRegisterDeviceResponseBody> {
        self.require_push_holder()?;
        let expected = request.expected_response_revision()?;
        let response: PushRegisterDeviceResponseBody = self
            .send_operation(
                Operation::EdgePushDeviceRegistrationCommandRegisterV1,
                request,
            )
            .await?;
        if response.revision != expected || response.accepted_event_id != request.event.event_id {
            return Err(Error::Protocol(
                "push response differs from signed device event".into(),
            ));
        }
        Ok(response)
    }

    /// Unregister one exact installation, including a retry after a lost 204.
    pub async fn push_unregister_device(
        &self,
        request: &arkret_push::PushUnregisterDeviceRequestBody,
    ) -> Result<()> {
        self.require_push_holder()?;
        request.validate()?;
        let builder = self.canonical_json_body(
            self.operation_request(Operation::EdgePushDeviceRegistrationCommandUnregisterV1)?,
            request,
        )?;
        let response = self.send_response(builder).await?;
        if response.status() != reqwest::StatusCode::NO_CONTENT
            || !crate::client_internals::read_body_limited(response, 1024)
                .await?
                .is_empty()
        {
            return Err(Error::Protocol(
                "push unregister requires an empty HTTP 204".into(),
            ));
        }
        Ok(())
    }

    /// Send a notify from the exact Station that owns the public Gateway registration.
    ///
    /// The idempotency key is stable for one canonical request body. The SDK
    /// signs the key, source/destination identities and body digest under the
    /// registered service-to-service scenario on every transport attempt.
    pub async fn push_notify(
        &self,
        request: &PushNotifyRequestBody,
        idempotency_key: &str,
        source_station_id: &DidCoreId,
        destination_gateway_id: &DidCoreId,
    ) -> Result<PushNotifyResponseBody> {
        validate_push_notify_contract_shape(request).map_err(Error::Protocol)?;
        crate::client_internals::validate_header_value(HEADER_IDEMPOTENCY_KEY, idempotency_key)?;
        let body = arkret_canonical::canonical::canonical_json_bytes(request)?;
        let builder = self
            .service_request(Operation::EdgePushCommandNotifyV1)?
            .header(HEADER_IDEMPOTENCY_KEY, idempotency_key)
            .header(HEADER_SOURCE_SERVICE_ID, source_station_id.as_str())
            .header(
                HEADER_DESTINATION_SERVICE_ID,
                destination_gateway_id.as_str(),
            )
            .header(CONTENT_TYPE, "application/json")
            .body(body);
        let response: PushNotifyResponseBody = self
            .send_json_protocol_replay_safe_for_scenario(
                builder,
                HttpSignatureScenario::ServiceToServiceV1,
            )
            .await?;
        response
            .validate_for_request(request)
            .map_err(Error::Protocol)?;
        Ok(response)
    }

    /// Apply one complete active or revoked registration desired state to a
    /// trusted public Push Gateway.
    ///
    /// The client must be configured with [`crate::HttpMessageSigner`]. The
    /// call is signed with the generated service-to-service RFC 9421 scenario,
    /// including the exact source/destination service identities and body
    /// digest. Its body-owned registration identity makes exact transport
    /// replay safe under the operation registry contract.
    pub async fn push_apply_registration(
        &self,
        request: &PushRegistrationHandoffRequestBody,
        source_station_id: &DidCoreId,
        destination_gateway_id: &DidCoreId,
    ) -> Result<PushRegistrationHandoffResponseBody> {
        request.validate()?;
        let body = arkret_canonical::canonical::canonical_json_bytes(request)?;
        let builder = self
            .service_request(Operation::EdgePushRegistrationCommandApplyV1)?
            .header(HEADER_SOURCE_SERVICE_ID, source_station_id.as_str())
            .header(
                HEADER_DESTINATION_SERVICE_ID,
                destination_gateway_id.as_str(),
            )
            .header(CONTENT_TYPE, "application/json")
            .body(body);
        self.send_json_protocol_replay_safe_for_scenario(
            builder,
            HttpSignatureScenario::ServiceToServiceV1,
        )
        .await
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use arkret_push::{PushRegistrationHandoffState, PushRegistrationInstallationReceipt};
    use arkret_signatures::http_signature::{
        SignatureVerificationPolicy, verify_signed_http_message,
    };
    use arkret_wire::{Audience, DidUrl, Hash, PayloadProof};
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use url::Url;

    use super::*;
    use crate::{Auth, HttpMessageSigner};

    fn active_request() -> PushRegistrationHandoffRequestBody {
        serde_json::from_value(json!({
            "push_registration_handle": "registration_0123456789abcdef",
            "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "state": "active",
            "push_key": "provider-secret",
            "platform": "apns",
            "visible_notification_opted_in": false
        }))
        .unwrap()
    }

    fn notify_request() -> PushNotifyRequestBody {
        serde_json::from_value(json!({
                "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
                "wakeup_kind": "message",
                "devices": [{"push_registration_handle": "registration_0123456789abcdef"}]
        }))
        .unwrap()
    }

    fn outcome(
        request: &PushRegistrationHandoffRequestBody,
        source: &DidCoreId,
        destination: &DidCoreId,
    ) -> PushRegistrationHandoffResponseBody {
        let stored_at = "2026-09-20T12:34:56Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let mut receipt = PushRegistrationInstallationReceipt {
            push_registration_handle: request.push_registration_handle().clone(),
            push_target_id: request.push_target_id().clone(),
            state: PushRegistrationHandoffState::Active,
            request_digest: request.request_digest().unwrap(),
            source_station_id: source.clone(),
            destination_gateway_id: destination.clone(),
            stored_at,
            proof: PayloadProof {
                verification_method: DidUrl::new("did:web:gateway.example#push-receipt-key")
                    .unwrap(),
                payload_digest: Some(Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap()),
                created_at: stored_at,
                domain: None,
                audience: Some(Audience::Single(source.as_str().to_owned())),
                proof_purpose: None,
                signature: Some("A".repeat(86)),
            },
        };
        receipt.proof.payload_digest = Some(receipt.expected_payload_digest().unwrap());
        PushRegistrationHandoffResponseBody { receipt }
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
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

    #[tokio::test]
    async fn exact_unregistration_requires_grant_and_no_content() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = Url::parse(&format!("http://{addr}/")).unwrap();
        let intent = arkret_push::models_push::PushUnregisterDeviceIntent {
            push_registration_handle: active_request().push_registration_handle().clone(),
        };
        let digest = intent.registration_intent_digest().unwrap();
        let device =
            arkret_wire::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").unwrap();
        let account = arkret_wire::AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        );
        let realm_id = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [4; 32],
        ));
        let created_at = arkret_canonical::Timestamp::now();
        let mut event=arkret_wire::test_support::raw_event_for_actor_at("ak.device.push_route",arkret_wire::ScopeRef::Realm{realm_id},arkret_wire::ActorId::account(account.clone()),json!({"account_id":account,"device_id":device,"push_route":"gateway:test","expected_server_revision":"1","registration_intent_digest":digest,"revoked":true}),created_at).unwrap();
        event.producer_proof = Some(arkret_wire::ProducerEventProof {
            verification_method: DidUrl::new(format!("did:web:alice.example#{device}")).unwrap(),
            created_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: Some(arkret_wire::test_support::structural_only_event_signature(
                &digest,
            )),
        });
        let request = intent.with_event(event);
        let bare = Client::builder(base.clone())
            .allow_insecure_localhost()
            .auth(Auth::Bearer("bearer".to_owned()))
            .build()
            .unwrap();
        assert!(matches!(
            bare.push_unregister_device(&request).await,
            Err(Error::Protocol(_))
        ));
        let capture = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let raw = read_http_request(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(raw).unwrap()
        });
        let client = Client::builder(base)
            .allow_insecure_localhost()
            .auth(Auth::Dpop(crate::DpopAuth::with_dpop_token(
                "grant",
                |_| Ok("proof.jwt".into()),
            )))
            .build()
            .unwrap();
        client.push_unregister_device(&request).await.unwrap();
        let raw = capture.await.unwrap();
        assert!(raw.contains("authorization: DPoP grant"));
        assert!(raw.contains("dpop: proof.jwt"));
        assert_eq!(
            raw.split_once("\r\n\r\n").unwrap().1,
            String::from_utf8(arkret_canonical::canonical_json_bytes(&request).unwrap()).unwrap()
        );
    }

    #[tokio::test]
    async fn apply_registration_uses_registered_service_signature_scenario() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let request = active_request();
        let source = DidCoreId::new("ak:did_core:web:source.example").unwrap();
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let response_body =
            serde_json::to_string(&outcome(&request, &source, &destination)).unwrap();
        let capture = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let raw = read_http_request(&mut socket).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.shutdown().await.ok();
            raw
        });

        let signing_key = SigningKey::from_bytes(&[71; 32]);
        let client = Client::builder(Url::parse(&format!("http://{addr}/")).unwrap())
            .allow_insecure_localhost()
            .http_message_signer(HttpMessageSigner::new(
                "did:web:source.example#service-key",
                signing_key.clone(),
            ))
            .auth(Auth::Bearer("must-not-forward-user-session".to_owned()))
            .build()
            .unwrap();
        let received = client
            .push_apply_registration(&request, &source, &destination)
            .await
            .unwrap();
        assert_eq!(
            received.receipt.request_digest,
            request.request_digest().unwrap()
        );

        let raw = capture.await.unwrap();
        let header_end = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        let head = std::str::from_utf8(&raw[..header_end]).unwrap();
        let body = &raw[header_end + 4..];
        let mut lines = head.lines();
        assert_eq!(
            lines.next().unwrap(),
            "POST /_arkret/edge/push/registrations/apply HTTP/1.1"
        );
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
            .collect::<Vec<_>>();
        let header = |name: &str| {
            headers
                .iter()
                .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
                .unwrap()
        };
        assert_eq!(header(HEADER_SOURCE_SERVICE_ID), source.as_str());
        assert_eq!(header(HEADER_DESTINATION_SERVICE_ID), destination.as_str());
        assert!(
            headers
                .iter()
                .all(|(name, _)| !name.eq_ignore_ascii_case("authorization")),
            "Gateway handoff must not forward account-client authorization"
        );

        let policy = SignatureVerificationPolicy::for_scenario(
            HttpSignatureScenario::ServiceToServiceV1,
            &["content-digest"],
        )
        .unwrap();
        verify_signed_http_message(
            "POST",
            &format!("http://{addr}/_arkret/edge/push/registrations/apply"),
            &addr.to_string(),
            "/_arkret/edge/push/registrations/apply",
            headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
            body,
            &signing_key.verifying_key(),
            &policy,
            arkret_canonical::Timestamp::now().as_second(),
        )
        .unwrap();
        let decoded: PushRegistrationHandoffRequestBody = serde_json::from_slice(body).unwrap();
        assert_eq!(decoded, request);
    }

    #[tokio::test]
    async fn apply_registration_fails_closed_without_http_message_signer() {
        let client = Client::builder(Url::parse("http://127.0.0.1:9/").unwrap())
            .allow_insecure_localhost()
            .build()
            .unwrap();
        let error = client
            .push_apply_registration(
                &active_request(),
                &DidCoreId::new("ak:did_core:web:source.example").unwrap(),
                &DidCoreId::new("ak:did_core:web:gateway.example").unwrap(),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("requires an HttpMessageSigner"));
    }

    #[tokio::test]
    async fn notify_binds_idempotency_and_exact_service_identities_in_signature() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let request = notify_request();
        let source = DidCoreId::new("ak:did_core:web:source.example").unwrap();
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let target = request.notification.push_target_id.clone().unwrap();
        let device = request.notification.devices[0]
            .push_registration_handle
            .clone();
        let response_body = serde_json::to_string(&PushNotifyResponseBody {
            push_target_id: target.clone(),
            outcomes: vec![arkret_push::PushGatewaySubmissionOutcome::accepted(device)],
        })
        .unwrap();
        let capture = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let raw = read_http_request(&mut socket).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.shutdown().await.ok();
            raw
        });
        let signing_key = SigningKey::from_bytes(&[72; 32]);
        let client = Client::builder(Url::parse(&format!("http://{addr}/")).unwrap())
            .allow_insecure_localhost()
            .http_message_signer(HttpMessageSigner::new(
                "did:web:source.example#service-key",
                signing_key.clone(),
            ))
            .auth(Auth::Bearer("must-not-forward-user-session".to_owned()))
            .build()
            .unwrap();
        let received = client
            .push_notify(&request, "notify-attempt-1", &source, &destination)
            .await
            .unwrap();
        assert_eq!(received.push_target_id, target);
        let raw = capture.await.unwrap();
        let header_end = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        let head = std::str::from_utf8(&raw[..header_end]).unwrap();
        let body = &raw[header_end + 4..];
        assert_eq!(
            head.lines().next().unwrap(),
            "POST /_arkret/edge/push/notify HTTP/1.1"
        );
        let headers = head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
            .collect::<Vec<_>>();
        let header = |name: &str| {
            headers
                .iter()
                .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
                .unwrap()
        };
        assert_eq!(header(HEADER_IDEMPOTENCY_KEY), "notify-attempt-1");
        assert_eq!(header(HEADER_SOURCE_SERVICE_ID), source.as_str());
        assert_eq!(header(HEADER_DESTINATION_SERVICE_ID), destination.as_str());
        assert!(
            headers
                .iter()
                .all(|(name, _)| !name.eq_ignore_ascii_case("authorization"))
        );
        let policy = SignatureVerificationPolicy::for_scenario(
            HttpSignatureScenario::ServiceToServiceV1,
            &["content-digest", "idempotency-key"],
        )
        .unwrap();
        verify_signed_http_message(
            "POST",
            &format!("http://{addr}/_arkret/edge/push/notify"),
            &addr.to_string(),
            "/_arkret/edge/push/notify",
            headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
            body,
            &signing_key.verifying_key(),
            &policy,
            arkret_canonical::Timestamp::now().as_second(),
        )
        .unwrap();
        let mut changed_headers = headers.clone();
        changed_headers
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(HEADER_IDEMPOTENCY_KEY))
            .unwrap()
            .1 = "different-attempt".to_owned();
        assert!(
            verify_signed_http_message(
                "POST",
                &format!("http://{addr}/_arkret/edge/push/notify"),
                &addr.to_string(),
                "/_arkret/edge/push/notify",
                changed_headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
                body,
                &signing_key.verifying_key(),
                &policy,
                arkret_canonical::Timestamp::now().as_second(),
            )
            .is_err(),
            "changing Idempotency-Key must invalidate the service signature"
        );
        let decoded: PushNotifyRequestBody = serde_json::from_slice(body).unwrap();
        assert_eq!(
            serde_json::to_value(decoded).unwrap(),
            serde_json::to_value(request).unwrap()
        );
    }

    #[tokio::test]
    async fn notify_rejects_missing_key_or_service_signer_before_network() {
        let client = Client::builder(Url::parse("http://127.0.0.1:9/").unwrap())
            .allow_insecure_localhost()
            .build()
            .unwrap();
        let source = DidCoreId::new("ak:did_core:web:source.example").unwrap();
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let request = notify_request();
        let missing_key = client
            .push_notify(&request, "", &source, &destination)
            .await
            .unwrap_err();
        assert!(missing_key.to_string().contains("Idempotency-Key"));
        let missing_signer = client
            .push_notify(&request, "notify-attempt-1", &source, &destination)
            .await
            .unwrap_err();
        assert!(
            missing_signer
                .to_string()
                .contains("requires an HttpMessageSigner")
        );
    }
}
