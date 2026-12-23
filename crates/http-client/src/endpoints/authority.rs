//! Authority-commit submission, replication, discovery, and handoff methods.

use arkret_identity::VerifiedSubmission;
use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
};
use arkret_models_kernel::authority_commit::{
    AuthorityRealmAuthorityHandoffRequestBody, PeerStreamScanResponseBody,
    SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
};
use arkret_wire::{
    RealmAuthorityBundle, RealmAuthorityBundleRequestBody, RealmAuthorityHandoff, RealmId,
    RealmStreamPage, ServiceOperationId as Operation, StreamScanRequestBody,
    StreamScanResponseBody,
};

use crate::request::bind;
use crate::{Client, ClientRequestOptions, Error, Result};

fn authority_options(
    options: &ClientRequestOptions,
    key: Option<arkret_wire::UuidV7>,
) -> Result<ClientRequestOptions> {
    let expected = key.map(|key| key.as_uuid().to_string());
    if options.idempotency_key.is_some() && options.idempotency_key != expected {
        return Err(Error::Protocol(
            "Idempotency-Key conflicts with the frozen submission".into(),
        ));
    }
    Ok(ClientRequestOptions {
        idempotency_key: expected,
        ..options.clone()
    })
}

impl Client {
    /// Discover a bounded page from a frozen caller-visible stream enumeration.
    pub async fn realm_streams_page(
        &self,
        realm_id: &RealmId,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<RealmStreamPage> {
        if !(1..=500).contains(&limit) {
            return Err(Error::Protocol(
                "stream discovery limit must be 1..=500".to_owned(),
            ));
        }
        let mut query = vec![("limit", limit.to_string())];
        if let Some(cursor) = cursor {
            query.push(("cursor", cursor.to_owned()));
        }
        let request = self
            .operation_request(bind(Operation::SelfRealmStreamReadListV1, realm_id)?)?
            .query(&query);
        let page: RealmStreamPage = self.send_json(request).await?;
        page.validate(realm_id)?;
        if page.streams.len() > usize::from(limit) {
            return Err(Error::Protocol(
                "stream discovery response differs from the request".to_owned(),
            ));
        }
        Ok(page)
    }

    /// Submit a producer-signed Event, or an atomic MLS Commit + Welcome set,
    /// to the current Realm governance Station.
    pub async fn submit_to_realm_authority(
        &self,
        request: &VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
        options: &ClientRequestOptions,
    ) -> Result<SelfAuthoritySubmitResponseBody> {
        request.validate()?;
        let outcome: SelfAuthoritySubmitResponseBody = self
            .send_operation_with_options(
                Operation::SelfEventsCommandSubmitV1,
                &request.http_body(),
                &authority_options(options, request.http_idempotency_key())?,
            )
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Submit one explicitly discriminated peer Event ingress branch.
    pub async fn submit_to_peer_authority(
        &self,
        request: &VerifiedSubmission<PeerAuthoritySubmitRequestBody>,
        options: &ClientRequestOptions,
    ) -> Result<PeerAuthoritySubmitResponseBody> {
        arkret_identity::PublicationRequest::validate_publication_shape(request.wire())?;
        let outcome: PeerAuthoritySubmitResponseBody = self
            .send_operation_with_options(
                Operation::PeerEventsCommandSubmitV1,
                &request.http_body(),
                &authority_options(options, request.http_idempotency_key())?,
            )
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Read one authorized independent Realm or Sidecar stream.
    pub async fn scan_commit_stream(
        &self,
        request: &StreamScanRequestBody,
    ) -> Result<StreamScanResponseBody> {
        request.validate()?;
        // This API returns originals for independent producer and audit checks.
        let builder = self
            .operation_request(Operation::SelfCommittedEventReadScanV1)?
            .query(&[("include_authority_signatures", "true")]);
        let outcome: StreamScanResponseBody = self
            .send_json(self.canonical_json_body(builder, request)?)
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Receive original peer rows and frozen facts. Caller independently authenticates every
    /// original.
    pub async fn scan_peer_commit_stream(
        &self,
        request: &StreamScanRequestBody,
        options: &ClientRequestOptions,
    ) -> Result<PeerStreamScanResponseBody> {
        request.validate()?;
        let outcome: PeerStreamScanResponseBody = self
            .send_operation_with_options(Operation::PeerCommittedEventReadScanV1, request, options)
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Fetch the signed project heads for the destination Station. The receiver verifies
    /// the original signature and reconciles the result with the continuous local cut.
    pub async fn project_head_freshness(
        &self,
        request: &arkret_models_kernel::authority_commit::ProjectHeadQuery,
        governance: &arkret_wire::DidCoreId,
        destination: &arkret_wire::DidCoreId,
        options: &ClientRequestOptions,
    ) -> Result<arkret_models_kernel::authority_commit::ProjectHeadFreshness> {
        request.validate()?;
        let result: arkret_models_kernel::authority_commit::ProjectHeadFreshness = self
            .send_operation_with_options(Operation::PeerCommittedEventReadScanV1, request, options)
            .await?;
        result.validate_for_request(
            request,
            governance,
            destination,
            arkret_canonical::Timestamp::now(),
        )?;
        Ok(result)
    }

    /// Resolve the nonce-bound genesis-to-current authority chain.
    pub async fn realm_authority_bundle(
        &self,
        request: &RealmAuthorityBundleRequestBody,
    ) -> Result<RealmAuthorityBundle> {
        request.validate()?;
        let builder = self.canonical_json_body(
            self.public_request(Operation::OpenRealmAuthorityBundleReadResolveV1)?,
            request,
        )?;
        let started = web_time::Instant::now();
        let outcome: RealmAuthorityBundle = self.send_json(builder).await?;
        let assertion = &outcome.current_assertion;
        arkret_wire::ProtocolTimeToleranceScenario::RealmCurrentAssertion
            .remaining(
                assertion.signature.created_at,
                assertion.expires_at,
                arkret_canonical::Timestamp::now(),
                started.elapsed(),
            )
            .ok_or_else(|| Error::Protocol("authority request expired".into()))?;
        outcome.validate_for_request(request, arkret_canonical::Timestamp::now())?;
        Ok(outcome)
    }

    /// Install a planned handoff after importing the complete private stream
    /// head manifest and the signed typed snapshot.
    pub async fn install_realm_authority_handoff(
        &self,
        request: &AuthorityRealmAuthorityHandoffRequestBody,
        options: &ClientRequestOptions,
    ) -> Result<RealmAuthorityHandoff> {
        request.validate_shape()?;
        let outcome: RealmAuthorityHandoff = self
            .send_operation_with_options(
                Operation::PeerRealmAuthorityCommandHandoffV1,
                request,
                options,
            )
            .await?;
        outcome.validate_shape()?;
        if outcome != request.handoff {
            return Err(Error::Protocol(
                "authority handoff response changed the installed handoff".to_owned(),
            ));
        }
        Ok(outcome)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn stream_discovery_uses_registered_operation_and_validates_limit() {
        let realm_id: RealmId = "ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO"
            .parse()
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let body = serde_json::to_string(&RealmStreamPage {
            streams: vec![],
            next_cursor: None,
            has_more: false,
        })
        .unwrap();
        let captured = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = [0u8; 4096];
            let count = stream.read(&mut bytes).await.unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&bytes[..count]).to_ascii_lowercase()
        });
        let client = Client::builder(url::Url::parse(&format!("http://{address}/")).unwrap())
            .allow_insecure_localhost()
            .build()
            .unwrap();
        assert!(
            client
                .realm_streams_page(&realm_id, None, 501)
                .await
                .is_err()
        );
        let token = "ak:cursor:AAAAAAAAAAAAAAAAAAAAAA";
        assert!(
            client
                .realm_streams_page(&realm_id, Some(token), 37)
                .await
                .unwrap()
                .streams
                .is_empty()
        );
        let captured = captured.await.unwrap();
        assert!(!captured.to_ascii_lowercase().contains("arkret-operation:"));
        assert!(captured.contains("limit=37"));
        assert!(captured.contains("cursor=ak%3acursor%3a"));
        assert!(captured.starts_with(
            &format!("get /_arkret/self/realms/{realm_id}/streams?").to_ascii_lowercase()
        ));
    }

    #[tokio::test]
    async fn routed_open_authority_bundle_never_forwards_account_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let captured = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = [0_u8; 4096];
            let count = stream.read(&mut bytes).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .unwrap();
            String::from_utf8_lossy(&bytes[..count]).to_ascii_lowercase()
        });
        let own = Client::builder(url::Url::parse("https://account.example/").unwrap())
            .allow_insecure_localhost()
            .auth(crate::Auth::Dpop(crate::DpopAuth::with_dpop_token(
                "account-grant-must-stay-local",
                |_| panic!("an open authority request must not sign an Account DPoP proof"),
            )))
            .build()
            .unwrap();
        let remote = own
            .with_base_url(url::Url::parse(&format!("http://{address}/")).unwrap())
            .unwrap();
        let request = RealmAuthorityBundleRequestBody {
            realm_id: RealmId::new("ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO")
                .unwrap(),
            nonce: arkret_wire::Base64UrlString::new("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI")
                .unwrap(),
        };
        assert!(remote.realm_authority_bundle(&request).await.is_err());
        let request = captured.await.unwrap();
        assert!(request.starts_with("post /_arkret/open/realm-authority-bundles/resolve "));
        assert!(!request.to_ascii_lowercase().contains("arkret-operation:"));
        assert!(!request.contains("authorization:"));
        assert!(!request.contains("dpop:"));
        assert!(!request.contains("account-grant-must-stay-local"));
    }
}
