use super::*;

impl Client {
    pub(super) async fn sign_http_message_for_registered_scenario(
        &self,
        mut request: reqwest::Request,
        scenario: HttpSignatureScenario,
    ) -> Result<reqwest::Request> {
        let signer = self.http_message_signer.as_ref().ok_or_else(|| {
            Error::Protocol(
                "registered HTTP-signature scenario requires an HttpMessageSigner".to_owned(),
            )
        })?;
        let body_digest = match request.body() {
            Some(body) => {
                let bytes = body.as_bytes().ok_or_else(|| {
                    Error::Protocol(
                        "HTTP message signing requires a buffered request body".to_owned(),
                    )
                })?;
                (!bytes.is_empty())
                    .then(|| ContentDigest::compute(bytes, ContentDigestAlgorithm::Sha256))
            }
            None => None,
        };
        if let Some(digest) = &body_digest {
            request.headers_mut().insert(
                "Content-Digest",
                HeaderValue::from_str(&digest.wire_value)
                    .map_err(|error| Error::Protocol(format!("content-digest header: {error}")))?,
            );
        }
        let mut applicable_conditionals = Vec::new();
        if body_digest.is_some() {
            applicable_conditionals.push("content-digest");
        }
        if request.headers().contains_key(HEADER_IDEMPOTENCY_KEY) {
            applicable_conditionals.push("idempotency-key");
        }
        if scenario == HttpSignatureScenario::ClientSessionPopV1
            && request.headers().contains_key(HEADER_WAIT_FOR)
        {
            applicable_conditionals.push("x-arkret-wait-for");
        }
        if scenario == HttpSignatureScenario::ServiceToServiceV1 {
            if let Some((source, destination)) = &self.service_trust_domains
                && source != destination
            {
                for (name, domain) in [
                    ("source-trust-domain", source),
                    ("destination-trust-domain", destination),
                ] {
                    let value = HeaderValue::from_str(domain.as_str())
                        .map_err(|error| Error::Protocol(format!("{name} header: {error}")))?;
                    request.headers_mut().insert(name, value);
                    applicable_conditionals.push(name);
                }
            }
            for component in ["provider-id", "mimi-room-uri"] {
                if request.headers().contains_key(component) {
                    applicable_conditionals.push(component);
                }
            }
        }
        let url = request.url();
        let parts = SignedRequestParts {
            method: request.method().as_str().to_owned(),
            target_uri: url.as_str().to_owned(),
            authority: request_authority(url)?,
            path: url.path().to_owned(),
            headers: request
                .headers()
                .iter()
                .map(|(name, value)| {
                    value
                        .to_str()
                        .map(|value| (name.as_str().to_owned(), value.to_owned()))
                        .map_err(|_| {
                            Error::Protocol(format!(
                                "{} must be visible ASCII for HTTP message signing",
                                name.as_str()
                            ))
                        })
                })
                .collect::<Result<Vec<_>>>()?,
            body_digest: body_digest.as_ref().map(|digest| digest.wire_value.clone()),
        };
        let mut nonce_bytes = [0u8; 16];
        getrandom::fill(&mut nonce_bytes).map_err(|error| Error::Protocol(error.to_string()))?;
        let nonce = arkret_canonical::base64url_encode(nonce_bytes);
        let signed = sign_http_message_with_provider(
            &parts,
            scenario,
            &applicable_conditionals,
            "sig1",
            arkret_canonical::Timestamp::now().as_second(),
            Some(&nonce),
            signer.provider.as_ref(),
        )
        .await
        .map_err(|error| Error::Protocol(format!("HTTP message signature: {error}")))?;
        request.headers_mut().insert(
            "Signature-Input",
            HeaderValue::from_str(&signed.signature_input_header)
                .map_err(|error| Error::Protocol(format!("signature-input header: {error}")))?,
        );
        request.headers_mut().insert(
            "Signature",
            HeaderValue::from_str(&signed.signature_header)
                .map_err(|error| Error::Protocol(format!("signature header: {error}")))?,
        );
        Ok(request)
    }

    pub(crate) async fn build_signed_request(
        &self,
        builder: RequestBuilder,
        signature_scenario: Option<HttpSignatureScenario>,
    ) -> Result<reqwest::Request> {
        self.sign_http_attempt(builder, signature_scenario, false, false)
            .await
    }

    /// A discovered upload URL has no required path prefix. Sign the
    /// authenticated Station binding even outside the ordinary self mount.
    pub(crate) async fn execute_tus(
        &self,
        builder: PlannedRequest,
        resend: Option<&crate::retry_budget::RetryKey>,
    ) -> Result<Response> {
        validate_request_builder(&builder)?;
        let request = self
            .sign_http_attempt(builder.builder, None, false, true)
            .await?;
        if let Some(key) = resend {
            key.reserve()?;
        }
        self.http.execute(request).await.map_err(transport_error)
    }

    pub(super) async fn sign_http_attempt(
        &self,
        builder: RequestBuilder,
        signature_scenario: Option<HttpSignatureScenario>,
        retry: bool,
        station_upload: bool,
    ) -> Result<reqwest::Request> {
        let mut request = builder.build().map_err(transport_error)?;
        self.validate_egress_url(request.url())?;
        // The inner operation proof and canonical body remain immutable across
        // exact replay. DPoP is an outer per-HTTP-attempt proof and may carry a
        // fresh jti/iat while binding the same method, target and access token.
        // The builder already contains the first proof. A clone may reuse
        // the body, but must replace that proof on every retry.
        if retry
            && request.headers().contains_key("DPoP")
            && let Some(Auth::Dpop(auth)) = &self.auth
        {
            let proof = auth.proof_for(request.method(), request.url())?;
            validate_header_value("DPoP proof", &proof)?;
            request.headers_mut().insert(
                "DPoP",
                HeaderValue::from_str(&proof)
                    .map_err(|error| Error::Protocol(format!("DPoP proof: {error}")))?,
            );
        }
        // The managed identity is fixed across retries. Each attempt gets its
        // own RFC 9421 nonce when the registered scenario is signed below.
        let metadata_header = arkret_models_applet::AppletManagedDeviceMetadata::HEADER;
        if let Some((expected, _)) = &self.managed_device_signature_identity
            && let Some(value) = request.headers().get(metadata_header)
            && value.as_bytes() != expected.to_header_value()?.as_bytes()
        {
            return Err(Error::Protocol("managed Device metadata changed".into()));
        }
        let control_header = arkret_models_applet::RealmActorControlHttpMetadata::HEADER;
        if self.realm_actor_control_signature_identity.is_some()
            && let Some(value) = request.headers().get(control_header)
        {
            let metadata = arkret_models_applet::RealmActorControlHttpMetadata::from_header_value(
                value.to_str().map_err(|e| Error::Protocol(e.to_string()))?,
            )?;
            request.headers_mut().insert(
                control_header,
                HeaderValue::from_str(&metadata.to_header_value()?)
                    .map_err(|e| Error::Protocol(e.to_string()))?,
            );
        }
        let signature_scenario = signature_scenario.or_else(|| {
            if self.realm_actor_control_signature_identity.is_some()
                && request.headers().contains_key(control_header)
            {
                Some(HttpSignatureScenario::RealmActorDirectV1)
            } else if request
                .headers()
                .contains_key(arkret_models_applet::AppletManagedDeviceMetadata::HEADER)
                && self.managed_device_signature_identity.is_some()
            {
                Some(HttpSignatureScenario::AppletManagedDeviceV1)
            } else if request
                .headers()
                .contains_key(crate::HEADER_SOURCE_SERVICE_ID)
                && self.service_signature_identity.is_some()
            {
                Some(HttpSignatureScenario::ServiceToServiceV1)
            } else {
                None
            }
        });
        match signature_scenario {
            Some(scenario) => {
                self.sign_http_message_for_registered_scenario(request, scenario)
                    .await
            }
            None if self.http_message_signer.is_some()
                && (station_upload || {
                    let path = request.url().path();
                    let mount = self.base_url.path().trim_end_matches('/');
                    is_http_message_signature_surface(path.strip_prefix(mount).unwrap_or(path))
                }) =>
            {
                self.sign_http_message_for_registered_scenario(
                    request,
                    HttpSignatureScenario::ClientSessionPopV1,
                )
                .await
            }
            None => Ok(request),
        }
    }
}
