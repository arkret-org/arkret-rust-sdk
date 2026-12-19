//! Internal transport plumbing for [`Client`].
//!
//! Holds the public accessor methods (`builder`, `new`, `base_url`,
//! `retry_config`) and all the private request-construction / execution
//! helpers. Endpoint modules call into these via `pub(crate)` visibility;
//! they are not part of the public API.

use arkret_signatures::http_signature::{
    Component, ContentDigest, ContentDigestAlgorithm, HttpSignatureScenario, SignedRequestParts,
    canonical_message, format_signature_header, format_signature_input_component_list,
    parse_signature_input, sign_http_message_for_scenario_with_nonce, sign_message,
};
use arkret_wire::{Problem, ServiceOperationId};

use crate::request::{PlannedRequest, Target};

#[cfg(test)]
thread_local! { pub(crate) static REVERSE_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER, USER_AGENT};
use reqwest::{Method, RequestBuilder, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
#[cfg(not(target_arch = "wasm32"))]
use tokio::time::{Instant, sleep};
use url::Url;

use crate::{
    Auth, Client, ClientBuilder, ClientRequestOptions, Error, HEADER_IDEMPOTENCY_KEY,
    HEADER_REQUEST_ID, HEADER_WAIT_FOR, Result, RetryConfig,
};

/// Wrap a reqwest transport error into the crate [`Error::Http`] variant at
/// the crate boundary. The wire-model layer carries no reqwest dependency, so
/// the conversion is explicit here instead of a `#[from]` impl.
pub(crate) fn transport_error(error: reqwest::Error) -> Error {
    use std::error::Error as _;
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    Error::Http(message)
}

pub(crate) fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

impl Client {
    pub fn builder(base_url: Url) -> ClientBuilder {
        ClientBuilder::new(base_url)
    }

    pub fn new(base_url: Url) -> Result<Self> {
        Self::builder(base_url).build()
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Clone this authenticated transport for another trusted service base URL.
    ///
    /// The caller must establish that the target is the intended authority
    /// before forwarding credentials (for example through ServiceDescribe).
    /// DPoP proofs are generated for the new request URL; the grant, signer,
    /// refresh reader, and transport settings are retained.
    pub fn with_base_url(&self, base_url: Url) -> Result<Self> {
        self.validate_egress_url(&base_url)?;
        let mut client = self.clone();
        if client.base_url != base_url {
            client.retry_identity = None;
        }
        client.base_url = base_url;
        Ok(client)
    }

    pub(crate) fn validate_egress_url(&self, url: &Url) -> Result<()> {
        validate_client_egress_url(
            url,
            self.allow_insecure_localhost,
            self.loopback_method_scope.as_ref(),
        )
    }

    /// Start a fresh, credential-free client for a separately resolved target.
    /// Preserve the explicit development scope without carrying Account grants,
    /// signers, cookies, or a caller-owned transport to the new origin.
    pub fn unauthenticated_builder(&self, base_url: Url) -> Result<ClientBuilder> {
        self.validate_egress_url(&base_url)?;
        Ok(ClientBuilder::new(base_url).with_development_scope(
            self.allow_insecure_localhost,
            self.loopback_method_scope.clone(),
        ))
    }

    /// Rebase only on an already authenticated Account Authority descriptor.
    /// Operation paths already include the gate suffix.
    pub fn with_account_gate(&self, gate: &str) -> Result<Self> {
        let base = Self::account_gate_service_base(gate)?;
        // Separately deployed, explicitly enabled local Account Authorities may
        // use another port. TLS remains mandatory unless local HTTP was enabled.
        // Keep generic rebasing and DID discovery confined to their configured
        // port; this path is only for the already trusted gate descriptor.
        if (base.scheme() == "https" || (self.allow_insecure_localhost && base.scheme() == "http"))
            && is_localhost(&base)
            && base.host_str() == self.base_url.host_str()
            && self.permits_loopback_discovery(&self.base_url)
        {
            let host = base.host_str().expect("checked loopback host");
            let port = base.port_or_known_default().expect("HTTP(S) has a port");
            let mut client = self.clone();
            client.loopback_method_scope = Some(
                crate::service_method_resolution::LoopbackMethodScope::new(host, port)?,
            );
            return client.with_base_url(base);
        }
        self.with_base_url(base)
    }

    /// The trusted Account Authority descriptor names the parent of the
    /// registered session issuance endpoint, including any deployment mount.
    pub(crate) fn account_gate_path() -> Result<&'static str> {
        ServiceOperationId::GateAccountSessionGrantCommandIssueV1
            .descriptor()
            .http_path
            .rsplit_once('/')
            .map(|(parent, _)| parent)
            .filter(|parent| !parent.is_empty())
            .ok_or_else(|| Error::Protocol("missing registered Account Authority gate".into()))
    }

    /// Derive the service mount for a builder from a trusted descriptor.
    pub fn account_gate_service_base(gate: &str) -> Result<Url> {
        let mut base = Url::parse(gate)?;
        if base.query().is_some()
            || base.fragment().is_some()
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(Error::Protocol("invalid Account Authority gate".into()));
        }
        let path = base.path().strip_suffix('/').unwrap_or(base.path());
        let prefix = path
            .strip_suffix(Self::account_gate_path()?)
            .ok_or_else(|| Error::Protocol("missing Account Authority gate path".into()))?;
        let mount = format!("{prefix}/");
        base.set_path(&mount);
        Ok(base)
    }

    pub fn retry_config(&self) -> &RetryConfig {
        &self.retry
    }

    /// Dynamic paths enter the generated reverse selector exactly once.
    pub(crate) fn request(&self, method: Method, path: &str) -> Result<PlannedRequest> {
        reject_absolute_path(path)?;
        // Resolve against the protocol path supplied by the endpoint method,
        // not `url.path()`: deployments may mount Arkret below a base-path
        // prefix which is not part of the operation registry template.
        let selector_path = path.split(['?', '#']).next().unwrap_or(path);
        let canonical_selector_path;
        let selector_path = if selector_path.starts_with('/') {
            selector_path
        } else {
            canonical_selector_path = format!("/{selector_path}");
            canonical_selector_path.as_str()
        };
        #[cfg(test)]
        REVERSE_LOOKUPS.with(|count| count.set(count.get() + 1));
        let operation = ServiceOperationId::from_http_request(method.as_str(), selector_path)
            .ok_or_else(|| {
                Error::Protocol(format!(
                    "no registered Arkret operation for {} {}",
                    method, selector_path
                ))
            })?;
        self.plan(operation, path, true, true)
    }

    pub(crate) fn operation_request(&self, target: impl Into<Target>) -> Result<PlannedRequest> {
        let target = target.into();
        self.plan(target.operation, &target.path, true, true)
    }

    pub(crate) fn canonical_json_body<T: Serialize + ?Sized>(
        &self,
        builder: PlannedRequest,
        body: &T,
    ) -> Result<PlannedRequest> {
        let bytes = arkret_canonical::canonical::canonical_json_bytes(body)?;
        Ok(builder.header(CONTENT_TYPE, "application/json").body(bytes))
    }

    /// Public endpoints never inherit account or device credentials.
    pub(crate) fn public_request(&self, target: impl Into<Target>) -> Result<PlannedRequest> {
        let target = target.into();
        self.plan(target.operation, &target.path, false, true)
    }

    /// Service endpoints use an independent signature at execution time.
    pub(crate) fn service_request(&self, target: impl Into<Target>) -> Result<PlannedRequest> {
        self.public_request(target)
    }

    /// Streaming endpoints retain the connect timeout but no total timeout.
    pub(crate) fn request_unbounded(&self, target: impl Into<Target>) -> Result<PlannedRequest> {
        let target = target.into();
        self.plan(target.operation, &target.path, true, false)
    }

    fn plan(
        &self,
        operation: ServiceOperationId,
        path: &str,
        include_auth: bool,
        bounded: bool,
    ) -> Result<PlannedRequest> {
        if path == operation.descriptor().http_path && path.contains('{') {
            return Err(Error::Protocol("unbound operation parameter".into()));
        }
        let method = crate::request::http_method(operation);
        let url = self.base_url.join(path.trim_start_matches('/'))?;
        if url.origin() != self.base_url.origin() {
            return Err(Error::Protocol("request changed service origin".into()));
        }
        reject_query_auth_in_url(&url)?;
        // These commands prove possession inside their canonical bodies. Their
        // gate/self namespace must not leak the caller's current session or
        // substitute transport credentials for the holder proof.
        let include_auth = include_auth
            && !matches!(
                operation,
                ServiceOperationId::GateAccountDevicePairingCommandConfirmV1
                    | ServiceOperationId::SelfEndpointReconfirmationCommandExchangeV1
            );
        let builder = self.authenticated_builder(operation, method, url, include_auth)?;
        #[cfg(not(target_arch = "wasm32"))]
        let builder = match self.default_timeout.filter(|_| bounded) {
            Some(timeout) => builder.timeout(timeout),
            None => builder,
        };
        #[cfg(target_arch = "wasm32")]
        let _ = bounded;
        Ok(PlannedRequest {
            operation: Some(operation),
            builder,
        })
    }

    pub(crate) fn authenticated_builder(
        &self,
        operation: ServiceOperationId,
        method: Method,
        url: Url,
        include_auth: bool,
    ) -> Result<RequestBuilder> {
        self.validate_egress_url(&url)?;
        let method_for_auth = method.clone();
        let url_for_auth = url.clone();
        let mut builder = self
            .http
            .request(method, url)
            .header("Accept", "application/json");
        if let Some(user_agent) = &self.user_agent {
            builder = builder.header(USER_AGENT, user_agent);
        }
        if include_auth {
            if let Some((source, destination)) = &self.service_signature_identity {
                return Ok(builder
                    .header(crate::HEADER_SOURCE_SERVICE_ID, source.as_str())
                    .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str()));
            }
            if let Some((metadata, destination)) = &self.managed_device_signature_identity {
                let scenario =
                    arkret_signatures::http_signature::http_signature_scenario_descriptor(
                        HttpSignatureScenario::AppletManagedDeviceV1,
                    );
                if !scenario.operations.contains(&operation.as_str()) {
                    return Err(Error::Protocol(
                        "operation is not eligible for managed Device authentication".into(),
                    ));
                }
                return Ok(builder
                    .header(
                        arkret_models_applet::AppletManagedDeviceMetadata::HEADER,
                        metadata.to_header_value()?,
                    )
                    .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str()));
            }
            if let Some((metadata, destination)) = &self.realm_actor_control_signature_identity {
                let scenario =
                    arkret_signatures::http_signature::http_signature_scenario_descriptor(
                        HttpSignatureScenario::RealmActorDirectV1,
                    );
                if !scenario.operations.contains(&operation.as_str()) {
                    return Err(Error::Protocol(
                        "operation is not eligible for Realm control authentication".into(),
                    ));
                }
                return Ok(builder
                    .header(
                        arkret_models_applet::RealmActorControlHttpMetadata::HEADER,
                        metadata.to_header_value()?,
                    )
                    .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str()));
            }
            self.apply_auth(builder, &method_for_auth, &url_for_auth)
        } else {
            Ok(builder)
        }
    }

    pub(crate) fn apply_auth(
        &self,
        mut builder: RequestBuilder,
        method: &Method,
        url: &Url,
    ) -> Result<RequestBuilder> {
        match &self.auth {
            Some(Auth::Bearer(token)) => {
                builder = builder.bearer_auth(token);
            }
            Some(Auth::DeviceProof(proof)) => {
                builder = builder.header("X-Arkret-Device-Proof", proof);
            }
            Some(Auth::ServiceSignature(signature)) => {
                builder = builder
                    .header("Signature", signature)
                    .header("X-Arkret-Service-Signature", "1");
            }
            Some(Auth::Dpop(auth)) => {
                let proof = auth.proof_for(method, url)?;
                validate_header_value("DPoP proof", &proof)?;
                if let Some(token) = auth.access_token() {
                    validate_header_value("DPoP authorization credential", token)?;
                    let mut authorization = HeaderValue::from_bytes(
                        format!("DPoP {token}").as_bytes(),
                    )
                    .map_err(|_| {
                        Error::Protocol("invalid DPoP authorization credential header".into())
                    })?;
                    authorization.set_sensitive(true);
                    builder = builder.header(reqwest::header::AUTHORIZATION, authorization);
                }
                builder = builder.header("DPoP", proof);
            }
            None => {}
        }
        Ok(builder)
    }

    pub(crate) fn apply_request_options(
        &self,
        mut builder: PlannedRequest,
        options: &ClientRequestOptions,
    ) -> Result<PlannedRequest> {
        if let Some(request_id) = &options.request_id {
            validate_header_value(HEADER_REQUEST_ID, request_id)?;
            builder = builder.header(HEADER_REQUEST_ID, request_id);
        }
        if let Some(idempotency_key) = &options.idempotency_key {
            validate_header_value(HEADER_IDEMPOTENCY_KEY, idempotency_key)?;
            builder = builder.header(HEADER_IDEMPOTENCY_KEY, idempotency_key);
        }
        if let Some(wait_for) = &options.wait_for {
            validate_header_value(HEADER_WAIT_FOR, wait_for)?;
            arkret_wire::Cursor::new(wait_for.clone())
                .map_err(|error| Error::Protocol(error.to_string()))?;
            let request = builder
                .builder
                .try_clone()
                .ok_or_else(|| Error::Protocol("wait-for requires a replayable request".into()))?
                .build()
                .map_err(transport_error)?;
            let operation = builder.operation;
            if operation.and_then(|operation| operation.wait_for_carrier("http_json"))
                != Some(("header", "X-Arkret-Wait-For"))
            {
                return Err(Error::Protocol(
                    "operation does not register an HTTP wait-for header".into(),
                ));
            }
            if request.headers().contains_key(HEADER_WAIT_FOR) {
                return Err(Error::Protocol("duplicate wait-for header".into()));
            }
            builder = builder.header(HEADER_WAIT_FOR, wait_for);
        }
        Ok(builder)
    }

    pub(crate) async fn send_json<T: DeserializeOwned>(
        &self,
        builder: PlannedRequest,
    ) -> Result<T> {
        self.send_json_with_headers_and_replay_policy(builder, false)
            .await
            .map(|(body, _headers)| body)
    }

    pub(crate) async fn send_json_limited<T: DeserializeOwned>(
        &self,
        builder: PlannedRequest,
        limit: usize,
    ) -> Result<T> {
        let response = self
            .execute_with_replay_policy(builder, false, None)
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(api_error_from_response(response).await);
        }
        let body = read_body_limited(response, limit).await?;
        serde_json::from_slice(&body).map_err(Error::from)
    }

    /// Send a request whose protocol operation registry defines durable exact
    /// replay from a stable request identity embedded in the canonical body.
    /// This is intentionally crate-private: ordinary POSTs must not opt into
    /// retry merely because their body happens to be cloneable.
    pub(crate) async fn send_json_protocol_replay_safe<T: DeserializeOwned>(
        &self,
        builder: PlannedRequest,
    ) -> Result<T> {
        self.send_json_with_headers_and_replay_policy(builder, true)
            .await
            .map(|(body, _headers)| body)
    }

    /// Send an exact-replay operation under one generated HTTP-signature
    /// scenario. Kept crate-private so endpoint owners, rather than arbitrary
    /// callers, select which protocol operations qualify.
    pub(crate) async fn send_json_protocol_replay_safe_for_scenario<T: DeserializeOwned>(
        &self,
        builder: PlannedRequest,
        scenario: HttpSignatureScenario,
    ) -> Result<T> {
        self.send_json_with_headers_replay_policy_and_scenario(builder, true, Some(scenario))
            .await
            .map(|(body, _headers)| body)
    }

    /// A signed operation whose uncertain outcome must not be automatically replayed.
    pub(crate) async fn send_json_for_scenario<T: DeserializeOwned>(
        &self,
        builder: PlannedRequest,
        scenario: HttpSignatureScenario,
    ) -> Result<T> {
        self.send_json_with_headers_replay_policy_and_scenario(builder, false, Some(scenario))
            .await
            .map(|(body, _headers)| body)
    }

    async fn send_json_with_headers_and_replay_policy<T: DeserializeOwned>(
        &self,
        builder: PlannedRequest,
        protocol_replay_safe: bool,
    ) -> Result<(T, HeaderMap)> {
        self.send_json_with_headers_replay_policy_and_scenario(builder, protocol_replay_safe, None)
            .await
    }

    async fn send_json_with_headers_replay_policy_and_scenario<T: DeserializeOwned>(
        &self,
        builder: PlannedRequest,
        protocol_replay_safe: bool,
        signature_scenario: Option<HttpSignatureScenario>,
    ) -> Result<(T, HeaderMap)> {
        let response = self
            .execute_with_replay_policy(builder, protocol_replay_safe, signature_scenario)
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(api_error_from_response(response).await);
        }

        let headers = response.headers().clone();
        let body = read_body_limited(response, MAX_RESPONSE_BODY_BYTES).await?;
        serde_json::from_slice(&body)
            .map(|body| (body, headers))
            .map_err(Error::from)
    }

    pub(crate) async fn send_response(&self, builder: PlannedRequest) -> Result<Response> {
        let response = self.execute(builder).await?;
        Self::require_success(response).await
    }

    pub(crate) async fn require_success(response: Response) -> Result<Response> {
        let status = response.status();
        if !status.is_success() {
            return Err(api_error_from_response(response).await);
        }

        Ok(response)
    }

    fn sign_http_message(
        &self,
        mut request: reqwest::Request,
        station_upload: bool,
    ) -> Result<reqwest::Request> {
        let Some(signer) = self.http_message_signer.as_ref() else {
            return Ok(request);
        };
        let path = request.url().path();
        let mount = self.base_url.path().trim_end_matches('/');
        let protocol_path = path.strip_prefix(mount).unwrap_or(path);
        if !station_upload && !is_http_message_signature_surface(protocol_path) {
            return Ok(request);
        }

        let body_digest = match request.body() {
            Some(body) => {
                let bytes = body.as_bytes().ok_or_else(|| {
                    Error::Protocol(
                        "HTTP message signing requires a buffered request body".to_owned(),
                    )
                })?;
                if bytes.is_empty() {
                    None
                } else {
                    Some(ContentDigest::compute(
                        bytes,
                        ContentDigestAlgorithm::Sha256,
                    ))
                }
            }
            None => None,
        };

        let mut covered_components = vec![
            Component::Method,
            Component::TargetUri,
            Component::Authority,
        ];
        if body_digest.is_some() {
            covered_components.push(Component::Header("content-digest".to_owned()));
        }
        let mut signed_headers = Vec::new();
        for header_name in [HEADER_IDEMPOTENCY_KEY, HEADER_WAIT_FOR] {
            if let Some(value) = request.headers().get(header_name) {
                let value = value.to_str().map_err(|_| {
                    Error::Protocol(format!(
                        "{header_name} must be visible ASCII for HTTP message signing"
                    ))
                })?;
                let canonical_name = header_name.to_ascii_lowercase();
                covered_components.push(Component::Header(canonical_name.clone()));
                signed_headers.push((canonical_name, value.to_owned()));
            }
        }
        let created = arkret_canonical::Timestamp::now().as_second();
        let validity = signer.validity_seconds();
        if validity <= 0 || validity > 300 {
            return Err(Error::Protocol(
                "HTTP message signature validity must be within 1..=300 seconds".to_owned(),
            ));
        }
        let expires = created + validity;
        let mut nonce_bytes = [0u8; 16];
        getrandom::fill(&mut nonce_bytes).map_err(|error| Error::Protocol(error.to_string()))?;
        let nonce = arkret_canonical::base64url_encode(nonce_bytes);
        let signature_input_header =
            format_signature_input_component_list("sig1", &covered_components)
                .map_err(|error| Error::Protocol(format!("signature input: {error}")))?;
        let signature_input_header = format!(
            "{signature_input_header};created={created};expires={expires};nonce=\"{nonce}\";keyid=\"{}\";alg=\"ed25519\"",
            signer.key_id()
        );
        let signature_input = parse_signature_input(&signature_input_header)
            .map_err(|error| Error::Protocol(format!("signature input: {error}")))?;
        let url = request.url();
        let parts = SignedRequestParts {
            method: request.method().as_str().to_owned(),
            target_uri: url.as_str().to_owned(),
            authority: request_authority(url)?,
            path: url.path().to_owned(),
            headers: signed_headers,
            body_digest: body_digest.as_ref().map(|digest| digest.wire_value.clone()),
        };
        let message = canonical_message(&parts, &signature_input)
            .map_err(|error| Error::Protocol(format!("canonical signature message: {error}")))?;
        let signature_header =
            format_signature_header("sig1", &sign_message(&message, signer.signing_key()))
                .map_err(|error| Error::Protocol(format!("signature header: {error}")))?;

        let headers = request.headers_mut();
        if let Some(digest) = body_digest {
            headers.insert(
                "Content-Digest",
                HeaderValue::from_str(&digest.wire_value)
                    .map_err(|error| Error::Protocol(format!("content-digest header: {error}")))?,
            );
        }
        headers.insert(
            "Signature-Input",
            HeaderValue::from_str(&signature_input_header)
                .map_err(|error| Error::Protocol(format!("signature-input header: {error}")))?,
        );
        headers.insert(
            "Signature",
            HeaderValue::from_str(&signature_header)
                .map_err(|error| Error::Protocol(format!("signature header: {error}")))?,
        );
        Ok(request)
    }

    fn sign_http_message_for_registered_scenario(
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
        if scenario == HttpSignatureScenario::ServiceToServiceV1 {
            for component in [
                "source-trust-domain",
                "destination-trust-domain",
                "provider-id",
                "mimi-room-uri",
            ] {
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
        let signed = sign_http_message_for_scenario_with_nonce(
            &parts,
            scenario,
            &applicable_conditionals,
            "sig1",
            signer.key_id(),
            arkret_canonical::Timestamp::now().as_second(),
            Some(&nonce),
            signer.signing_key(),
        )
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

    pub(crate) fn build_signed_request(
        &self,
        builder: RequestBuilder,
        signature_scenario: Option<HttpSignatureScenario>,
    ) -> Result<reqwest::Request> {
        self.sign_http_attempt(builder, signature_scenario, false, false)
    }

    /// A discovered upload URL has no required path prefix. Sign the
    /// authenticated Station binding even outside the ordinary self mount.
    pub(crate) async fn execute_tus(
        &self,
        builder: PlannedRequest,
        resend: Option<&crate::retry_budget::RetryKey>,
    ) -> Result<Response> {
        validate_request_builder(&builder)?;
        let request = self.sign_http_attempt(builder.builder, None, false, true)?;
        if let Some(key) = resend {
            key.reserve()?;
        }
        self.http.execute(request).await.map_err(transport_error)
    }

    fn sign_http_attempt(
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
            Some(scenario) => self.sign_http_message_for_registered_scenario(request, scenario),
            None => self.sign_http_message(request, station_upload),
        }
    }

    async fn send_request_builder(
        &self,
        builder: RequestBuilder,
        signature_scenario: Option<HttpSignatureScenario>,
    ) -> Result<Response> {
        let request = self.build_signed_request(builder, signature_scenario)?;
        self.http.execute(request).await.map_err(transport_error)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn execute(&self, builder: PlannedRequest) -> Result<Response> {
        self.execute_with_replay_policy(builder, false, None).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn execute_with_replay_policy(
        &self,
        builder: PlannedRequest,
        protocol_replay_safe: bool,
        signature_scenario: Option<HttpSignatureScenario>,
    ) -> Result<Response> {
        let key = if self.retry.max_retries > 0
            && let Some(probe) = builder.builder.try_clone()
        {
            let request = probe.build().map_err(transport_error)?;
            reject_query_auth_in_url(request.url())?;
            builder
                .operation
                .and_then(|operation| self.retry_key(operation, &request, protocol_replay_safe))
        } else {
            validate_request_builder(&builder)?;
            None
        };
        let Some(key) = key else {
            return self
                .send_request_builder(builder.builder, signature_scenario)
                .await;
        };

        let started = Instant::now();
        let mut attempts = 0usize;
        loop {
            let attempt = builder.builder.try_clone().ok_or_else(|| {
                Error::Protocol("retryable request could not be cloned".to_owned())
            })?;
            let request =
                self.sign_http_attempt(attempt, signature_scenario, attempts > 0, false)?;
            if attempts > 0 {
                key.reserve()?;
            }
            let is_head = request.method() == Method::HEAD;
            let result = self.http.execute(request).await;
            if attempts >= self.retry.max_retries {
                return result.map_err(transport_error);
            }
            attempts += 1;
            let remaining = arkret_retry::SPEC_RETRY_WINDOW.saturating_sub(started.elapsed());
            let delay = match result {
                Ok(response) if self.retry.should_retry_status(response.status()) => {
                    let headers = response.headers();
                    if !is_head
                        && !headers.contains_key(RETRY_AFTER)
                        && matches!(response.status().as_u16(), 429 | 503)
                    {
                        // A Problem may supply the only available floor. Consume
                        // it once and return that same error if it cannot fit.
                        let status = response.status().as_u16();
                        let headers = headers.clone();
                        let body = read_body_limited(response, MAX_RESPONSE_BODY_BYTES).await?;
                        let failure = api_error(status, &headers, &body);
                        if failure.retry_hint() == crate::RetryHint::MalformedOrOverflow {
                            return Err(failure);
                        }
                        let delay = self.retry.delay_for_failure(attempts, &failure);
                        if delay > arkret_retry::SPEC_RETRY_WINDOW.saturating_sub(started.elapsed())
                        {
                            return Err(failure);
                        }
                        delay
                    } else {
                        if is_head
                            && response.status().as_u16() == 429
                            && !headers.contains_key(RETRY_AFTER)
                        {
                            return Ok(response);
                        }
                        let Some(delay) = self.retry.retry_delay_from_headers(headers, attempts)
                        else {
                            return Ok(response);
                        };
                        if delay > remaining {
                            return Ok(response);
                        }
                        delay
                    }
                }
                Err(error)
                    if self.retry.retry_network_errors
                        && (error.is_connect() || error.is_timeout()) =>
                {
                    let delay = self.retry.retry_delay(attempts);
                    if delay > remaining {
                        return Err(transport_error(error));
                    }
                    delay
                }
                other => return other.map_err(transport_error),
            };
            sleep(delay).await;
        }
    }

    /// Wasm32 fast path. The browser fetch backend has neither a sleep
    /// primitive we can call from the arkret-http-client crate (no
    /// `tokio::time` driver) nor an `is_connect` accessor on
    /// `reqwest::Error`, and status-based retry windows would require
    /// pulling in `gloo-timers` or similar. We deliberately collapse retry
    /// to a single send on wasm32 and let the caller layer their own
    /// retry on top via `wasm-bindgen-futures` if they need it.
    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn execute(&self, builder: PlannedRequest) -> Result<Response> {
        self.execute_with_replay_policy(builder, false, None).await
    }

    #[cfg(target_arch = "wasm32")]
    async fn execute_with_replay_policy(
        &self,
        builder: PlannedRequest,
        _protocol_replay_safe: bool,
        signature_scenario: Option<HttpSignatureScenario>,
    ) -> Result<Response> {
        validate_request_builder(&builder)?;
        // Retry is not implemented on wasm32: execute() sends exactly once and
        // the caller's RetryConfig is ignored (see `ClientBuilder::retry` /
        // `RetryConfig` docs). Callers layer retry above the client if needed.
        let response = self
            .send_request_builder(builder.builder, signature_scenario)
            .await?;
        Ok(response)
    }
}

fn is_http_message_signature_surface(path: &str) -> bool {
    (path.starts_with("/_arkret/self/") || path.starts_with("/_arkret/root/"))
        && path
            != ServiceOperationId::SelfEndpointReconfirmationCommandExchangeV1
                .descriptor()
                .http_path
}

fn request_authority(url: &Url) -> Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| Error::Protocol("request URL has no host".to_owned()))?;
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

pub(crate) fn validate_client_egress_url(
    url: &Url,
    allow_insecure_localhost: bool,
    scope: Option<&crate::service_method_resolution::LoopbackMethodScope>,
) -> Result<()> {
    validate_base_url(url, allow_insecure_localhost)?;
    let scoped = scope
        .map(|scope| scope.permits(url))
        .transpose()?
        .unwrap_or(false);
    let policy = if scoped || (allow_insecure_localhost && is_localhost(url)) {
        arkret_egress_policy::OutboundPolicy::local_development()
    } else {
        arkret_egress_policy::OutboundPolicy::public_https()
    };
    policy
        .validate_url(url)
        .map_err(|error| Error::Protocol(format!("SDK egress: {error}")))
}

pub(crate) fn validate_base_url(url: &Url, allow_insecure_localhost: bool) -> Result<()> {
    reject_query_auth_in_url(url)?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(Error::Protocol(
            "request URL contains credentials or a fragment".to_owned(),
        ));
    }
    if url.scheme() == "https" {
        return Ok(());
    }

    if allow_insecure_localhost && url.scheme() == "http" && is_localhost(url) {
        return Ok(());
    }

    Err(Error::InsecureUrl(url.to_string()))
}

pub(crate) fn validate_auth(auth: &Auth) -> Result<()> {
    match auth {
        Auth::Bearer(token) | Auth::DeviceProof(token) | Auth::ServiceSignature(token) => {
            validate_header_value("auth material", token)
        }
        Auth::Dpop(auth) => {
            if let Some(token) = auth.access_token() {
                validate_header_value("auth material", token)?;
            }
            Ok(())
        }
    }
}

pub(crate) fn validate_header_value(name: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() || HeaderValue::from_str(value).is_err() {
        return Err(Error::Protocol(format!(
            "{name} must be non-empty and header-safe"
        )));
    }
    Ok(())
}

fn is_localhost(url: &Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

fn reject_absolute_path(path: &str) -> Result<()> {
    if path.starts_with("//") || Url::parse(path).is_ok() {
        return Err(Error::Protocol(
            "request path must be relative to the Arkret service".to_owned(),
        ));
    }
    let segments = path.split(['?', '#']).next().unwrap_or(path).split('/');
    if segments.into_iter().any(|segment| {
        let decoded = segment.to_ascii_lowercase().replace("%2e", ".");
        matches!(decoded.as_str(), "." | "..")
    }) {
        return Err(Error::Protocol(
            "request path contains dot segments".to_owned(),
        ));
    }
    Ok(())
}

fn reject_query_auth_in_url(url: &Url) -> Result<()> {
    for (key, _) in url.query_pairs() {
        if arkret_wire::is_query_auth_parameter(key.as_ref()) {
            return Err(Error::Protocol(
                "query string authentication material is not allowed".to_owned(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_request_builder(builder: &PlannedRequest) -> Result<()> {
    if let Some(clone) = builder.builder.try_clone() {
        let request = clone.build().map_err(transport_error)?;
        reject_query_auth_in_url(request.url())?;
    }
    Ok(())
}

pub(crate) async fn api_error_from_response(response: Response) -> Error {
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = read_body_limited(response, MAX_RESPONSE_BODY_BYTES)
        .await
        .unwrap_or_default();
    api_error(status, &headers, &body)
}

/// Apply header precedence once, including to non-Problem and empty responses.
pub(crate) fn api_error(status: u16, headers: &HeaderMap, body: &[u8]) -> Error {
    let retry_after = crate::RetryAfterHint::from_headers(headers);
    let mut error = serde_json::from_slice::<Problem>(body)
        .ok()
        .filter(|problem| problem.status == status && problem.error_code().is_some())
        .unwrap_or_else(|| {
            Problem::new(
                "internal_error",
                status,
                format!("HTTP request failed with status {status}"),
            )
        });
    if headers.contains_key(RETRY_AFTER) {
        // Invalid or unrepresentable explicit hints must also suppress the body.
        error = error.with_retry_after_ms(
            retry_after
                .as_ref()
                .and_then(crate::RetryAfterHint::delay_ms),
        );
    }
    Error::Api {
        status,
        error: Box::new(error),
        retry_after,
    }
}

/// Maximum bytes a non-streaming response body may occupy before the read is
/// aborted. Bounds memory against unbounded / decompression-amplified bodies
/// from a hostile or misbehaving peer (gzip is enabled by default). Streaming
/// endpoints have their own per-frame bound (`MAX_SUBSCRIBE_FRAME_BYTES`).
pub(crate) const MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Read a response body incrementally, failing as soon as the accumulated
/// (post-decompression) size exceeds `limit` — the body is never fully
/// materialized first.
pub(crate) async fn read_body_limited(response: Response, limit: usize) -> Result<Vec<u8>> {
    use futures_util::StreamExt;

    let mut stream = response.bytes_stream();
    let mut buffer: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(transport_error)?;
        if buffer.len().saturating_add(chunk.len()) > limit {
            return Err(Error::Protocol(format!(
                "response body exceeds the {limit}-byte limit"
            )));
        }
        buffer.extend_from_slice(&chunk);
    }
    Ok(buffer)
}

pub(crate) fn reject_path_segment(segment: &str) -> Result<()> {
    if segment.is_empty()
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains('?')
        || segment.contains('#')
        || segment.contains('%')
        || segment == "."
        || segment == ".."
    {
        return Err(Error::Protocol(
            "path segment contains reserved characters".to_owned(),
        ));
    }
    Ok(())
}
