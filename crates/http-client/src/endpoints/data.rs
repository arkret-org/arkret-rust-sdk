//! Blob, key, key-backup, and device-message endpoint methods on [`Client`].

use arkret_canonical::base64url::base64_standard_encode;
use arkret_models_collaboration::objects::blob::{
    BlobPresignRequestBody, BlobPresignResponseBody, BlobStorageEncryption, BlobUploadMetadata,
    BlobUploadResponseBody,
};
use arkret_models_crypto::{
    KeyPackagesClaimQueryRequestBody, KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody,
    KeyPackagesConsumeResponseBody, KeyPackagesRevokeRequestBody, KeyPackagesRevokeResponseBody,
    KeyPackagesUploadRequestBody, KeyPackagesUploadResponseBody, KeysQueryRequestBody,
    KeysQueryResponseBody, RecipientMlsDurableReceipt,
};
use arkret_models_discovery::{ServiceDescribe, TransportBinding};
use arkret_models_identity::account::{AccountDataEntry, AccountDataPage};
use arkret_models_kernel::device_messages::{
    DeviceMessagesAcknowledgementRequestBody, DeviceMessagesAcknowledgementResponseBody,
    DeviceMessagesGetResponseBody, DeviceMessagesSendRequestBody, DeviceMessagesSendResponseBody,
};
use arkret_wire::{BlobRef, ServiceOperationId as Operation};
use reqwest::Method;
use reqwest::header::{HeaderMap, RANGE};
use url::Url;

#[cfg(not(target_arch = "wasm32"))]
use crate::client_internals::read_body_limited;
use crate::client_internals::{MAX_RESPONSE_BODY_BYTES, validate_base_url, validate_header_value};
use crate::request::bind;
use crate::{Client, ClientRequestOptions, Error, Result, reject_path_segment};

#[cfg(not(target_arch = "wasm32"))]
pub type BlobDownloadResponse = reqwest::Response;
#[cfg(target_arch = "wasm32")]
pub use super::browser_blob::BlobDownloadResponse;

/// Protocol-level feature id the server must advertise before a caller uses
/// the optional tus upload binding.
pub const RESUMABLE_UPLOAD_FEATURE: &str =
    arkret_wire::FeatureDescriptor::BLOB_RESUMABLE_UPLOAD_TUS_V1;
/// Default ciphertext size where callers should prefer the resumable binding
/// over the canonical single-shot multipart upload when the server advertises
/// it. Below this threshold the extra tus round-trips usually do not pay off.
pub const RESUMABLE_UPLOAD_THRESHOLD_BYTES: usize = 2 * 1024 * 1024;
/// One chunk per request keeps memory bounded and limits the resume window.
const DEFAULT_RESUMABLE_CHUNK_BYTES: usize = 1024 * 1024;
const TUS_VERSION: &str = "1.0.0";
const DEFAULT_MAX_CHUNK_RETRIES: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobResumableUploadOptions {
    pub encryption: Option<BlobStorageEncryption>,
    pub metadata: Vec<(String, String)>,
    pub chunk_bytes: usize,
    pub max_chunk_retries: usize,
    pub idempotency_key: Option<String>,
}

impl BlobResumableUploadOptions {
    pub fn new(encryption: Option<BlobStorageEncryption>) -> Self {
        Self {
            encryption,
            metadata: Vec::new(),
            chunk_bytes: DEFAULT_RESUMABLE_CHUNK_BYTES,
            max_chunk_retries: DEFAULT_MAX_CHUNK_RETRIES,
            idempotency_key: None,
        }
    }
    #[must_use]
    pub fn idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }
    #[must_use]
    pub fn metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.push((key.into(), value.into()));
        self
    }

    #[must_use]
    pub fn chunk_bytes(mut self, chunk_bytes: usize) -> Self {
        self.chunk_bytes = chunk_bytes;
        self
    }
}

pub fn blob_resumable_upload_base_url(description: &ServiceDescribe) -> Option<Url> {
    if !description
        .supported_features
        .iter()
        .any(|feature| feature == RESUMABLE_UPLOAD_FEATURE)
    {
        return None;
    }
    let binding = description.select_transport_binding(
        arkret_wire::ServiceOperationId::SelfBlobCommandUploadV1,
        &[arkret_wire::BindingKind::Tus],
    )?;
    let TransportBinding::Tus { base_url, .. } = binding else {
        return None;
    };
    Url::parse(base_url).ok()
}

fn b64_metadata_value(value: &str) -> String {
    base64_standard_encode(value)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobDownloadOptions {
    pub purpose: Option<String>,
    pub range: Option<String>,
    pub max_bytes: usize,
}

impl Default for BlobDownloadOptions {
    fn default() -> Self {
        Self {
            purpose: None,
            range: None,
            max_bytes: MAX_RESPONSE_BODY_BYTES,
        }
    }
}

impl BlobDownloadOptions {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn purpose(mut self, purpose: impl Into<String>) -> Self {
        self.purpose = Some(purpose.into());
        self
    }

    #[must_use]
    pub fn range(mut self, range: impl Into<String>) -> Self {
        self.range = Some(range.into());
        self
    }

    #[must_use]
    pub fn max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }
}

pub(super) fn upload_request_options(options: &ClientRequestOptions) -> ClientRequestOptions {
    let mut options = options.clone();
    options.idempotency_key.get_or_insert_with(|| {
        arkret_wire::uuid_v7_at(arkret_canonical::Timestamp::now().as_millisecond().max(0) as u64)
            .to_string()
    });
    options
}

impl Client {
    pub async fn consent_list(
        &self,
        query: &arkret_wire::cursor::PageQuery,
    ) -> Result<arkret_models_collaboration::consent_operations::ConsentPage> {
        query.validate(200)?;
        let builder = self
            .operation_request(Operation::SelfConsentReadListV1)?
            .query(query);
        let page: arkret_models_collaboration::consent_operations::ConsentPage =
            self.send_json(builder).await?;
        page.validate()?;
        Ok(page)
    }

    pub async fn read_cursor_list(
        &self,
        realm_id: Option<&arkret_wire::RealmId>,
        query: &arkret_wire::cursor::PageQuery,
    ) -> Result<arkret_models_collaboration::objects::read_receipts::ReadCursorPage> {
        query.validate(200)?;
        let mut builder = self
            .operation_request(Operation::SelfReadCursorReadListV1)?
            .query(query);
        if let Some(realm_id) = realm_id {
            builder = builder.query(&[("realm_id", realm_id.as_str())]);
        }
        let page: arkret_models_collaboration::objects::read_receipts::ReadCursorPage =
            self.send_json(builder).await?;
        page.validate_for_request(realm_id, query)?;
        Ok(page)
    }

    fn tus_request(&self, method: Method, url: Url) -> Result<crate::request::PlannedRequest> {
        validate_base_url(&url, self.allow_insecure_localhost)?;
        if url.origin() != self.base_url.origin()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::Protocol(
                "resumable upload requires the Station origin without userinfo or fragments"
                    .to_owned(),
            ));
        }
        let builder =
            self.authenticated_builder(Operation::SelfBlobCommandUploadV1, method, url, true)?;
        #[cfg(not(target_arch = "wasm32"))]
        let builder = match self.default_timeout {
            Some(timeout) => builder.timeout(timeout),
            None => builder,
        };
        Ok(crate::request::PlannedRequest {
            operation: None,
            builder,
        })
    }

    pub async fn blob_presign(
        &self,
        body: &BlobPresignRequestBody,
    ) -> Result<BlobPresignResponseBody> {
        self.send_operation(Operation::SelfBlobCommandPresignV1, body)
            .await
    }

    pub async fn blob_upload_bytes(
        &self,
        metadata: &BlobUploadMetadata,
        bytes: Vec<u8>,
    ) -> Result<BlobUploadResponseBody> {
        self.blob_upload_bytes_with_options(metadata, bytes, &ClientRequestOptions::new())
            .await
    }

    pub async fn blob_upload_bytes_with_options(
        &self,
        metadata: &BlobUploadMetadata,
        bytes: Vec<u8>,
        options: &ClientRequestOptions,
    ) -> Result<BlobUploadResponseBody> {
        // RFC 9421 signs the exact multipart bytes, including its boundary.
        // Reqwest's streaming Form body cannot expose those bytes to the signer.
        if metadata.size_bytes != bytes.len() as u64 {
            return Err(Error::Protocol(
                "Blob size differs from its exact bytes".into(),
            ));
        }
        let media_type = metadata
            .media_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        validate_header_value("Content-Type", media_type)?;
        if metadata.encryption.is_some()
            && (media_type != "application/octet-stream" || metadata.filename.is_some())
        {
            return Err(Error::Protocol(
                "ciphertext blob upload exposes plaintext metadata".into(),
            ));
        }
        let mut fields = vec![
            (
                "encryption",
                arkret_canonical::canonical_json_string(&metadata.encryption)?,
            ),
            ("size_bytes", metadata.size_bytes.to_string()),
            ("media_type", media_type.to_owned()),
        ];
        if let Some(scope) = &metadata.scope_ref {
            fields.push((
                "scope_ref",
                arkret_canonical::canonical::canonical_json_string(scope)?,
            ));
        }
        if let Some(digest) = &metadata.content_digest {
            fields.push(("content_digest", digest.to_string()));
        }
        if let Some(filename) = &metadata.filename {
            fields.push(("filename", filename.clone()));
        }
        let hash = arkret_canonical::canonical_sha256(metadata)?;
        // Multipart boundaries are limited to 70 bytes (RFC 2046).
        let boundary_digest = &hash.trim_start_matches("sha256:")[..48];
        let boundary = (0..16)
            .map(|index| format!("arkret-{boundary_digest}-{index}"))
            .find(|boundary| {
                !bytes
                    .windows(boundary.len())
                    .any(|part| part == boundary.as_bytes())
                    && fields
                        .iter()
                        .all(|(_, value)| !value.contains(boundary.as_str()))
            })
            .ok_or_else(|| Error::Protocol("Blob multipart boundary collision".into()))?;
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"content\"\r\nContent-Type: {media_type}\r\n\r\n").as_bytes());
        body.extend_from_slice(&bytes);
        body.extend_from_slice(b"\r\n");
        for (name, value) in fields {
            body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes());
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        let builder = self
            .operation_request(Operation::SelfBlobCommandUploadV1)?
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body);
        self.send_json(self.apply_request_options(builder, &upload_request_options(options))?)
            .await
    }

    /// Canonical multipart with a bounded native body source.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn blob_upload_stream<S>(
        &self,
        metadata: &BlobUploadMetadata,
        stream: S,
    ) -> Result<BlobUploadResponseBody>
    where
        S: futures_util::Stream<Item = std::result::Result<Vec<u8>, std::io::Error>>
            + Send
            + 'static,
    {
        self.blob_upload_stream_with_options(metadata, stream, &ClientRequestOptions::new())
            .await
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub async fn blob_upload_stream_with_options<S>(
        &self,
        metadata: &BlobUploadMetadata,
        stream: S,
        options: &ClientRequestOptions,
    ) -> Result<BlobUploadResponseBody>
    where
        S: futures_util::Stream<Item = std::result::Result<Vec<u8>, std::io::Error>>
            + Send
            + 'static,
    {
        let part = reqwest::multipart::Part::stream_with_length(
            reqwest::Body::wrap_stream(stream),
            metadata.size_bytes,
        );
        self.blob_upload_part(metadata, part, options).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn blob_upload_part(
        &self,
        metadata: &BlobUploadMetadata,
        content: reqwest::multipart::Part,
        options: &ClientRequestOptions,
    ) -> Result<BlobUploadResponseBody> {
        let media_type = metadata
            .media_type
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or("application/octet-stream");
        if metadata.encryption.is_some()
            && (media_type != "application/octet-stream" || metadata.filename.is_some())
        {
            return Err(Error::Protocol(
                "ciphertext blob media_type must be application/octet-stream".to_owned(),
            ));
        }
        let encryption = reqwest::multipart::Part::text(arkret_canonical::canonical_json_string(
            &metadata.encryption,
        )?)
        .mime_str("application/json")
        .map_err(|error| Error::Protocol(format!("blob encryption: {error}")))?;
        let mut content = content
            .mime_str(media_type)
            .map_err(|error| Error::Protocol(format!("blob media_type: {error}")))?;
        if let Some(filename) = metadata.filename.as_ref() {
            content = content.file_name(filename.clone());
        }
        let mut form = reqwest::multipart::Form::new()
            .part("content", content)
            .part("encryption", encryption)
            .text("size_bytes", metadata.size_bytes.to_string())
            .text("media_type", media_type.to_owned());
        if let Some(scope) = metadata.scope_ref.as_ref() {
            form = form.text(
                "scope_ref",
                arkret_canonical::canonical::canonical_json_string(scope)?,
            );
        }
        if let Some(content_digest) = metadata.content_digest.as_ref() {
            form = form.text("content_digest", content_digest.as_str().to_owned());
        }
        if let Some(filename) = metadata.filename.as_ref() {
            form = form.text("filename", filename.clone());
        }
        let builder = self
            .operation_request(Operation::SelfBlobCommandUploadV1)?
            .multipart(form);
        self.send_json(self.apply_request_options(builder, &upload_request_options(options))?)
            .await
    }

    /// Download blob bytes with the default response-size cap.
    pub async fn blob_download(&self, blob_ref: &BlobRef, range: Option<&str>) -> Result<Vec<u8>> {
        let options = match range {
            Some(range) => BlobDownloadOptions::new().range(range.to_owned()),
            None => BlobDownloadOptions::new(),
        };
        self.blob_download_bytes(blob_ref, &options).await
    }

    /// Open an authenticated blob download response for progressive readers.
    ///
    /// Callers that need segment-by-segment decryption or playback should use
    /// this method with `Range` and consume the returned response stream
    /// directly. The convenience bytes methods below add a memory cap before
    /// materializing the response into a `Vec<u8>`.
    pub async fn blob_download_response_with_options(
        &self,
        blob_ref: &BlobRef,
        options: &BlobDownloadOptions,
        request_options: &ClientRequestOptions,
    ) -> Result<BlobDownloadResponse> {
        let mut builder = self.blob_read_request(
            Operation::SelfBlobResourceGetV1,
            blob_ref,
            options.purpose.as_deref(),
        )?;
        if let Some(range) = options
            .range
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            validate_header_value("Range", range)?;
            builder = builder.header(RANGE, range);
        }
        let builder = self.apply_request_options(builder, request_options)?;
        let response = self.execute_direct_blob_read(builder).await?;
        if matches!(response.status().as_u16(), 200 | 206) {
            return Ok(response);
        }
        if !response.status().is_client_error() && !response.status().is_server_error() {
            return Err(Error::Protocol(format!(
                "Unexpected Blob GET status {}",
                response.status().as_u16()
            )));
        }
        #[cfg(not(target_arch = "wasm32"))]
        return Self::require_success(response).await;
        #[cfg(target_arch = "wasm32")]
        return Err(response.into_api_error().await);
    }

    /// Read visible Blob headers using the registered HEAD operation.
    pub async fn blob_head(
        &self,
        blob_ref: &BlobRef,
        purpose: Option<&str>,
        request_options: &ClientRequestOptions,
    ) -> Result<HeaderMap> {
        let builder =
            self.blob_read_request(Operation::SelfBlobResourceHeadV1, blob_ref, purpose)?;
        let response = self
            .execute_direct_blob_read(self.apply_request_options(builder, request_options)?)
            .await?;
        let status = response.status().as_u16();
        if status != 200 {
            let retry_after = crate::RetryAfterHint::from_headers(response.headers());
            return Err(Error::HeadStatus {
                status,
                retry_after_ms: retry_after
                    .as_ref()
                    .and_then(crate::RetryAfterHint::delay_ms),
                retry_after,
            });
        }
        Ok(response.headers().clone())
    }

    fn blob_read_request(
        &self,
        operation: Operation,
        blob_ref: &BlobRef,
        purpose: Option<&str>,
    ) -> Result<crate::request::PlannedRequest> {
        let mut builder = self.operation_request(bind(operation, blob_ref.as_str())?)?;
        if let Some(purpose) = purpose.map(str::trim).filter(|value| !value.is_empty()) {
            builder = builder.query(&[("purpose", purpose)]);
        }
        Ok(builder)
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn execute_direct_blob_read(
        &self,
        builder: crate::request::PlannedRequest,
    ) -> Result<BlobDownloadResponse> {
        let mut direct = self.clone();
        direct.http = self.direct_blob_http.clone().ok_or_else(|| {
            Error::Protocol("Blob reads require a native transport with redirects disabled".into())
        })?;
        direct.execute(builder).await
    }

    /// Download blob bytes. The body is read incrementally with the cap in
    /// [`BlobDownloadOptions::max_bytes`] so a hostile peer cannot materialize
    /// an unbounded or gzip-amplified body into memory.
    pub async fn blob_download_bytes(
        &self,
        blob_ref: &BlobRef,
        options: &BlobDownloadOptions,
    ) -> Result<Vec<u8>> {
        self.blob_download_bytes_with_options(blob_ref, options, &ClientRequestOptions::default())
            .await
    }

    pub async fn blob_download_bytes_with_options(
        &self,
        blob_ref: &BlobRef,
        options: &BlobDownloadOptions,
        request_options: &ClientRequestOptions,
    ) -> Result<Vec<u8>> {
        let limit = options.max_bytes;
        if limit == 0 {
            return Err(Error::Protocol(
                "blob download max_bytes must be greater than zero".to_owned(),
            ));
        }
        let response = self
            .blob_download_response_with_options(blob_ref, options, request_options)
            .await?;
        #[cfg(not(target_arch = "wasm32"))]
        return read_body_limited(response, limit).await;
        #[cfg(target_arch = "wasm32")]
        return response.read_body_limited(limit).await;
    }

    /// Drive one payload through a describe-discovered tus binding:
    /// create -> PATCH loop, with HEAD recovery after ambiguous completion. Any caller-level
    /// fallback to the canonical multipart upload should remain outside this primitive.
    /// Recovery requires a bound retry identity. Probes and repeated chunks
    /// share the Station upload ledger and the five-minute call window.
    pub async fn blob_upload_resumable(
        &self,
        base_url: Url,
        payload: &[u8],
        options: &BlobResumableUploadOptions,
    ) -> Result<BlobUploadResponseBody> {
        if options.chunk_bytes == 0 {
            return Err(Error::Protocol(
                "resumable upload chunk_bytes must be greater than zero".to_owned(),
            ));
        }
        let mut keys = std::collections::HashSet::new();
        for (key, value) in &options.metadata {
            if !matches!(
                key.as_str(),
                "scope_ref" | "content_digest" | "media_type" | "filename"
            ) || !keys.insert(key)
            {
                return Err(Error::Protocol(
                    "invalid resumable upload metadata key".to_owned(),
                ));
            }
            if options.encryption.is_some()
                && (key == "filename"
                    || (key == "media_type" && value != "application/octet-stream"))
            {
                return Err(Error::Protocol(
                    "ciphertext upload metadata exposes plaintext metadata".to_owned(),
                ));
            }
        }
        let encryption = arkret_canonical::canonical_json_string(&options.encryption)?;
        let mut upload_metadata = options
            .metadata
            .iter()
            .map(|(key, value)| format!("{key} {}", b64_metadata_value(value)))
            .collect::<Vec<_>>()
            .join(",");
        if !upload_metadata.is_empty() {
            upload_metadata.push(',');
        }
        upload_metadata.push_str(&format!("encryption {}", b64_metadata_value(&encryption)));
        let mut security_transaction_create_request_body = self
            .tus_request(Method::POST, base_url.clone())?
            .header("tus-resumable", TUS_VERSION)
            .header("upload-length", payload.len().to_string());
        security_transaction_create_request_body =
            security_transaction_create_request_body.header("upload-metadata", upload_metadata);
        let request_options = upload_request_options(&ClientRequestOptions {
            idempotency_key: options.idempotency_key.clone(),
            ..Default::default()
        });
        let create = self
            .execute_tus(
                self.apply_request_options(
                    security_transaction_create_request_body,
                    &request_options,
                )?,
                None,
            )
            .await?;
        let create = Self::require_success(create).await?;
        if create.status() != reqwest::StatusCode::CREATED {
            return Err(Error::Protocol(
                "expected 201 for resumable upload creation".into(),
            ));
        }
        let location = create
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| {
                Error::Protocol("resumable upload create returned no Location".to_owned())
            })?;
        let upload_url = base_url
            .join(location)
            .map_err(|error| Error::Protocol(format!("unresolvable upload Location: {error}")))?;
        if upload_url.origin() != base_url.origin() {
            return Err(Error::Protocol(
                "resumable upload Location changed origin".to_owned(),
            ));
        }

        if payload.is_empty() {
            return tus_blob_result(create.headers());
        }
        let key = self.operation_retry_key(Operation::SelfBlobCommandUploadV1);
        let retry = crate::RetryConfig::standard(options.max_chunk_retries);
        let started = web_time::Instant::now();
        let mut attempts = 0usize;
        let mut offset = 0usize;
        let mut probe = false;
        let mut resend = false;
        loop {
            let end = offset
                .saturating_add(options.chunk_bytes)
                .min(payload.len());
            let request = if probe {
                self.tus_request(Method::HEAD, upload_url.clone())?
                    .header("tus-resumable", TUS_VERSION)
            } else {
                self.tus_request(Method::PATCH, upload_url.clone())?
                    .header("tus-resumable", TUS_VERSION)
                    .header("content-type", "application/offset+octet-stream")
                    .header("upload-offset", offset.to_string())
                    .body(payload[offset..end].to_vec())
            };
            let sent = self
                .execute_tus(request, if resend { key.as_ref() } else { None })
                .await;
            let failure = match sent {
                Ok(response) if response.status().is_success() => {
                    if !probe && response.status() != reqwest::StatusCode::NO_CONTENT {
                        return Err(Error::Protocol("expected 204 for resumable PATCH".into()));
                    }
                    let committed = tus_offset(response.headers())?;
                    if committed > end || committed < offset || (!probe && committed != end) {
                        return Err(Error::Protocol("unexpected resumable Upload-Offset".into()));
                    }
                    if committed == payload.len() {
                        return tus_blob_result(response.headers());
                    }
                    // A successful HEAD can show partial progress. Only an
                    // unchanged offset requires resending the previous chunk.
                    resend = committed == offset;
                    if !resend {
                        attempts = 0;
                    }
                    offset = committed;
                    probe = false;
                    continue;
                }
                Ok(response) => {
                    let status = response.status().as_u16();
                    let invalid_hint = response
                        .headers()
                        .contains_key(reqwest::header::RETRY_AFTER)
                        && crate::retry_after_ms(response.headers()).is_none();
                    let error = crate::client_internals::api_error_from_response(response).await;
                    if invalid_hint
                        || !(matches!(status, 408 | 423 | 429 | 500 | 502 | 503 | 504)
                            || (!probe && status == 409))
                    {
                        return Err(error);
                    }
                    error
                }
                Err(error @ Error::Http(_)) => error,
                Err(error) => return Err(error),
            };
            if attempts >= retry.max_retries
                || key.is_none()
                || failure.retry_hint() == crate::RetryHint::MalformedOrOverflow
            {
                return Err(failure);
            }
            attempts += 1;
            let delay = retry.delay_for_failure(attempts, &failure);
            if delay > arkret_retry::SPEC_RETRY_WINDOW.saturating_sub(started.elapsed()) {
                return Err(failure);
            }
            wait_for_upload_retry(delay).await?;
            // Both recovery probes and retransmissions consume the same
            // Station upload budget. Never replay an ambiguous PATCH blind.
            resend = true;
            probe = true;
        }
    }

    pub async fn keys_query(
        &self,
        request: &KeysQueryRequestBody,
    ) -> Result<KeysQueryResponseBody> {
        request.validate()?;
        let outcome: KeysQueryResponseBody = self
            .send_operation(Operation::SelfKeysReadLookupV1, request)
            .await?;
        outcome.validate()?;
        Ok(outcome)
    }

    pub async fn keypackages_upload(
        &self,
        request: &KeyPackagesUploadRequestBody,
    ) -> Result<KeyPackagesUploadResponseBody> {
        self.send_operation(Operation::SelfKeysKeypackagesCommandUploadV1, request)
            .await
    }

    pub async fn keypackages_claim(
        &self,
        request: &KeyPackagesClaimRequestBody,
    ) -> Result<KeyPackagesClaimResponseBody> {
        self.send_operation_with_options(
            Operation::SelfKeysKeypackagesCommandClaimV1,
            request,
            &ClientRequestOptions::new().idempotency_key(request.claim_request_id.as_str()),
        )
        .await
    }

    pub async fn keypackages_consume(
        &self,
        request: &RecipientMlsDurableReceipt,
    ) -> Result<KeyPackagesConsumeResponseBody> {
        let response = self
            .send_operation(Operation::SelfKeysKeypackagesCommandConsumeV1, request)
            .await?;
        verify_consume_response(request, &response)?;
        Ok(response)
    }

    pub async fn keypackages_revoke(
        &self,
        request: &KeyPackagesRevokeRequestBody,
    ) -> Result<KeyPackagesRevokeResponseBody> {
        self.send_operation(Operation::SelfKeysKeypackagesCommandRevokeV1, request)
            .await
    }

    /// Read the byte-identical claim outcome that allocated `claim_id`, for
    /// the claim record's own endpoint (`ak.self.keys.keypackage_claim.read.resolve.v1`).
    pub async fn keypackages_claim_query(
        &self,
        request: &KeyPackagesClaimQueryRequestBody,
    ) -> Result<KeyPackagesClaimResponseBody> {
        self.send_operation(Operation::SelfKeysKeypackageClaimReadResolveV1, request)
            .await
    }

    /// Read the holder's live registers, including Station-CAS-only entries.
    /// This diagnostic snapshot never advances a subscription cursor or grants
    /// write authority over a service-owned register (account-data section 5.5).
    pub async fn account_data_list(
        &self,
        query: &arkret_wire::cursor::PageQuery,
    ) -> Result<AccountDataPage> {
        query.validate(200)?;
        let builder = self
            .operation_request(Operation::SelfAccountDataReadListV1)?
            .query(query);
        let list: AccountDataPage = self.send_json(builder).await?;
        list.validate()?;
        Ok(list)
    }

    /// Read one account-data entry.
    pub async fn account_data_get(&self, account_data_key: &str) -> Result<AccountDataEntry> {
        reject_path_segment(account_data_key)?;
        let entry: AccountDataEntry = self
            .get_operation(bind(
                Operation::SelfAccountDataResourceGetV1,
                account_data_key,
            )?)
            .await?;
        if entry.account_data_key != account_data_key {
            return Err(Error::Protocol(
                "account data response names another key".into(),
            ));
        }
        Ok(entry)
    }

    pub async fn send_device_messages(
        &self,
        idempotency_key: &str,
        request: &DeviceMessagesSendRequestBody,
    ) -> Result<DeviceMessagesSendResponseBody> {
        let options = ClientRequestOptions::new().idempotency_key(idempotency_key);
        self.send_operation_with_options(
            Operation::SelfDeviceMessagesCommandSendV1,
            request,
            &options,
        )
        .await
    }

    pub async fn receive_device_messages(
        &self,
        after: Option<&str>,
        limit: Option<u32>,
    ) -> Result<DeviceMessagesGetResponseBody> {
        let mut builder = self.operation_request(Operation::SelfDeviceMessagesReadListV1)?;
        if let Some(after) = after {
            builder = builder.query(&[("after", after)]);
        }
        if let Some(limit) = limit {
            builder = builder.query(&[("limit", limit)]);
        }
        self.send_json(builder).await
    }

    pub async fn ack_device_messages(
        &self,
        request: &DeviceMessagesAcknowledgementRequestBody,
    ) -> Result<DeviceMessagesAcknowledgementResponseBody> {
        self.send_operation(Operation::SelfDeviceMessagesCommandAckV1, request)
            .await
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn wait_for_upload_retry(delay: std::time::Duration) -> Result<()> {
    tokio::time::sleep(delay).await;
    Ok(())
}

#[cfg(target_arch = "wasm32")]
async fn wait_for_upload_retry(delay: std::time::Duration) -> Result<()> {
    #[wasm_bindgen::prelude::wasm_bindgen(
        inline_js = "export function wait_for_tus(ms) { return new Promise(resolve => globalThis.setTimeout(resolve, ms)); }"
    )]
    extern "C" {
        #[wasm_bindgen::prelude::wasm_bindgen(catch)]
        async fn wait_for_tus(
            ms: u32,
        ) -> std::result::Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;
    }
    let ms = u32::try_from(delay.as_nanos().div_ceil(1_000_000))
        .map_err(|_| Error::Protocol("upload retry delay out of range".into()))?;
    wait_for_tus(ms)
        .await
        .map_err(|_| Error::Http("browser timer unavailable".into()))?;
    Ok(())
}

fn tus_offset(headers: &HeaderMap) -> Result<usize> {
    let mut values = headers.get_all("upload-offset").iter();
    values
        .next()
        .filter(|_| values.next().is_none())
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| Error::Protocol("missing or invalid Upload-Offset".to_owned()))
}

fn tus_blob_result(headers: &HeaderMap) -> Result<BlobUploadResponseBody> {
    let mut values = headers.get_all("arkret-blob-result").iter();
    let value = values
        .next()
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 4096)
        .ok_or_else(|| Error::Protocol("missing or invalid Arkret-Blob-Result".to_owned()))?;
    if values.next().is_some() {
        return Err(Error::Protocol("duplicate Arkret-Blob-Result".to_owned()));
    }
    let decoded = arkret_canonical::base64url_decode(value)?;
    if arkret_canonical::base64url_encode(&decoded) != value {
        return Err(Error::Protocol(
            "noncanonical Arkret-Blob-Result encoding".to_owned(),
        ));
    }
    let result: BlobUploadResponseBody = serde_json::from_slice(&decoded)
        .map_err(|err| Error::Protocol(format!("invalid Arkret-Blob-Result: {err}")))?;
    if arkret_canonical::canonical::canonical_json_bytes(&result)? != decoded {
        return Err(Error::Protocol(
            "noncanonical Arkret-Blob-Result JSON".to_owned(),
        ));
    }
    Ok(result)
}

// The response key is authenticated only for this single submission.
// Realm Device callers must also verify governance at the consumption time.
fn verify_consume_response(
    request: &RecipientMlsDurableReceipt,
    response: &KeyPackagesConsumeResponseBody,
) -> Result<()> {
    let receipt = response
        .consume_receipt
        .reconstruct(request.clone())
        .map_err(|reason| Error::Protocol(reason.into()))?;
    let key = &response.consume_signing_key;
    let method = key.verification_method.as_str();
    let issuer = arkret_identity::verification_method_did(method)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    if !matches!(
        request.recipient,
        arkret_models_crypto::RecipientMlsDurableSigner::RealmDevice { .. }
    ) && arkret_wire::project_did_to_core_id(&issuer)? != request.recipient_id
    {
        return Err(Error::Protocol(
            "consume signer differs from recipient Station".into(),
        ));
    }
    let public_key: [u8; 32] =
        arkret_canonical::base64url_decode(key.public_key_base64url.as_str())
            .map_err(|error| Error::Protocol(error.to_string()))?
            .try_into()
            .map_err(|_| Error::Protocol("invalid consume signing key length".into()))?;
    let bytes = receipt
        .canonical_signing_bytes()
        .map_err(|error| Error::Protocol(error.to_string()))?;
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &public_key,
        method,
        &bytes,
        &receipt.signature,
    )
    .map_err(|error| Error::Protocol(error.to_string()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::ClientBuilder;

    #[test]
    fn compact_consume_response_binds_frozen_request_station_and_response_key() {
        use arkret_models_crypto::{
            KeyPackageConsumeReceipt, KeyPackageConsumeReceiptProjection,
            KeyPackageConsumeSigningKey,
        };
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/keypackage-write-transcript-fixture.json",
        )
        .unwrap();
        let mut receipt: KeyPackageConsumeReceipt = serde_json::from_value(
            fixture["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["name"] == "consume_receipt_single_source_coordinates")
                .unwrap()["signed_receipt"]
                .clone(),
        )
        .unwrap();
        let seed = [71; 32];
        let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
        let request = receipt.recipient_durable_receipt.clone();
        let make_response = |receipt: &mut KeyPackageConsumeReceipt, method: &str| {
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
        };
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
}
