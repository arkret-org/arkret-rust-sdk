//! Browser multipart consumes a Blob without copying its full body into Rust.
//! Authentication is built by the same Client request path as byte uploads.
use arkret_models_collaboration::objects::blob::{BlobUploadMetadata, BlobUploadResponseBody};
use arkret_wire::ServiceOperationId as Operation;
use futures_util::{Stream, StreamExt as _};
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use super::data::upload_request_options;
use crate::{Client, ClientRequestOptions, Error, Result};

/// A direct browser Blob response. Dropping the response or its body stream
/// aborts any outstanding fetch without reading the rest of the object.
pub struct BlobDownloadResponse {
    status: StatusCode,
    headers: HeaderMap,
    reader: Option<web_sys::ReadableStreamDefaultReader>,
    _abort: AbortDownload,
}

struct AbortDownload(web_sys::AbortController);

impl Drop for AbortDownload {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn download_error(_: JsValue) -> Error {
    Error::Http("browser Blob read failed or was redirected".into())
}

impl BlobDownloadResponse {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn bytes_stream(self) -> impl Stream<Item = Result<Vec<u8>>> {
        futures_util::stream::try_unfold(self, |response| async move {
            let Some(reader) = &response.reader else {
                return Ok(None);
            };
            let item = JsFuture::from(reader.read())
                .await
                .map_err(download_error)?;
            if js_sys::Reflect::get(&item, &JsValue::from_str("done"))
                .map_err(download_error)?
                .as_bool()
                == Some(true)
            {
                return Ok(None);
            }
            let value =
                js_sys::Reflect::get(&item, &JsValue::from_str("value")).map_err(download_error)?;
            Ok(Some((js_sys::Uint8Array::new(&value).to_vec(), response)))
        })
    }

    pub(super) async fn read_body_limited(self, limit: usize) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let body = self.bytes_stream();
        futures_util::pin_mut!(body);
        while let Some(chunk) = body.next().await {
            let chunk = chunk?;
            if bytes.len().saturating_add(chunk.len()) > limit {
                return Err(Error::Protocol(format!(
                    "Blob response exceeds {limit} bytes"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    pub(super) async fn into_api_error(self) -> Error {
        let status = self.status.as_u16();
        let retry_after = crate::RetryAfterHint::from_headers(&self.headers);
        match self
            .read_body_limited(crate::client_internals::MAX_RESPONSE_BODY_BYTES)
            .await
        {
            Ok(bytes) => match serde_json::from_slice::<arkret_wire::Problem>(&bytes) {
                Ok(error) => Error::Api {
                    status,
                    error: Box::new(error),
                    retry_after,
                },
                Err(_) => Error::Http(format!("Blob GET returned HTTP {status}")),
            },
            Err(error) => error,
        }
    }
}

impl Client {
    pub(super) async fn execute_direct_blob_read(
        &self,
        builder: crate::request::PlannedRequest,
    ) -> Result<BlobDownloadResponse> {
        crate::client_internals::validate_request_builder(&builder)?;
        let prepared = self.build_signed_request(builder.builder, None)?;
        let headers = web_sys::Headers::new().map_err(download_error)?;
        for (name, value) in prepared.headers() {
            headers
                .append(
                    name.as_str(),
                    value
                        .to_str()
                        .map_err(|error| Error::Protocol(error.to_string()))?,
                )
                .map_err(download_error)?;
        }
        let abort = AbortDownload(web_sys::AbortController::new().map_err(download_error)?);
        let init = web_sys::RequestInit::new();
        init.set_method(prepared.method().as_str());
        init.set_headers(&headers);
        init.set_credentials(web_sys::RequestCredentials::Omit);
        init.set_redirect(web_sys::RequestRedirect::Error);
        init.set_signal(Some(&abort.0.signal()));
        let request = web_sys::Request::new_with_str_and_init(prepared.url().as_str(), &init)
            .map_err(download_error)?;
        let response: web_sys::Response = fetch_blob_request(request)
            .await
            .map_err(download_error)?
            .dyn_into()
            .map_err(download_error)?;
        let status = StatusCode::from_u16(response.status())
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let mut headers = HeaderMap::new();
        for entry in response.headers().entries() {
            let pair = js_sys::Array::from(&entry.map_err(download_error)?);
            let name = pair
                .get(0)
                .as_string()
                .ok_or_else(|| Error::Protocol("invalid Blob header name".into()))?;
            let value = pair
                .get(1)
                .as_string()
                .ok_or_else(|| Error::Protocol("invalid Blob header value".into()))?;
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|error| Error::Protocol(error.to_string()))?;
            let value = HeaderValue::from_str(&value)
                .map_err(|error| Error::Protocol(error.to_string()))?;
            headers.append(name, value);
        }
        let reader = response
            .body()
            .map(|body| body.get_reader().dyn_into())
            .transpose()
            .map_err(|value: js_sys::Object| download_error(value.into()))?;
        Ok(BlobDownloadResponse {
            status,
            headers,
            reader,
            _abort: abort,
        })
    }
}

#[wasm_bindgen::prelude::wasm_bindgen(
    inline_js = "export function fetch_blob_request(request) { return globalThis.fetch(request); }"
)]
extern "C" {
    #[wasm_bindgen::prelude::wasm_bindgen(catch)]
    async fn fetch_blob_request(request: web_sys::Request)
    -> std::result::Result<JsValue, JsValue>;
}

fn js(error: impl Into<JsValue>) -> Error {
    let error = error.into();
    Error::Http(format!("browser Blob upload: {error:?}"))
}

struct AbortUpload {
    window: web_sys::Window,
    controller: web_sys::AbortController,
    timer: i32,
    _callback: Closure<dyn FnMut()>,
}
impl Drop for AbortUpload {
    fn drop(&mut self) {
        self.controller.abort();
        self.window.clear_timeout_with_handle(self.timer);
    }
}

impl Client {
    /// Canonical multipart through Fetch/FormData with a browser-owned Blob.
    /// Future cancellation aborts Fetch; redirects and ambient cookies are refused.
    pub async fn blob_upload_browser_blob(
        &self,
        metadata: &BlobUploadMetadata,
        blob: &web_sys::Blob,
    ) -> Result<BlobUploadResponseBody> {
        self.blob_upload_browser_blob_with_options(metadata, blob, &ClientRequestOptions::new())
            .await
    }

    pub async fn blob_upload_browser_blob_with_options(
        &self,
        metadata: &BlobUploadMetadata,
        blob: &web_sys::Blob,
        options: &ClientRequestOptions,
    ) -> Result<BlobUploadResponseBody> {
        if blob.size() as u64 != metadata.size_bytes {
            return Err(Error::Protocol(
                "Blob body size differs from upload metadata".into(),
            ));
        }
        if self.http_message_signer.is_some() {
            return Err(Error::Protocol(
                "streaming browser Blob upload requires the session authentication path".into(),
            ));
        }
        let mime = metadata
            .media_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        if metadata.encryption.is_some()
            && (mime != "application/octet-stream" || metadata.filename.is_some())
        {
            return Err(Error::Protocol(
                "ciphertext upload exposes private metadata".into(),
            ));
        }
        let prepared = self
            .apply_request_options(
                self.operation_request(Operation::SelfBlobCommandUploadV1)?,
                &upload_request_options(options),
            )?
            .build()
            .map_err(|e| Error::Http(e.to_string()))?;
        let headers = web_sys::Headers::new().map_err(js)?;
        for (name, value) in prepared.headers() {
            headers
                .append(
                    name.as_str(),
                    value.to_str().map_err(|e| Error::Protocol(e.to_string()))?,
                )
                .map_err(js)?;
        }
        let form = web_sys::FormData::new().map_err(js)?;
        form.append_with_blob_and_filename(
            "content",
            blob,
            metadata.filename.as_deref().unwrap_or("blob"),
        )
        .map_err(js)?;
        let properties = web_sys::BlobPropertyBag::new();
        properties.set_type("application/json");
        let parts = js_sys::Array::new();
        parts.push(&JsValue::from_str(
            &arkret_canonical::canonical_json_string(&metadata.encryption)?,
        ));
        let encryption =
            web_sys::Blob::new_with_str_sequence_and_options(&parts, &properties).map_err(js)?;
        form.append_with_blob_and_filename("encryption", &encryption, "encryption")
            .map_err(js)?;
        form.append_with_str("size_bytes", &metadata.size_bytes.to_string())
            .map_err(js)?;
        form.append_with_str("media_type", mime).map_err(js)?;
        if let Some(scope) = &metadata.scope_ref {
            form.append_with_str(
                "scope_ref",
                &arkret_canonical::canonical::canonical_json_string(scope)?,
            )
            .map_err(js)?;
        }
        if let Some(digest) = &metadata.content_digest {
            form.append_with_str("content_digest", digest.as_str())
                .map_err(js)?;
        }
        if let Some(filename) = &metadata.filename {
            form.append_with_str("filename", filename).map_err(js)?;
        }
        let window = web_sys::window()
            .ok_or_else(|| Error::Http("browser upload requires a Window".into()))?;
        let controller = web_sys::AbortController::new().map_err(js)?;
        let signal = controller.signal();
        let callback = Closure::<dyn FnMut()>::new({
            let controller = controller.clone();
            move || controller.abort()
        });
        // The browser Client has no native reqwest timeout field.
        let timeout = std::time::Duration::from_secs(300);
        let timer = window
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                callback.as_ref().unchecked_ref(),
                i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX),
            )
            .map_err(js)?;
        let _abort = AbortUpload {
            window: window.clone(),
            controller,
            timer,
            _callback: callback,
        };
        let init = web_sys::RequestInit::new();
        init.set_method("POST");
        init.set_headers(&headers);
        init.set_body(&form);
        init.set_credentials(web_sys::RequestCredentials::Omit);
        init.set_redirect(web_sys::RequestRedirect::Error);
        init.set_signal(Some(&signal));
        let request =
            web_sys::Request::new_with_str_and_init(prepared.url().as_str(), &init).map_err(js)?;
        let response: web_sys::Response = JsFuture::from(window.fetch_with_request(&request))
            .await
            .map_err(js)?
            .dyn_into()
            .map_err(js)?;
        let status = response.status();
        let retry_after = response
            .headers()
            .get("retry-after")
            .ok()
            .flatten()
            .and_then(|raw| {
                let value = reqwest::header::HeaderValue::from_str(&raw).ok()?;
                let mut headers = HeaderMap::new();
                headers.insert(reqwest::header::RETRY_AFTER, value);
                crate::RetryAfterHint::from_headers(&headers)
            });
        let reader: web_sys::ReadableStreamDefaultReader = response
            .body()
            .ok_or_else(|| Error::Protocol("upload outcome is empty".into()))?
            .get_reader()
            .dyn_into()
            .map_err(js)?;
        let mut bytes = Vec::new();
        loop {
            let item = JsFuture::from(reader.read()).await.map_err(js)?;
            if js_sys::Reflect::get(&item, &JsValue::from_str("done"))
                .map_err(js)?
                .as_bool()
                == Some(true)
            {
                break;
            }
            let part = js_sys::Uint8Array::new(
                &js_sys::Reflect::get(&item, &JsValue::from_str("value")).map_err(js)?,
            );
            if bytes.len().saturating_add(part.length() as usize) > 65_536 {
                return Err(Error::Protocol(
                    "upload outcome exceeds the response bound".into(),
                ));
            }
            bytes.extend(part.to_vec());
        }
        if !(200..300).contains(&status) {
            return match serde_json::from_slice::<arkret_wire::Problem>(&bytes) {
                Ok(error) => Err(Error::Api {
                    status,
                    error: Box::new(error),
                    retry_after,
                }),
                Err(_) => Err(Error::Http(format!("Blob upload returned {status}"))),
            };
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
}
