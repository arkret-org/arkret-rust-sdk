//! Generic JSON request helpers shared by the typed endpoint modules.

use arkret_wire::{IdempotencyCarrier, ServiceOperationId};
use reqwest::Method;
use reqwest::header::CONTENT_TYPE;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Client, ClientRequestOptions, Result};

impl Client {
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let builder = self.request(Method::GET, path)?;
        self.send_json(builder).await
    }

    pub async fn get_with_options<T: DeserializeOwned>(
        &self,
        path: &str,
        options: &ClientRequestOptions,
    ) -> Result<T> {
        let builder = self.apply_request_options(self.request(Method::GET, path)?, options)?;
        self.send_json(builder).await
    }

    pub(crate) async fn post<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<R> {
        if ServiceOperationId::from_http_request("POST", path).is_some_and(|operation| {
            operation.descriptor().retry_safe == Some(true)
                && matches!(
                    operation.idempotency_carrier(),
                    Some(IdempotencyCarrier::Body(_))
                )
        }) {
            return self.post_protocol_replay_safe(path, body).await;
        }
        let builder = self.canonical_json_body(self.request(Method::POST, path)?, body)?;
        self.send_json(builder).await
    }

    pub(crate) async fn post_with_options<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
        options: &ClientRequestOptions,
    ) -> Result<R> {
        let builder = self.apply_request_options(self.request(Method::POST, path)?, options)?;
        self.send_json(self.canonical_json_body(builder, body)?)
            .await
    }

    /// Serialize a protocol-replay-safe operation exactly once, then reuse
    /// those canonical bytes for every transport attempt. Eligibility is kept
    /// crate-private and is limited to endpoints whose operation contracts
    /// define a durable body-bound request identity.
    pub(crate) async fn post_protocol_replay_safe<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<R> {
        let body = arkret_canonical::canonical::canonical_json_bytes(body)?;
        let builder = self
            .request(Method::POST, path)?
            .header(CONTENT_TYPE, "application/json")
            .body(body);
        self.send_json_protocol_replay_safe(builder).await
    }

    pub(crate) async fn put<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<R> {
        let builder = self.canonical_json_body(self.request(Method::PUT, path)?, body)?;
        self.send_json(builder).await
    }

    pub(crate) async fn put_with_options<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
        options: &ClientRequestOptions,
    ) -> Result<R> {
        let builder = self.apply_request_options(self.request(Method::PUT, path)?, options)?;
        self.send_json(self.canonical_json_body(builder, body)?)
            .await
    }

    pub async fn delete<R: DeserializeOwned>(&self, path: &str) -> Result<R> {
        let builder = self.request(Method::DELETE, path)?;
        self.send_json(builder).await
    }
}
