//! Generic JSON request helpers shared by the typed endpoint modules.

use std::borrow::Cow;
use std::fmt::Display;
use std::sync::LazyLock;

use arkret_wire::{IdempotencyCarrier, ServiceOperationId as Operation};
use reqwest::header::HeaderMap;
use reqwest::{Method, RequestBuilder};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Client, ClientRequestOptions, Error, Result};

pub(crate) fn http_method(operation: Operation) -> Method {
    Method::from_bytes(operation.descriptor().http_method.as_bytes())
        .expect("generated HTTP method")
}

/// A registered operation and its rendered protocol-relative path. Deployment
/// prefixes and query options are never part of the registry selector.
pub(crate) struct Target {
    pub(crate) operation: Operation,
    pub(crate) path: Cow<'static, str>,
}

impl From<Operation> for Target {
    fn from(operation: Operation) -> Self {
        Self {
            operation,
            path: operation.descriptor().http_path.into(),
        }
    }
}

// A typed path must not capture a literal or a competing template. Keep only
// overlapping operation pairs derived from the registry, never caller paths.
fn templates_overlap(a: &str, b: &str) -> bool {
    a.split('/').count() == b.split('/').count()
        && a.split('/')
            .zip(b.split('/'))
            .all(|(a, b)| a == b || a.starts_with('{') || b.starts_with('{'))
}

static OVERLAPS: LazyLock<Vec<(Operation, Operation)>> = LazyLock::new(|| {
    let mut pairs = Vec::new();
    for &template in Operation::ALL {
        let descriptor = template.descriptor();
        if !descriptor.http_path.contains('{') {
            continue;
        }
        for &other in Operation::ALL {
            let candidate = other.descriptor();
            if other != template
                && descriptor.http_method == candidate.http_method
                && templates_overlap(descriptor.http_path, candidate.http_path)
            {
                pairs.push((template, other));
            }
        }
    }
    pairs
});

/// All parameterized v1 operations have exactly one raw path segment to bind.
/// Serialize it as one RFC 3986 segment before operation selection.
pub(crate) fn bind(operation: Operation, segment: impl Display) -> Result<Target> {
    let descriptor = operation.descriptor();
    let (prefix, tail) = descriptor
        .http_path
        .split_once('{')
        .ok_or_else(|| Error::Protocol("operation does not take a path parameter".into()))?;
    let (_, suffix) = tail.split_once('}').expect("registered template");
    let segment = segment.to_string();
    if segment.trim().is_empty()
        || segment.ends_with(' ')
        || segment.contains(['/', '\\', '?', '#', '{', '}'])
        || segment.chars().any(char::is_control)
        || matches!(
            segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
            "." | ".."
        )
    {
        return Err(Error::Protocol("invalid operation path parameter".into()));
    }
    let segment = encode_path_segment(&segment);
    let path = format!("{prefix}{segment}{suffix}");
    if OVERLAPS.iter().any(|&(expected, other)| {
        expected == operation && other.matches_http_request(descriptor.http_method, &path)
    }) {
        return Err(Error::Protocol(
            "operation parameter selects another or ambiguous route".into(),
        ));
    }
    Ok(Target {
        operation,
        path: path.into(),
    })
}

pub(crate) fn encode_path_segment(raw: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            write!(&mut encoded, "%{byte:02X}").expect("write to String");
        }
    }
    encoded
}

/// Keep operation identity through query/body decoration, wait-for validation,
/// signing and native retries. TUS continuation URLs have no service operation.
#[derive(Debug)]
pub(crate) struct PlannedRequest {
    pub(crate) operation: Option<Operation>,
    pub(crate) builder: RequestBuilder,
}

impl PlannedRequest {
    pub(crate) fn header(self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        Self {
            builder: self.builder.header(name.as_ref(), value.as_ref()),
            ..self
        }
    }
    pub(crate) fn headers(self, headers: HeaderMap) -> Self {
        Self {
            builder: self.builder.headers(headers),
            ..self
        }
    }
    pub(crate) fn query(self, query: &impl Serialize) -> Self {
        Self {
            builder: self.builder.query(query),
            ..self
        }
    }
    pub(crate) fn body(self, body: impl Into<reqwest::Body>) -> Self {
        Self {
            builder: self.builder.body(body),
            ..self
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn multipart(self, form: reqwest::multipart::Form) -> Self {
        Self {
            builder: self.builder.multipart(form),
            ..self
        }
    }
    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn build(self) -> reqwest::Result<reqwest::Request> {
        self.builder.build()
    }
}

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

    pub(crate) async fn get_operation<T: DeserializeOwned>(
        &self,
        target: impl Into<Target>,
    ) -> Result<T> {
        self.send_json(self.operation_request(target)?).await
    }

    pub(crate) async fn send_operation<T: Serialize, R: DeserializeOwned>(
        &self,
        target: impl Into<Target>,
        body: &T,
    ) -> Result<R> {
        let target = target.into();
        let operation = target.operation;
        if operation.descriptor().retry_safe == Some(true)
            && matches!(
                operation.idempotency_carrier(),
                Some(IdempotencyCarrier::Body(_))
            )
        {
            return self.post_protocol_replay_safe(target, body).await;
        }
        let builder = self.canonical_json_body(self.operation_request(target)?, body)?;
        self.send_json(builder).await
    }

    pub(crate) async fn send_operation_with_options<T: Serialize, R: DeserializeOwned>(
        &self,
        target: impl Into<Target>,
        body: &T,
        options: &ClientRequestOptions,
    ) -> Result<R> {
        let builder = self.apply_request_options(self.operation_request(target)?, options)?;
        self.send_json(self.canonical_json_body(builder, body)?)
            .await
    }

    /// Serialize a protocol-replay-safe operation exactly once, then reuse
    /// those canonical bytes for every transport attempt. Eligibility is kept
    /// crate-private and is limited to endpoints whose operation contracts
    /// define a durable body-bound request identity.
    pub(crate) async fn post_protocol_replay_safe<T: Serialize, R: DeserializeOwned>(
        &self,
        target: impl Into<Target>,
        body: &T,
    ) -> Result<R> {
        let builder = self.canonical_json_body(self.operation_request(target)?, body)?;
        self.send_json_protocol_replay_safe(builder).await
    }

    pub async fn delete<R: DeserializeOwned>(&self, path: &str) -> Result<R> {
        let builder = self.request(Method::DELETE, path)?;
        self.send_json(builder).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_internals::REVERSE_LOOKUPS;

    fn client() -> Client {
        Client::new("https://example.org/deploy/".parse().unwrap()).unwrap()
    }

    #[test]
    fn holder_commands_do_not_inherit_a_session_from_their_namespace() {
        let mut client = client();
        client.auth = Some(crate::Auth::Bearer("current-session".into()));
        for (op, path) in [
            (
                Operation::GateAccountErasureRequestCommandRecoverV1,
                "/deploy/_arkret/gate/account/erasure-requests/recover",
            ),
            (
                Operation::GateStationEndpointReconfirmationCommandExchangeV1,
                "/deploy/_arkret/gate/station/endpoint-reconfirmations/exchange",
            ),
        ] {
            let request = client.operation_request(op).unwrap().build().unwrap();
            assert_eq!(request.url().path(), path);
            for header in [
                "Authorization",
                "DPoP",
                "X-Arkret-Device-Proof",
                "Signature",
            ] {
                assert!(!request.headers().contains_key(header));
            }
        }
        let register = client
            .operation_request(Operation::SelfEndpointReconfirmationCommandRegisterV1)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            register.headers()["Authorization"],
            "Bearer current-session"
        );
    }

    #[test]
    fn all_registered_plans_render_the_generated_method_and_path_without_reverse_selection() {
        let client = client();
        REVERSE_LOOKUPS.with(|count| count.set(0));
        for &operation in Operation::ALL {
            let d = operation.descriptor();
            let target = match d.http_path.matches('{').count() {
                0 => Target::from(operation),
                1 => bind(operation, "ak:fixture").unwrap(),
                _ => panic!("new template needs multi-segment binding: {operation}"),
            };
            let request = client.operation_request(target).unwrap().build().unwrap();
            assert_eq!(request.method().as_str(), d.http_method);
            let path = request.url().path().strip_prefix("/deploy").unwrap();
            assert_eq!(
                Operation::from_http_request(d.http_method, path),
                Some(operation)
            );
        }
        assert_eq!(REVERSE_LOOKUPS.with(|count| count.get()), 0);
    }

    #[test]
    fn equally_specific_crossing_templates_are_competitors() {
        assert!(templates_overlap(
            "/items/{id}/latest",
            "/items/current/{revision}"
        ));
        assert!(templates_overlap("/items/{id}", "/items/{alias}"));
        assert!(!templates_overlap("/items/{id}", "/items/{id}/history"));
        assert!(!templates_overlap("/items/{id}", "/actors/{id}"));
    }

    #[test]
    fn typed_segments_and_post_literals_select_their_own_routes() {
        for (template, literal, parameter) in [
            (
                Operation::SelfCommittedEventResourceGetV1,
                Operation::SelfCommittedEventStreamSubscribeV1,
                "subscribe",
            ),
            (
                Operation::SelfRealmStateSnapshotResourceGetV1,
                Operation::SelfRealmStateSnapshotHeadReadResolveV1,
                "head",
            ),
        ] {
            let path = literal.descriptor().http_path;
            assert_eq!(Operation::from_http_request("POST", path), Some(literal));
            assert!(!template.matches_http_request("POST", path));
            let target = bind(template, parameter).unwrap();
            assert_eq!(
                Operation::from_http_request("GET", &target.path),
                Some(template)
            );
            for bad in ["", "../", "%2E.", ".%2e", "a?b", "a#b", "a/b"] {
                assert!(bind(template, bad).is_err());
            }
        }
    }

    #[test]
    fn dynamic_path_uses_one_lookup_across_prefix_query_and_wait_for() {
        let client = client();
        REVERSE_LOOKUPS.with(|count| count.set(0));
        let request = client
            .request(Method::POST, "_arkret/self/account/subscribe?catchup=true")
            .unwrap();
        let request = client
            .apply_request_options(
                request,
                &ClientRequestOptions::new().wait_for("ak:cursor:MDE"),
            )
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            request.url().as_str(),
            "https://example.org/deploy/_arkret/self/account/subscribe?catchup=true"
        );
        assert_eq!(request.headers()[crate::HEADER_WAIT_FOR], "ak:cursor:MDE");
        let count = REVERSE_LOOKUPS.with(|count| count.get());
        eprintln!("dynamic account subscribe with wait-for: {count} registry reverse lookups");
        assert_eq!(count, 1);
    }
}
