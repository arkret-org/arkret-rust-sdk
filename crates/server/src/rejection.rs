//! Framework-independent protocol rejection data.

use std::collections::BTreeMap;

use arkret_wire::error_codes::{ErrorCode, ErrorStatusContext};
use arkret_wire::problem_details::Problem;
use arkret_wire::{ReasonCode, RequestId, WireError};
use serde_json::Value;

/// Typed rejection shared by server implementations and framework adapters.
#[derive(Clone, Debug, PartialEq)]
pub struct ProtocolRejection {
    code: ErrorCode,
    reason: Option<ReasonCode>,
    message: Box<str>,
    status_context: Option<ErrorStatusContext>,
    retry_after_ms: Option<u64>,
    details: BTreeMap<String, Value>,
}

impl ProtocolRejection {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            reason: None,
            message: message.into().into_boxed_str(),
            status_context: None,
            retry_after_ms: None,
            details: BTreeMap::new(),
        }
    }

    pub fn with_status_context(mut self, context: ErrorStatusContext) -> Self {
        self.status_context = Some(context);
        self
    }

    pub fn with_retry_after_ms(mut self, retry_after_ms: u64) -> Self {
        self.retry_after_ms = Some(retry_after_ms);
        self
    }

    pub fn with_detail(mut self, key: impl Into<String>, value: Value) -> Self {
        self.details.insert(key.into(), value);
        self
    }

    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn reason(&self) -> Option<&ReasonCode> {
        self.reason.as_ref()
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub const fn status_context(&self) -> Option<ErrorStatusContext> {
        self.status_context
    }

    pub fn http_status(&self) -> u16 {
        self.status_context.map_or_else(
            || self.code.http_status(),
            |context| self.code.http_status_in(context),
        )
    }

    pub fn details(&self) -> &BTreeMap<String, Value> {
        &self.details
    }

    pub const fn retry_after_ms(&self) -> Option<u64> {
        self.retry_after_ms
    }

    /// The RFC 9457 problem this rejection renders as. The request id becomes
    /// the problem's `instance`.
    pub fn into_problem(self, request_id: impl Into<String>) -> Problem {
        let status = self.http_status();
        let mut problem = Problem::new(self.code.as_str(), status, self.message)
            .with_instance(request_id)
            .with_retry_after_ms(self.retry_after_ms);
        for (key, value) in self.details {
            problem = problem.with_extension(key, value);
        }
        if let Some(reason) = self.reason {
            problem = problem.with_extension("reason_code", reason.as_str().into());
        }
        ProblemResponse::new(problem).body
    }
}

impl From<WireError> for ProtocolRejection {
    fn from(error: WireError) -> Self {
        let code = error.error_code().unwrap_or_else(|| match &error {
            WireError::BodyWireBytesExceeded { .. }
            | WireError::BodyCanonicalBytesExceeded { .. } => ErrorCode::PayloadTooLarge,
            WireError::Json(_) => ErrorCode::InvalidRequest,
            WireError::Protocol(_)
            | WireError::Canonical(_)
            | WireError::Identifier(_)
            | WireError::PayloadKindMismatch { .. }
            | WireError::PayloadInvalid { .. } => ErrorCode::SchemaViolation,
            _ => ErrorCode::InternalError,
        });
        // Parser diagnostics and local identifiers must not reach a peer.
        let mut rejection = Self::new(code, code.title());
        rejection.reason = error.reason_code();
        rejection
    }
}

/// A validated RFC 9457 body and response metadata. The body is the
/// single source of status, so a contextual status cannot be lost.
pub struct ProblemResponse {
    pub body: Problem,
    pub request_id: Option<RequestId>,
    pub retry_after_seconds: Option<u64>,
}

impl ProblemResponse {
    pub fn new(body: Problem) -> Self {
        let body = if body.validate().is_ok() {
            body
        } else {
            Problem::from_code("internal_error", "Invalid error response")
        };
        Self {
            request_id: body.instance.as_deref().and_then(|id| id.parse().ok()),
            retry_after_seconds: body.retry_after_ms().map(|ms| ms.div_ceil(1000)),
            body,
        }
    }
}

impl std::fmt::Display for ProtocolRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ProtocolRejection {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_is_derived_from_registry_and_context() {
        let protected = ProtocolRejection::new(ErrorCode::AccountStateBlocked, "inactive")
            .with_status_context(ErrorStatusContext::ProtectedResource);
        let issuance = ProtocolRejection::new(ErrorCode::AccountStateBlocked, "inactive")
            .with_status_context(ErrorStatusContext::SessionIssuanceOrRefresh);
        assert_eq!(protected.http_status(), 403);
        assert_eq!(issuance.http_status(), 403);
    }

    #[test]
    fn envelope_preserves_typed_code_and_details() {
        let envelope = ProtocolRejection::new(ErrorCode::InvalidRequest, "bad selector")
            .with_detail("reason_code", "selector_invalid".into())
            .with_retry_after_ms(250)
            .into_problem("ak:request:test");
        assert_eq!(envelope.code(), "invalid_request");
        assert_eq!(envelope.instance.as_deref(), Some("ak:request:test"));
        assert_eq!(envelope.retry_after_ms(), Some(250));
        assert_eq!(
            envelope.extensions.get("reason_code"),
            Some(&Value::String("selector_invalid".to_owned()))
        );
    }
}
