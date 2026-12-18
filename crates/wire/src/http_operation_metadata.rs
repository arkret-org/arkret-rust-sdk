use crate::ServiceOperationId;

/// The protocol location of an operation-level idempotency key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdempotencyCarrier {
    Header(&'static str),
    Body(&'static str),
}

/// One explicit HTTP status response descriptor from the published HTTP binding.
///
/// Returned by [`ServiceOperationId::http_responses`]; `status` is always an
/// explicit HTTP status code (`100..=599`). OpenAPI `default` fallback
/// responses are exposed separately via
/// [`ServiceOperationId::http_default_response`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpResponseDescriptor {
    pub status: u16,
    pub problem_body: bool,
    pub headers: &'static [&'static str],
    pub required_headers: &'static [&'static str],
}

/// OpenAPI `default` fallback response descriptor for an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpDefaultResponseDescriptor {
    pub problem_body: bool,
    pub headers: &'static [&'static str],
    pub required_headers: &'static [&'static str],
}

const fn problem(status: u16) -> HttpResponseDescriptor {
    HttpResponseDescriptor {
        status,
        problem_body: true,
        headers: &[],
        required_headers: &[],
    }
}

const fn ok_empty(status: u16) -> HttpResponseDescriptor {
    HttpResponseDescriptor {
        status,
        problem_body: false,
        headers: &[],
        required_headers: &[],
    }
}

const fn default_problem() -> HttpDefaultResponseDescriptor {
    HttpDefaultResponseDescriptor {
        problem_body: true,
        headers: &[],
        required_headers: &[],
    }
}

include!("generated/http_operation_metadata.rs");
