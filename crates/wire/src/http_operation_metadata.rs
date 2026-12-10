use crate::ServiceOperationId;

/// The protocol location of an operation-level idempotency key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdempotencyCarrier {
    Header(&'static str),
    Body(&'static str),
}

/// One explicit status in the published HTTP binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpResponseDescriptor {
    pub status: u16,
    pub problem_body: bool,
    pub headers: &'static [&'static str],
    pub required_headers: &'static [&'static str],
}

include!("generated/http_operation_metadata.rs");
