//! Salvo binding of the shared RFC 9457 wire contract.

use arkret_wire::Problem;
use salvo_core::http::{HeaderValue, Response, StatusCode, header};

/// Preserve an existing transport request ID and explicit retry policy.
/// Only an Arkret request ID, never an arbitrary Problem instance URI,
/// may supply a missing response header.
pub fn render_problem(res: &mut Response, status: StatusCode, envelope: Problem) {
    let response = crate::ProblemResponse::new(envelope.with_status(status.as_u16()));
    if let Some(request_id) = response.request_id
        && let Ok(value) = HeaderValue::from_str(request_id.as_str())
    {
        res.headers_mut()
            .entry("x-arkret-request-id")
            .or_insert(value);
    }
    if let Some(seconds) = response.retry_after_seconds {
        res.headers_mut()
            .entry(header::RETRY_AFTER)
            .or_insert_with(|| HeaderValue::from(seconds));
    }
    let mut problem = response.body;
    problem.extensions.insert(
        "recovery_class".into(),
        serde_json::json!(problem.recovery_class),
    );
    let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut output = salvo_core::http::Problem::new(status)
        .kind(problem.problem_type)
        .title(problem.title)
        .detail(problem.detail)
        .with_extensions(
            problem
                .extensions
                .into_iter()
                .collect::<serde_json::Map<_, _>>(),
        );
    if let Some(instance) = problem.instance {
        output = output.instance(instance);
    }
    res.render(output);
}
