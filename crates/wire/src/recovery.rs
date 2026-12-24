//! Client-visible recovery rules. The caller validates the original request and problem
//! and preserves the retry count across transport restarts for the same intent.
use std::collections::BTreeMap;

use serde_json::Value;

use crate::{Problem, ServiceOperationId};

pub(crate) struct Rule {
    pub operation: &'static str,
    pub mode: &'static str,
    pub status: u16,
    pub code: &'static str,
    pub reason: Option<&'static str>,
    pub kind: Option<&'static str>,
    pub entry: Option<bool>,
    pub request: &'static [&'static str],
    pub response: &'static [&'static str],
    pub action: &'static str,
    pub automatic: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    Manual(&'static str),
    Once(&'static str),
}

/// Return no automatic action on ambiguity, exhausted budget, or missing evidence.
/// A transport loss has no Problem and must use the operation's reconciliation path.
pub fn select(
    operation: ServiceOperationId,
    mode: &str,
    http_status: u16,
    problem: &Problem,
    request: &BTreeMap<String, Value>,
    attempts: u32,
) -> Option<Recovery> {
    if attempts != 0 || http_status != problem.status || problem.validate().is_err() {
        return None;
    }
    let response = &problem.extensions;
    let reason = match response.get("reason_code") {
        Some(value) => Some(value.as_str()?),
        None => None,
    };
    let mut matched = None;
    for rule in crate::generated::operation_errors::RECOVERY_RULES {
        if rule.operation != operation.as_str()
            || rule.mode != mode
            || rule.status != http_status
            || rule.code != problem.code()
            || rule.reason != reason
            || rule
                .kind
                .is_some_and(|kind| request.get("kind").and_then(Value::as_str) != Some(kind))
            || rule
                .entry
                .is_some_and(|present| response.contains_key("current_entry") != present)
        {
            continue;
        }
        for (object, fields) in [(request, rule.request), (response, rule.response)] {
            if fields
                .iter()
                .any(|k| object.get(*k).is_none_or(Value::is_null))
            {
                return None;
            }
        }
        if matched.is_some() {
            return None;
        }
        matched = Some(if rule.automatic {
            Recovery::Once(rule.action)
        } else {
            Recovery::Manual(rule.action)
        });
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_operation_never_becomes_an_automatic_retry() {
        let rule = crate::generated::operation_errors::RECOVERY_RULES
            .iter()
            .find(|r| r.reason == Some("push_route_inline_registration_required") && !r.automatic)
            .unwrap();
        let problem = Problem::from_code(rule.code, "explicit registration required")
            .with_extension("reason_code", rule.reason.unwrap().into());
        let request = BTreeMap::from([
            ("kind".into(), Value::from(rule.kind.unwrap())),
            ("payload".into(), serde_json::json!({})),
        ]);
        let op = ServiceOperationId::SelfActorPrivateEventsCommandSubmitV1;
        assert_eq!(
            select(op, rule.mode, rule.status, &problem, &request, 0),
            Some(Recovery::Manual(rule.action))
        );
        assert_eq!(
            select(op, rule.mode, rule.status, &problem, &request, 1),
            None
        );
        assert_eq!(
            select(op, "unknown", rule.status, &problem, &request, 0),
            None
        );
    }
}
