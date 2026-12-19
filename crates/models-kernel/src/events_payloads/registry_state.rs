//! Closed state payloads for policy-action and schema-definition Events.
//!
//! Each type mirrors one `event-payload.schema.json` definition field for
//! field, in schema property order, so a standard Event of these kinds has an
//! SDK-owned typed contract instead of being refused for lack of a binding.

use arkret_wire::{PolicyId, Result, WireError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

fn invalid(reason: impl Into<String>) -> WireError {
    WireError::Protocol(reason.into())
}

impl PolicyActionDocument {
    pub fn validate(&self) -> Result<()> {
        if self.min_approver_count == 0 {
            return Err(invalid(
                "policy action min_approver_count must be at least 1",
            ));
        }
        if !policy_scope_is_valid(&self.policy_scope) {
            return Err(invalid(
                "policy action policy_scope must be an ak: typed ref or a DID",
            ));
        }
        Ok(())
    }
}

fn policy_scope_is_valid(scope: &str) -> bool {
    if let Some(did) = scope.strip_prefix("did:") {
        return !did.is_empty() && !did.chars().any(char::is_whitespace);
    }
    let Some(rest) = scope.strip_prefix("ak:") else {
        return false;
    };
    let mut segments = rest.split(':');
    let kind_ok = segments.next().is_some_and(|kind| {
        !kind.is_empty()
            && kind
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    });
    let mut value_segments = 0;
    let values_ok = segments.all(|segment| {
        value_segments += 1;
        !segment.is_empty()
            && segment.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'=' | b'-')
            })
    });
    kind_ok && values_ok && value_segments >= 1
}

/// `ak.policy.action` subject: exactly one of the two tagged namespaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyActionSubject {
    Policy(PolicyId),
    Action(arkret_wire::RealmPolicyActionId),
}

impl PolicyActionStatePayload {
    /// The tagged subject; exactly one of `policy_id` and `action_id`.
    pub fn subject(&self) -> Result<PolicyActionSubject> {
        match (&self.policy_id, &self.action_id) {
            (Some(policy_id), None) => Ok(PolicyActionSubject::Policy(policy_id.clone())),
            (None, Some(action_id)) => Ok(PolicyActionSubject::Action(action_id.clone())),
            _ => Err(invalid(
                "policy action payload carries exactly one of policy_id and action_id",
            )),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.subject()?;
        self.value.validate()
    }
}

/// JSON Schema dialect every `ak.schema.define` document declares.
pub const SCHEMA_DEFINITION_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

impl SchemaDefineStatePayload {
    /// The stable `ak.schema.<name>.v<N>` subject of the definition.
    pub fn schema_id(&self) -> Result<&str> {
        let id = self
            .value
            .get("$id")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("schema definition requires a string $id"))?;
        let body = id
            .strip_prefix("ak.schema.")
            .ok_or_else(|| invalid("schema definition $id must start with ak.schema."))?;
        let (name, version) = body
            .rsplit_once(".v")
            .ok_or_else(|| invalid("schema definition $id must end with .v<N>"))?;
        let name_ok = !name.is_empty()
            && name.split('.').all(|segment| {
                !segment.is_empty()
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                    })
            });
        if !name_ok || version.is_empty() || !version.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid(
                "schema definition $id must match ak.schema.<name>.v<N>",
            ));
        }
        Ok(id)
    }

    pub fn validate(&self) -> Result<()> {
        if self.value.get("$schema").and_then(Value::as_str) != Some(SCHEMA_DEFINITION_DIALECT) {
            return Err(invalid(format!(
                "schema definition $schema must be {SCHEMA_DEFINITION_DIALECT}"
            )));
        }
        self.schema_id().map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn policy_action_selects_exactly_one_tagged_subject() {
        let document = json!({
            "action": "ak.realm.configure",
            "approval_required": true,
            "min_approver_count": 2,
            "policy_scope": "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru"
        });
        let by_policy: PolicyActionStatePayload = serde_json::from_value(json!({
            "policy_id": "ak:policy:0198ff00-0000-7000-8000-000000000001",
            "value": document
        }))
        .unwrap();
        by_policy.validate().unwrap();
        let by_action: PolicyActionStatePayload = serde_json::from_value(json!({
            "action_id": "approve-release",
            "value": document
        }))
        .unwrap();
        by_action.validate().unwrap();
        let neither: PolicyActionStatePayload =
            serde_json::from_value(json!({"value": document})).unwrap();
        assert!(neither.validate().is_err());
        let both: PolicyActionStatePayload = serde_json::from_value(json!({
            "policy_id": "ak:policy:0198ff00-0000-7000-8000-000000000001",
            "action_id": "approve-release",
            "value": document
        }))
        .unwrap();
        assert!(both.validate().is_err());
        assert!(
            serde_json::from_value::<PolicyActionStatePayload>(json!({
                "action_id": "ak:policy:0198ff00-0000-7000-8000-000000000001",
                "value": document
            }))
            .is_err(),
            "a Realm-local action id stays outside the ak: namespace"
        );
        let mut zero_quorum = by_policy.clone();
        zero_quorum.value.min_approver_count = 0;
        assert!(zero_quorum.validate().is_err());
        let mut bad_scope = by_policy;
        bad_scope.value.policy_scope = "realm".to_owned();
        assert!(bad_scope.validate().is_err());
    }

    #[test]
    fn schema_definition_requires_the_dialect_and_a_versioned_id() {
        let valid: SchemaDefineStatePayload = serde_json::from_value(json!({
            "value": {
                "$schema": SCHEMA_DEFINITION_DIALECT,
                "$id": "ak.schema.task_card.v1",
                "type": "object"
            }
        }))
        .unwrap();
        valid.validate().unwrap();
        assert_eq!(valid.schema_id().unwrap(), "ak.schema.task_card.v1");
        for value in [
            json!({"$id": "ak.schema.task_card.v1"}),
            json!({"$schema": SCHEMA_DEFINITION_DIALECT, "$id": "task_card"}),
            json!({"$schema": SCHEMA_DEFINITION_DIALECT, "$id": "ak.schema.Task.v1"}),
            json!({"$schema": "http://json-schema.org/draft-07/schema#",
                   "$id": "ak.schema.task_card.v1"}),
        ] {
            let payload: SchemaDefineStatePayload =
                serde_json::from_value(json!({"value": value})).unwrap();
            assert!(payload.validate().is_err());
        }
        assert!(
            serde_json::from_value::<SchemaDefineStatePayload>(json!({
                "value": {}, "extra": 1
            }))
            .is_err()
        );
    }
}

include!("generated/registry_state_contracts.rs");

fn validate_schema_document(
    doc: &serde_json::Map<String, serde_json::Value>,
) -> std::result::Result<(), &'static str> {
    if doc.get("$schema").and_then(serde_json::Value::as_str)
        != Some("https://json-schema.org/draft/2020-12/schema")
    {
        return Err("expected JSON Schema 2020-12");
    }
    let (path, version) = doc
        .get("$id")
        .and_then(serde_json::Value::as_str)
        .and_then(|id| id.strip_prefix("ak.schema."))
        .and_then(|id| id.rsplit_once(".v"))
        .ok_or("invalid schema id")?;
    if version.is_empty()
        || !version.bytes().all(|b| b.is_ascii_digit())
        || path.split('.').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
    {
        return Err("invalid schema id");
    }
    Ok(())
}
arkret_wire::checked_wire_field!(schema_document, serde_json::Map<String,serde_json::Value>,super::validate_schema_document);
