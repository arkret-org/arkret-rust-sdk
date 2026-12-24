//! Executable validators for payload contracts selected outside the finite
//! event-payload JSON Schema family.

mod definition;

use arkret_wire::{CurrentSelector, EventKind};
use serde_json::Value;

use crate::{Result, SchemaError};

pub const JSON_SCHEMA_2020_12_DEFINITION_VALIDATOR_PROFILE: &str =
    "ak.validator.json_schema_2020_12_definition.v1";
pub const JSON_SCHEMA_2020_12_META_SCHEMA_URI: &str =
    "https://json-schema.org/draft/2020-12/schema";

#[must_use]
pub fn payload_validator_profile_id(event_kind: &EventKind) -> Option<&'static str> {
    match event_kind {
        EventKind::SchemaDefine => Some(JSON_SCHEMA_2020_12_DEFINITION_VALIDATOR_PROFILE),
        _ => None,
    }
}

fn profile_violation(message: impl Into<String>) -> SchemaError {
    SchemaError::Protocol(format!("schema_violation: {}", message.into()))
}

/// Validate the closed `ak.schema.define` wrapper and its Draft 2020-12 document.
/// Definitions introduce new IDs. Neither the ID nor any reference is resolved.
pub fn validate_schema_definition_payload(payload: &Value) -> Result<()> {
    let document = payload
        .as_object()
        .filter(|fields| fields.len() == 1)
        .and_then(|fields| fields.get("value"))
        .filter(|value| value.is_object())
        .ok_or_else(|| profile_violation("ak.schema.define requires only an object value"))?;
    if document["$schema"].as_str() != Some(JSON_SCHEMA_2020_12_META_SCHEMA_URI) {
        return Err(profile_violation(
            "expected the Draft 2020-12 meta-schema URI",
        ));
    }
    if !document["$id"]
        .as_str()
        .is_some_and(CurrentSelector::is_schema_definition_id)
    {
        return Err(profile_violation("invalid schema definition $id"));
    }
    definition::validate(document)?;
    preservable_on_redaction(document).map(|_| ())
}

/// Resolve top-level metadata only from the already bound Realm schema.
/// No external reference or untrusted payload can extend this set.
pub fn preservable_on_redaction(document: &Value) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    for (name, field) in document
        .get("properties")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let base = matches!(
            name.as_str(),
            "actor_id" | "created_at" | "created_by" | "updated_at" | "updated_by"
        );
        let explicit = match field.get("preservable_on_redaction") {
            Some(Value::Bool(value)) => *value,
            None => false,
            _ => return Err(profile_violation("invalid preservable_on_redaction flag")),
        };
        let excluded = field.get("redactable").is_some_and(|v| v != false)
            || name.starts_with("encrypted_")
            || matches!(
                name.as_str(),
                "id" | "schema"
                    | "realm_id"
                    | "state"
                    | "state_changed_at"
                    | "content"
                    | "payload"
                    | "producer_proof"
                    | "tracks"
            )
            || name.is_empty()
            || name.len() > 64
            || !name.as_bytes()[0].is_ascii_lowercase()
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if explicit && excluded {
            return Err(profile_violation("redaction_preserve_invalid_path"));
        }
        if (base || explicit) && !excluded {
            paths.push(name.clone());
        }
    }
    if paths.len() > 64 {
        return Err(profile_violation("too many preservable metadata fields"));
    }
    paths.sort();
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn custom_redaction_metadata_is_closed_and_bounded() {
        let mut fields = serde_json::Map::new();
        for n in 0..64 {
            fields.insert(
                format!("field_{n}"),
                json!({"preservable_on_redaction":true}),
            );
        }
        assert_eq!(
            preservable_on_redaction(&json!({"properties":fields}))
                .unwrap()
                .len(),
            64
        );
        fields.insert("created_at".into(), json!({}));
        assert!(preservable_on_redaction(&json!({"properties":fields})).is_err());
        for field in ["content", "state", "encrypted_note", "a.b", "Bad"] {
            assert!(
                preservable_on_redaction(
                    &json!({"properties":{(field):{"preservable_on_redaction":true}}})
                )
                .is_err()
            );
        }
        assert!(
            preservable_on_redaction(
                &json!({"properties":{"note":{"redactable":true,"preservable_on_redaction":true}}})
            )
            .is_err()
        );
    }

    #[test]
    fn definition_profile_checks_meta_schema_without_resolving_instance_refs() {
        let payload = json!({
            "value": {
                "$schema": JSON_SCHEMA_2020_12_META_SCHEMA_URI,
                "$id": "ak.schema.example.v1",
                "$ref": "https://schemas.example.invalid/not-installed.json"
            }
        });
        validate_schema_definition_payload(&payload).unwrap();
    }

    #[test]
    fn definition_profile_rejects_invalid_keyword_shapes_and_missing_id() {
        let invalid_keyword = json!({
            "value": {
                "$schema": JSON_SCHEMA_2020_12_META_SCHEMA_URI,
                "$id": "ak.schema.example.v1",
                "type": "not-a-json-schema-type"
            }
        });
        assert!(validate_schema_definition_payload(&invalid_keyword).is_err());

        let missing_id = json!({
            "value": {
                "$schema": JSON_SCHEMA_2020_12_META_SCHEMA_URI,
                "type": "object"
            }
        });
        assert!(validate_schema_definition_payload(&missing_id).is_err());
    }

    #[test]
    fn executable_dispatch_matches_the_configured_profile_registry() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../../arkret/spec/v1/artifacts/registry/payload-validator-profile-registry.json",
        );
        let registry: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let profiles = registry["profiles"].as_array().unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0]["event_kind"], EventKind::SchemaDefine.as_str());
        assert_eq!(
            profiles[0]["validator_profile_id"],
            JSON_SCHEMA_2020_12_DEFINITION_VALIDATOR_PROFILE
        );
        assert_eq!(
            payload_validator_profile_id(&EventKind::SchemaDefine),
            Some(JSON_SCHEMA_2020_12_DEFINITION_VALIDATOR_PROFILE)
        );
    }
}
