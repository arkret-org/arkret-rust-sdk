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
    definition::validate(document)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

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
