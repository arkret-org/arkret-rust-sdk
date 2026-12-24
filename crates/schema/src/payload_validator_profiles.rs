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
    for strand in [true, false] {
        if let Some(container) = extension_container(document, strand)? {
            declared_fields(container, strand)?;
        }
    }
    Ok(())
}

fn extension_container(document: &Value, strand: bool) -> Result<Option<&Value>> {
    match document.get("x_arkret_extension_container") {
        Some(Value::String(tag)) if tag == "strand_metadata_fields" => {
            Ok(strand.then_some(document))
        }
        Some(Value::String(tag)) if tag == "space_fields" => Ok((!strand).then_some(document)),
        Some(_) => Err(profile_violation("invalid extension container")),
        None => Ok(document.pointer(if strand {
            "/properties/metadata/properties/fields"
        } else {
            "/properties/fields"
        })),
    }
}

fn declared_fields(container: &Value, strand: bool) -> Result<std::collections::BTreeSet<&str>> {
    let mut allowed = std::collections::BTreeSet::new();
    for (name, field) in container
        .get("properties")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let explicit = match field.get("preservable_on_redaction") {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) => true,
            _ => return Err(profile_violation("invalid preservable_on_redaction flag")),
        };
        if !explicit {
            continue;
        }
        let reserved = if strand {
            matches!(
                name.as_str(),
                "stage_reason" | "stage_note" | "stage_explanation" | "stage_comment" | "status"
            )
        } else {
            name == "rank"
        };
        if reserved
            || name.starts_with("encrypted_")
            || name.len() > 64
            || !name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || field.get("redactable").is_some_and(|flag| flag != false)
        {
            return Err(profile_violation("redaction_preserve_invalid_path"));
        }
        allowed.insert(name.as_str());
    }
    Ok(allowed)
}

/// A pre-state binding. Only custom IDs are queried from Realm storage.
pub struct RedactionSchemaBindings<'a> {
    target: &'a str,
    custom: std::collections::BTreeSet<String>,
    calendar: bool,
}

pub fn redaction_schema_bindings<'a>(
    target: &'a str,
    refs: Option<&Value>,
) -> Result<RedactionSchemaBindings<'a>> {
    let mut binding = RedactionSchemaBindings {
        target,
        custom: Default::default(),
        calendar: false,
    };
    let Some(refs) = refs else { return Ok(binding) };
    let refs = refs
        .as_array()
        .ok_or_else(|| profile_violation("expected schema_refs array"))?;
    for raw in refs {
        let id = raw
            .as_str()
            .ok_or_else(|| profile_violation("invalid schema_ref"))?;
        if id == arkret_wire::SchemaId::CALENDAR_EVENT_V1
            && target.starts_with("ak:strand:")
            && !binding.calendar
        {
            binding.calendar = true;
        } else if !CurrentSelector::is_schema_definition_id(id)
            || !binding.custom.insert(id.to_owned())
        {
            return Err(profile_violation(
                "reserved, duplicate or invalid schema_ref",
            ));
        }
    }
    Ok(binding)
}

impl RedactionSchemaBindings<'_> {
    pub fn custom_ids(&self) -> impl Iterator<Item = &str> {
        self.custom.iter().map(String::as_str)
    }

    pub fn allowed_paths(&self, documents: &[Value]) -> Result<Vec<String>> {
        let ids = documents
            .iter()
            .filter_map(|doc| doc["$id"].as_str())
            .collect::<std::collections::BTreeSet<_>>();
        if ids.len() != documents.len() || !ids.into_iter().eq(self.custom_ids()) {
            return Err(profile_violation(
                "schema documents do not match the exact bound IDs",
            ));
        }
        project_allowed_paths(self.target, documents, self.calendar)
    }
}

/// The caller resolves the target's exact immutable schema_refs at the pre-write cut.
/// Documents are original definition values, never Realm defaults or wrappers.
pub fn redaction_allowed_paths(target_ref: &str, documents: &[Value]) -> Result<Vec<String>> {
    project_allowed_paths(target_ref, documents, false)
}

fn project_allowed_paths(
    target_ref: &str,
    documents: &[Value],
    calendar: bool,
) -> Result<Vec<String>> {
    let mut paths: Vec<String> = arkret_wire::caller_preservable_paths(target_ref)
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let strand = target_ref.starts_with("ak:strand:");
    if paths.is_empty() || !(strand || target_ref.starts_with("ak:space:")) {
        return Ok(paths);
    }
    let prefix = if strand {
        "metadata.fields."
    } else {
        "fields."
    };
    let mut candidates = std::collections::BTreeSet::new();
    let mut constraints = Vec::new();
    for doc in documents {
        if !doc.is_object()
            || !doc["$id"]
                .as_str()
                .is_some_and(CurrentSelector::is_schema_definition_id)
            || doc["$schema"] != JSON_SCHEMA_2020_12_META_SCHEMA_URI
        {
            return Err(profile_violation("invalid committed schema definition"));
        }
        definition::validate(doc)?;
        let Some(container) = extension_container(doc, strand)? else {
            continue;
        };
        let allowed = declared_fields(container, strand)?;
        candidates.extend(allowed.iter().copied());
        constraints.push((container, allowed));
    }
    for key in candidates {
        if calendar && key == "calendar" {
            continue;
        }
        if constraints.iter().all(|(container, allowed)| {
            allowed.contains(key)
                || (container != &&Value::Bool(false)
                    && container.get("additionalProperties") != Some(&Value::Bool(false))
                    && container
                        .get("properties")
                        .and_then(|fields| fields.get(key))
                        .is_none())
        }) {
            paths.push(format!("{prefix}{key}"));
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

    fn custom(tag: &str, fields: Value) -> Value {
        json!({"$schema":JSON_SCHEMA_2020_12_META_SCHEMA_URI,"$id":"ak.schema.test.v1",
            "x_arkret_extension_container":tag,"properties":fields})
    }

    #[test]
    fn builtin_schema_is_reserved_and_calendar_veto_is_order_independent() {
        let id = arkret_wire::SchemaId::CALENDAR_EVENT_V1;
        let mut doc = custom(
            "strand_metadata_fields",
            json!({"calendar":{"preservable_on_redaction":true},"public":{"preservable_on_redaction":true}}),
        );
        let target = format!("ak:strand:{}", "A".repeat(44));
        let custom = doc["$id"].clone();
        for refs in [json!([id, custom]), json!([custom, id])] {
            let bindings = redaction_schema_bindings(&target, Some(&refs)).unwrap();
            assert_eq!(
                bindings.custom_ids().collect::<Vec<_>>(),
                vec!["ak.schema.test.v1"]
            );
            assert!(bindings.allowed_paths(&[]).is_err());
            let paths = bindings.allowed_paths(std::slice::from_ref(&doc)).unwrap();
            assert!(!paths.contains(&"metadata.fields.calendar".to_owned()));
            assert!(paths.contains(&"metadata.fields.public".to_owned()));
        }
        assert!(redaction_schema_bindings("ak:space:", Some(&json!([id]))).is_err());
        for reserved in arkret_wire::SchemaId::ALL {
            doc["$id"] = json!(reserved.as_str());
            assert!(validate_schema_definition_payload(&json!({"value":doc})).is_err());
        }
    }

    #[test]
    fn custom_redaction_metadata_is_closed_and_bounded() {
        let target = format!("ak:strand:{}", "a".repeat(44));
        let mut fields = serde_json::Map::new();
        for n in 0..60 {
            fields.insert(
                format!("field_{n}"),
                json!({"preservable_on_redaction":true}),
            );
        }
        let allowed =
            |fields| redaction_allowed_paths(&target, &[custom("strand_metadata_fields", fields)]);
        assert_eq!(allowed(json!(fields)).unwrap().len(), 64);
        fields.insert("more".into(), json!({"preservable_on_redaction":true}));
        assert!(allowed(json!(fields)).is_err());
        for name in ["stage_note", "status", "encrypted_note", "a.b", "Bad"] {
            assert!(allowed(json!({(name):{"preservable_on_redaction":true}})).is_err());
        }
    }

    #[test]
    fn redaction_uses_only_bound_containers_and_erase_wins_in_both_orders() {
        let target = format!("ak:strand:{}", "A".repeat(44));
        let a = json!({"$id":"ak.schema.one.v1","$schema":JSON_SCHEMA_2020_12_META_SCHEMA_URI,
            "properties":{"metadata":{"properties":{"fields":{"properties":{"note":{"preservable_on_redaction":true}}}}}}});
        let allowed = |docs: &[Value]| redaction_allowed_paths(&target, docs).unwrap();
        assert!(allowed(std::slice::from_ref(&a)).contains(&"metadata.fields.note".to_string()));
        for denied in [
            json!({}),
            json!({"redactable":true}),
            json!({"preservable_on_redaction":false}),
        ] {
            let b = custom("strand_metadata_fields", json!({"note":denied}));
            assert_eq!(allowed(&[a.clone(), b.clone()]), allowed(&[]));
            assert_eq!(allowed(&[b, a.clone()]), allowed(&[]));
        }
        let mut b = custom("strand_metadata_fields", json!({"other":{}}));
        assert_eq!(allowed(&[a.clone(), b.clone()]).len(), 5);
        b["additionalProperties"] = json!(false);
        assert_eq!(allowed(&[a.clone(), b]).len(), 4);
        let space = format!("ak:space:{}", "A".repeat(44));
        let mut doc = custom(
            "space_fields",
            json!({"note":{"preservable_on_redaction":true}}),
        );
        assert!(
            redaction_allowed_paths(&space, &[doc.clone()])
                .unwrap()
                .contains(&"fields.note".to_string())
        );
        doc.as_object_mut()
            .unwrap()
            .remove("x_arkret_extension_container");
        assert_eq!(redaction_allowed_paths(&space, &[doc]).unwrap().len(), 4);
        assert!(
            redaction_allowed_paths("did:web:example.org", &[a])
                .unwrap()
                .is_empty()
        );
        assert!(redaction_allowed_paths(&target, &[Value::Null]).is_err());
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
