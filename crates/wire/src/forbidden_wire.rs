//! Consumer surface for `registry/forbidden-wire-fields.json`.
//!
//! The registry is the source of truth for field names that MUST NOT appear
//! on the current v1 wire in a named context (a payload class, a patch
//! document, the envelope, ...). Its canonical projection is
//! [`crate::generated::FORBIDDEN_WIRE_FIELDS`]. Admission and replay interpret
//! its typed-instance selectors and literal matchers without private tables.

use serde_json::Value;

use crate::generated::{FORBIDDEN_WIRE_FIELDS, ForbiddenWireFieldDescriptor};
use crate::patch::patch_path_covers;

/// Check a canonical patch entry against the update Event's owning schema.
/// This also checks ancestor replacements of reserved paths.
pub fn forbidden_patch_entry(kind: &crate::EventKind, path: &str, operation: &Value) -> bool {
    let Some(schema) = kind.descriptor().and_then(|d| d.payload_schema_ref) else {
        return false;
    };
    let schema = schema
        .trim_start_matches("./")
        .trim_start_matches("schemas/");
    FORBIDDEN_WIRE_FIELDS.iter().any(|entry| {
        if entry.match_kind == "field"
            && entry.rejection_level == "hard_reject"
            && entry.selectors.iter().any(|s| {
                s.schema_ref == schema
                    && s.instance_pointer == "/patch"
                    && s.match_kind == "descendants"
            })
        {
            return path
                .split('.')
                .any(|part| entry.match_values.contains(&part))
                || matches_entry(operation, entry, true, None);
        }
        entry.rejection_level == "hard_reject"
            && entry.selectors.iter().any(|selector| {
                selector.schema_ref == schema
                    && selector.instance_pointer.is_empty()
                    && selector.match_kind == "patch"
            })
            && entry
                .match_values
                .iter()
                .any(|expected| matches_patch_entry(path, operation, expected))
    })
}

/// Check one typed instance using only generated context selectors and matchers.
/// The caller supplies its owning contract, never a schema claimed by the value.
pub fn forbidden_wire_violation(
    document_kind: &str,
    schema_ref: &str,
    value: &Value,
) -> Option<&'static ForbiddenWireFieldDescriptor> {
    let schema_ref = schema_ref
        .trim_start_matches("./")
        .trim_start_matches("schemas/");
    FORBIDDEN_WIRE_FIELDS.iter().find(|entry| {
        entry.rejection_level == "hard_reject"
            && entry.selectors.iter().any(|selector| {
                let kind_matches = selector.document_kind == document_kind
                    || selector.document_kind == "schema_instance";
                kind_matches
                    && (selector.schema_ref == "*" || selector.schema_ref == schema_ref)
                    && at_pointer(value, selector.instance_pointer, &|root| {
                        if selector.instance_pointer == "/patch"
                            && selector.match_kind == "descendants"
                            && entry.match_kind == "field"
                            && root.as_object().is_some_and(|map| {
                                map.keys().any(|key| {
                                    key.split('.')
                                        .any(|part| entry.match_values.contains(&part))
                                })
                            })
                        {
                            return true;
                        }
                        if selector.match_kind == "patch" {
                            matches!(entry.match_kind, "field" | "path")
                                && entry
                                    .match_values
                                    .iter()
                                    .any(|path| matches_patch(root, path))
                        } else {
                            matches_entry(
                                root,
                                entry,
                                selector.match_kind == "descendants",
                                selector
                                    .except_instance_pointer
                                    .and_then(|pointer| value.pointer(pointer)),
                            )
                        }
                    })
            })
    })
}

/// Apply the catalog's owning payload schema to an Event payload.
pub fn validate_event_payload_forbidden_fields(
    kind: &crate::EventKind,
    payload: &Value,
) -> crate::Result<()> {
    let Some(schema_ref) = kind.descriptor().and_then(|d| d.payload_schema_ref) else {
        return Ok(());
    };
    if let Some(entry) = forbidden_wire_violation("event_payload", schema_ref, payload) {
        return Err(crate::WireError::Protocol(format!(
            "forbidden wire field {} in {}",
            entry.id, entry.context
        )));
    }
    Ok(())
}

fn at_pointer(value: &Value, pointer: &str, predicate: &impl Fn(&Value) -> bool) -> bool {
    if pointer.is_empty() {
        return predicate(value);
    }
    let Some(pointer) = pointer.strip_prefix('/') else {
        return false;
    };
    let (token, rest) = pointer
        .split_once('/')
        .map_or((pointer, ""), |(t, r)| (t, r));
    let rest = if rest.is_empty() {
        String::new()
    } else {
        format!("/{rest}")
    };
    if token == "*" {
        return match value {
            Value::Object(map) => map.values().any(|v| at_pointer(v, &rest, predicate)),
            Value::Array(items) => items.iter().any(|v| at_pointer(v, &rest, predicate)),
            _ => false,
        };
    }
    let token = token.replace("~1", "/").replace("~0", "~");
    let child = match value {
        Value::Object(map) => map.get(&token),
        Value::Array(items) => token.parse::<usize>().ok().and_then(|i| items.get(i)),
        _ => None,
    };
    child.is_some_and(|v| at_pointer(v, &rest, predicate))
}

fn matches_entry(
    value: &Value,
    entry: &ForbiddenWireFieldDescriptor,
    recursive: bool,
    except: Option<&Value>,
) -> bool {
    let direct = entry
        .match_values
        .iter()
        .any(|expected| match entry.match_kind {
            "field" => value.get(*expected).is_some_and(|member| {
                // Only this instance is exempt. Its descendants are still traversed.
                !except.is_some_and(|exempt| std::ptr::eq(exempt, member))
            }),
            "path" => at_pointer(value, &format!("/{}", expected.replace('.', "/")), &|_| {
                true
            }),
            _ => false,
        });
    direct
        || (recursive
            && match value {
                Value::Object(map) => map.values().any(|v| matches_entry(v, entry, true, except)),
                Value::Array(items) => items.iter().any(|v| matches_entry(v, entry, true, except)),
                _ => false,
            })
}

fn matches_patch(value: &Value, expected: &str) -> bool {
    value
        .get("patch")
        .and_then(Value::as_object)
        .is_some_and(|patch| {
            patch
                .iter()
                .any(|(path, operation)| matches_patch_entry(path, operation, expected))
        })
}

fn matches_patch_entry(path: &str, operation: &Value, expected: &str) -> bool {
    if patch_path_covers(expected, path) {
        return true;
    }
    let Some(suffix) = expected.strip_prefix(&format!("{path}.")) else {
        return false;
    };
    let replacement = match operation.get("$op").and_then(Value::as_str) {
        Some("set" | "add") => operation.get("value"),
        Some(_) => None,
        None => Some(operation),
    };
    replacement.is_some_and(|v| at_pointer(v, &format!("/{}", suffix.replace('.', "/")), &|_| true))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn sidecar_binding_exception_is_local_to_the_metadata_member() {
        let schema = "event-payload.schema.json#/$defs/message_create_payload";
        for (value, rejected) in [
            (json!({"metadata":{"sidecar_exchange_binding":{}}}), false),
            (
                json!({"metadata":{"fields":{"sidecar_exchange_binding":{}}}}),
                true,
            ),
            (json!({"metadata":{"fields":{"custom":true}}}), false),
        ] {
            assert_eq!(
                forbidden_wire_violation("event_payload", schema, &value).is_some(),
                rejected
            );
        }
    }

    #[test]
    fn payload_scope_guards_are_generated_for_all_kinds() {
        assert!(
            validate_event_payload_forbidden_fields(
                &crate::EventKind::StrandCreate,
                &json!({"object": {"metadata": {"fields": {"status": "closed"}}}})
            )
            .is_err()
        );
        assert!(
            validate_event_payload_forbidden_fields(
                &crate::EventKind::MessageCreate,
                &json!({"metadata": {"fields": {"status": "custom"}}, "track_name": "discussion"})
            )
            .is_ok()
        );
        for kind in [
            crate::EventKind::RelationCreate,
            crate::EventKind::RelationReplace,
        ] {
            assert!(
                validate_event_payload_forbidden_fields(
                    &kind,
                    &json!({"relation":{"fields":{"rank":"a"}}})
                )
                .is_err()
            );
            assert!(
                validate_event_payload_forbidden_fields(&kind, &json!({"relation":{"rank":"a"}}))
                    .is_ok()
            );
        }
        for patch in [
            json!({"fields.rank":"a"}),
            json!({"fields":{"$op":"set","value":{"rank":"a"}}}),
        ] {
            assert!(
                validate_event_payload_forbidden_fields(
                    &crate::EventKind::RelationUpdate,
                    &json!({"patch":patch})
                )
                .is_err()
            );
        }
    }

    #[test]
    fn strand_patch_rejects_private_bindings_and_stage_explanations() {
        for path in [
            "metadata.fields.stage_comment",
            "metadata.fields.stage_explanation",
            "metadata.fields.sidecar_exchange_binding",
        ] {
            assert!(forbidden_patch_entry(
                &crate::EventKind::StrandUpdate,
                path,
                &json!("value")
            ));
        }
        assert!(forbidden_patch_entry(
            &crate::EventKind::StrandUpdate,
            "metadata",
            &json!({"$op":"set","value":{"sidecar_exchange_binding":{}}})
        ));
        assert!(!forbidden_patch_entry(
            &crate::EventKind::StrandUpdate,
            "metadata.fields.jira_status",
            &json!("stage_comment")
        ));
    }

    #[test]
    fn placement_requires_the_position_authority() {
        for name in ["board_space_id", "list_space_id", "rank"] {
            let fields = json!({(name):"value"});
            assert!(
                validate_event_payload_forbidden_fields(
                    &crate::EventKind::StrandCreate,
                    &json!({"object":{"metadata":{"fields":fields}}})
                )
                .is_err()
            );
            assert!(forbidden_patch_entry(
                &crate::EventKind::StrandUpdate,
                "metadata.fields",
                &fields
            ));
        }
        assert!(forbidden_patch_entry(
            &crate::EventKind::SpaceUpdate,
            "fields.rank",
            &json!(1)
        ));
        assert!(!forbidden_patch_entry(
            &crate::EventKind::SpaceUpdate,
            "rank",
            &json!(1)
        ));
    }

    #[test]
    fn canonical_patch_map_checks_direct_explicit_and_ancestor_replacements() {
        for patch in [
            json!({"metadata.fields.status.detail": "closed"}),
            json!({"metadata.fields.status": {"$op": "unset"}}),
            json!({"metadata": {"fields": {"status": "closed"}}}),
            json!({"metadata.fields": {"$op": "set", "value": {"status": "closed"}}}),
        ] {
            assert!(
                validate_event_payload_forbidden_fields(
                    &crate::EventKind::StrandUpdate,
                    &json!({"patch": patch})
                )
                .is_err()
            );
        }
        assert!(
            validate_event_payload_forbidden_fields(
                &crate::EventKind::StrandUpdate,
                &json!({"patch": {"metadata": {"fields": {"jira_status": "custom"}}}})
            )
            .is_ok()
        );
    }
}
