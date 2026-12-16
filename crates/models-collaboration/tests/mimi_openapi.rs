#![cfg(feature = "openapi")]

use arkret_models_collaboration::mimi_operations::MimiSubmitMessageRequestBody;
use salvo_oapi::{Components, ToSchema};
use serde_json::{Value, json};

#[test]
fn mimi_request_registers_live_dto_and_resolvable_nested_references() {
    let mut components = Components::default();
    let root =
        serde_json::to_value(MimiSubmitMessageRequestBody::to_schema(&mut components)).unwrap();
    let doc = json!({"schema": root, "components": components});
    let schema = resolve(&doc["schema"], &doc);
    assert_eq!(schema["required"], json!(["event_submission"]));
    let fields = schema["properties"].as_object().unwrap();
    for field in [
        "event_submission",
        "mls_group_id",
        "content_backup_source",
        "producer_device_evidence",
        "producer_agent_evidence",
        "endpoint_auth_bundles",
        "service_resolutions",
    ] {
        assert!(fields.contains_key(field), "{field}");
    }
    assert_eq!(fields.len(), 7);
    assert!(!fields.contains_key("sender_actor_id"));
    assert!(!fields.contains_key("sender_endpoint"));
    fn check(node: &Value, doc: &Value) {
        match node {
            Value::Object(entries) => {
                if let Some(reference) = node["$ref"].as_str() {
                    assert!(reference.starts_with("#/components/schemas/"));
                    assert!(doc.pointer(&reference[1..]).is_some(), "{reference}");
                }
                for value in entries.values() {
                    check(value, doc);
                }
            }
            Value::Array(entries) => entries.iter().for_each(|value| check(value, doc)),
            _ => {}
        }
    }
    check(&doc, &doc);
}

fn resolve<'a>(schema: &'a Value, doc: &'a Value) -> &'a Value {
    if let Some(reference) = schema["$ref"].as_str() {
        doc.pointer(reference.strip_prefix('#').unwrap()).unwrap()
    } else {
        schema
    }
}
