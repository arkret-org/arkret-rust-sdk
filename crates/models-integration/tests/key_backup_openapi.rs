#![cfg(feature = "openapi")]

use arkret_models_integration::{KeysBackupsListResponseBody, KeysBackupsUnlockResponseBody};
use salvo_core::writing::Json;
use salvo_oapi::{Components, EndpointOutRegister, Operation};
use serde_json::{Value, json};

#[test]
fn json_output_registers_each_live_backup_branch() {
    for doc in [
        document::<Json<KeysBackupsListResponseBody>>(),
        document::<Json<KeysBackupsUnlockResponseBody>>(),
    ] {
        let root = &doc["operation"]["responses"]["200"]["content"]["application/json"]["schema"];
        let reference = root["$ref"].as_str().unwrap();
        let model = doc.pointer(reference.strip_prefix('#').unwrap()).unwrap();
        let union = model["anyOf"]
            .as_array()
            .or_else(|| model["oneOf"].as_array())
            .unwrap();
        assert_eq!(union.len(), 4, "Account, Device, Manager and Sidecar");
        check_refs(&doc, &doc);
    }
}

fn document<T: EndpointOutRegister>() -> Value {
    let mut components = Components::default();
    let mut operation = Operation::default();
    T::register(&mut components, &mut operation);
    json!({"operation": operation, "components": components})
}

fn check_refs(node: &Value, doc: &Value) {
    match node {
        Value::Object(entries) => {
            if let Some(reference) = node["$ref"].as_str() {
                assert!(reference.starts_with("#/components/schemas/"));
                assert!(doc.pointer(&reference[1..]).is_some(), "{reference}");
            }
            for value in entries.values() {
                check_refs(value, doc);
            }
        }
        Value::Array(entries) => entries.iter().for_each(|value| check_refs(value, doc)),
        _ => {}
    }
}
