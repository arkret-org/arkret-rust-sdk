mod support;

use arkret_wire::generated::runtime_contracts::{
    AGENT_RUNTIME_CAPABILITIES, AgentRuntimeCapability,
};
use arkret_wire::generated::{
    FEATURES, PROFILE_REQUIREMENTS, ProfileOperationDirection, SERVICE_KIND_DESCRIPTORS,
};
use arkret_wire::{ErrorCode, REASON_CODE_DESCRIPTORS, ReasonCode};
use serde_json::{Value, json};

#[test]
fn operation_lists_follow_registry_order() {
    let profiles = support::artifact("profiles/conformance-profiles.json");
    let rows = profiles["profile_requirements"].as_object().unwrap();
    assert_eq!(PROFILE_REQUIREMENTS.len(), rows.len());
    for (id, profile) in PROFILE_REQUIREMENTS.iter() {
        let actual: Vec<_> = profile.operation_requirements.iter().map(|op| {
            let direction = match op.direction {
                ProfileOperationDirection::Provide => "provide",
                ProfileOperationDirection::Consume => "consume",
            };
            json!({"direction":direction,"operation_id":op.operation_id,"binding_kind":op.binding_kind})
        }).collect();
        assert_eq!(
            Value::Array(actual),
            rows[*id]["operation_requirements"],
            "{id}"
        );
    }
    let runtime = support::artifact("registry/agent-runtime-scope-registry.json");
    let sets = runtime["capability_sets"].as_object().unwrap();
    assert_eq!(AGENT_RUNTIME_CAPABILITIES.len(), sets.len());
    for row in AGENT_RUNTIME_CAPABILITIES {
        let id = match row.capability {
            AgentRuntimeCapability::E2ee => "e2ee",
            AgentRuntimeCapability::InteractiveChat => "interactive_chat",
            AgentRuntimeCapability::RealtimeCall => "realtime_call",
        };
        assert_eq!(
            json!(row.activation_operations),
            sets[id]["activation_operations"]
        );
        assert_eq!(
            json!(row.mandatory_operations),
            sets[id]["mandatory_operations"]
        );
    }
}

fn lookup<'a>(rows: &'a Value, key: &str, id: &str) -> &'a Value {
    rows.as_array()
        .unwrap()
        .iter()
        .find(|row| row[key] == id)
        .unwrap_or_else(|| panic!("{key}={id}"))
}

#[test]
fn serialized_values_and_required_text_match_the_registries() {
    let registry = support::artifact("registry/error-code-registry.json");
    for code in ErrorCode::ALL {
        let row = lookup(&registry["codes"], "code", code.as_str());
        assert_eq!(json!(code), row["code"]);
        assert_eq!(code.title(), row["title"]);
        assert_eq!(code.type_uri(), row["type_uri"]);
        assert_eq!(json!(code.http_status()), row["http_status"]);
    }
    for descriptor in REASON_CODE_DESCRIPTORS {
        let row = lookup(&registry["reason_codes"], "code", descriptor.code);
        let code = ReasonCode::from_wire(descriptor.code);
        assert_eq!(json!(code), row["code"]);
        assert_eq!(json!(descriptor.applies_to), row["applies_to"]);
    }
    let registry = support::artifact("registry/service-kind-registry.json");
    for descriptor in SERVICE_KIND_DESCRIPTORS {
        let kind = descriptor.service_kind;
        let row = lookup(&registry["service_kinds"], "canonical_id", kind.as_str());
        assert_eq!(json!(kind), row["canonical_id"]);
        assert_eq!(json!(descriptor.valid_in), row["valid_in"]);
    }
    let registry = support::artifact("registry/contract-registry.json");
    for feature in FEATURES {
        let row = lookup(
            &registry["feature_registry"]["features"],
            "feature_id",
            feature.feature_id,
        );
        assert_eq!(
            json!(feature.semantic_guarantees),
            row["semantic_guarantees"]
        );
    }
}
