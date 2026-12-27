//! A single provisioning command carries both originals. Only completion is a wire outcome.
use std::fs;

use arkret_models_collaboration::agent_operations::{
    AgentProvisionRequestBody, AgentProvisionResponseBody,
};
use arkret_schema_conformance::schema_registry_from_spec_artifacts;
use serde_json::{Value, json};

fn registry() -> arkret_schema_conformance::ProtocolSchemaRegistry {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &fs::read(artifacts.join("schemas/agent-operations.schema.json")).unwrap(),
    )
    .unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    registry
        .register_fragment(
            "test:agent-provision-request",
            schema.clone(),
            "#/$defs/agent_provision_request_body",
        )
        .unwrap();
    registry
        .register_fragment(
            "test:agent-provision-outcome",
            schema,
            "#/$defs/agent_provision_response_body",
        )
        .unwrap();
    registry
}

fn outcomes() -> Vec<Value> {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/agent-vectors-fixture.json")
            .unwrap();
    fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            c["schema_ref"]
                == "schemas/agent-operations.schema.json#/$defs/agent_provision_response_body"
        })
        .cloned()
        .collect()
}

#[test]
fn one_closed_request_carries_both_original_event_submissions() {
    // The independent envelope examples exercise shape only. They do not confer
    // admission or prove that these two authors authorized the same birth.
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/event-acceptance-fixture.json")
            .unwrap();
    let original = |name: &str| {
        fixture["event_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["case_id"] == name)
            .unwrap()["input"]
            .clone()
    };
    let complete = outcomes()
        .into_iter()
        .find(|c| c["expect_valid"] == true)
        .unwrap();
    let birth = &complete["instance"];
    let value = json!({
        "did": birth["initial_resolution"]["did"],
        "slug":"agent-one",
        "requested_scope":{"actions":["ak.self.committed_event.read.scan.v1"],
            "resources":[{"kind":"operation","operation":"ak.self.committed_event.read.scan.v1"}]},
        "provision_event":{"event":original("agent_provision")},
        "genesis_event":{"event":original("realm_create")}
    });
    let registry = registry();
    registry
        .validate_value("test:agent-provision-request", &value)
        .unwrap();
    let typed: AgentProvisionRequestBody = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&typed).unwrap(), value);
    assert!(typed.validate().is_err());
    // Neither an aggregate, a batch, nor one half of the pair is a generic submission.
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitHttpBody;
    use arkret_wire::{ErrorCode, WireError};
    let declaration = &value["provision_event"];
    let mut inception = value["genesis_event"].clone();
    inception["event"]["payload"]["object"]["purpose"] = json!("agent_control");
    for batch in [
        value.clone(),
        json!([declaration, inception]),
        json!({"events": [declaration, inception]}),
    ] {
        assert!(serde_json::from_value::<SelfAuthoritySubmitHttpBody>(batch).is_err());
    }
    for single in [declaration.clone(), inception] {
        let body: SelfAuthoritySubmitHttpBody = serde_json::from_value(single).unwrap();
        assert!(matches!(
            body.into_submission(None),
            Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                ..
            })
        ));
    }
    for member in ["agent_id", "principal_control_realm_id"] {
        let mut redundant = value.clone();
        redundant[member] = birth[member].clone();
        assert!(
            registry
                .validate_value("test:agent-provision-request", &redundant)
                .is_err()
        );
        assert!(serde_json::from_value::<AgentProvisionRequestBody>(redundant).is_err());
    }
    for member in ["genesis_event", "provision_event"] {
        let mut invalid = value.clone();
        invalid.as_object_mut().unwrap().remove(member);
        assert!(
            registry
                .validate_value("test:agent-provision-request", &invalid)
                .is_err(),
            "{member}"
        );
        assert!(
            serde_json::from_value::<AgentProvisionRequestBody>(invalid).is_err(),
            "{member}"
        );
    }
}

#[test]
fn only_a_complete_accepted_genesis_is_a_provisioning_result() {
    let registry = registry();
    let cases = outcomes();
    assert_eq!(cases.len(), 4);
    let mut completed = 0;
    for case in cases {
        let value = &case["instance"];
        let expected = case["expect_valid"].as_bool().unwrap();
        let schema = registry.validate_value("test:agent-provision-outcome", value);
        let typed = serde_json::from_value::<AgentProvisionResponseBody>(value.clone());
        assert_eq!(schema.is_ok(), expected, "{schema:?}");
        assert_eq!(typed.is_ok(), expected, "{typed:?}");
        if !expected {
            continue;
        }
        completed += 1;
        assert!(value.get("status").is_none());
        let mut redundant = value.clone();
        redundant["status"] = serde_json::json!("complete");
        assert!(serde_json::from_value::<AgentProvisionResponseBody>(redundant).is_err());
        assert_eq!(serde_json::to_value(typed.unwrap()).unwrap(), *value);
        for invalid in [
            {
                let mut body = value.clone();
                body["did"] = value["initial_resolution"]["did"].clone();
                body
            },
            {
                let mut body = value.clone();
                body["status"] = json!("invalid");
                body
            },
            {
                let mut body = value.clone();
                body["additional_member"] = json!(true);
                body
            },
        ] {
            assert!(
                registry
                    .validate_value("test:agent-provision-outcome", &invalid)
                    .is_err()
            );
            assert!(serde_json::from_value::<AgentProvisionResponseBody>(invalid).is_err());
        }
    }
    assert_eq!(completed, 1);
}
