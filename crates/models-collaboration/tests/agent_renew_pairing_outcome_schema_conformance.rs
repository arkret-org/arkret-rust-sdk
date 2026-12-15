//! Legacy renewal material cannot serve as a provision outcome.

use std::fs;

use arkret_models_collaboration::agent_operations::AgentProvisionResponseBody;
use arkret_schema_conformance::schema_registry_from_spec_artifacts;
use serde_json::{Value, json};

fn registry() -> arkret_schema::ProtocolSchemaRegistry {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &fs::read(artifacts.join("schemas/agent-operations.schema.json")).unwrap(),
    )
    .unwrap();
    for retired in [
        "agent_renew_pairing_request_body",
        "agent_renew_pairing_response_body",
        "agent_pairing_bootstrap",
        "agent_pairing_resolve_request_body",
        "agent_runtime_approval_response_body",
        "agent_runtime_approval_status_request_body",
        "agent_runtime_approval_status_response_body",
    ] {
        assert!(schema["$defs"].get(retired).is_none(), "{retired}");
    }
    registry
        .register_reference_document(schema.clone())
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

fn outcome() -> Value {
    json!({
        "agent_id": "ak:did_core:webvh:QmTnpRaadxso9gmuqCaoT54ib4kWKNt1F5UuqXN6i5hwey",
        "principal_control_realm_id": "ak:realm:AYj1hkGaeWVFOEdto3Hsqc1nmIwSKd3TswkkqrnOkPa-",
        "requested_scope_digest": "sha256:fcdc0d9a579d073a680854d396140edf510ff90eff74f52124baca4cc2313e83",
        "pairing_request_id": "pairing_request:01964137-0000-7000-8000-000000000000",
        "pairing_code": "01234567",
        "expires_at": "2026-07-17T13:50:07.734Z"
    })
}

#[test]
fn legacy_renewal_is_rejected_by_formal_provision() {
    let value = outcome();
    assert!(
        registry()
            .validate_value("test:agent-provision-outcome", &value)
            .is_err()
    );
    assert!(serde_json::from_value::<AgentProvisionResponseBody>(value).is_err());
}

#[test]
fn missing_binding_fields_fail_closed_in_schema_and_sdk() {
    for field in ["principal_control_realm_id", "requested_scope_digest"] {
        let mut missing = outcome();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            registry()
                .validate_value("test:agent-provision-outcome", &missing)
                .is_err()
        );
        assert!(serde_json::from_value::<AgentProvisionResponseBody>(missing).is_err());
    }
}
