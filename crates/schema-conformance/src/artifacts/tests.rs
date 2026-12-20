use arkret_wire::{
    CurrentSelector, ErrorCode, ErrorStatusContext, OperationSpecificError,
    REASON_CODE_DESCRIPTORS, ServiceOperationId,
};

use super::*;

#[test]
fn policy_selector_branches_match_the_formal_current_state_schema() {
    let Some(artifacts_dir) = local_spec_artifacts_dir() else {
        return;
    };
    let mut registry = schema_registry_from_spec_artifacts(artifacts_dir).unwrap();
    let schema = registry
        .schema("ak.schema.current_state.v1")
        .unwrap()
        .clone();
    registry
        .register_fragment(
            "test:current_policy",
            schema.clone(),
            "#/$defs/current_policy",
        )
        .unwrap();
    registry
        .register_fragment(
            "test:current_policy_action",
            schema,
            "#/$defs/current_policy_action",
        )
        .unwrap();

    let policy = serde_json::json!({
        "kind": "policy",
        "policy_id": "ak:policy:01904100-0000-7000-8000-000000000001"
    });
    let policy_ref = serde_json::json!({
        "kind": "policy_action",
        "target_kind": "policy_ref",
        "policy_id": policy["policy_id"],
        "action": "ak.message.send"
    });
    let realm_action = serde_json::json!({
        "kind": "policy_action",
        "target_kind": "realm_action",
        "action_id": "local_approval"
    });
    let revision = serde_json::json!({
        "commit_id": arkret_wire::StreamCommitId::from_digest([0x44; 32]),
        "stream_position": 2
    });
    let policy_value = serde_json::json!({
        "policy_kind": "access",
        "rules": [{"rule_id":"allow_send","kind":"action","effect":"allow","actions":["ak.message.send"]}],
        "default_effect": "deny",
        "created_by": {"kind":"account","account_id": {
            "principal_id":"ak:did_core:web:alice.example",
            "station_id":"ak:did_core:web:station.example"
        }},
        "created_at":"2026-09-23T00:00:00.000Z"
    });
    let action_value = serde_json::json!({
        "action":"ak.message.send",
        "approval_required":true,
        "min_approver_count":1,
        "policy_scope":"did:web:example.com"
    });
    for (schema_id, selector, value) in [
        ("test:current_policy", policy, policy_value),
        (
            "test:current_policy_action",
            policy_ref,
            action_value.clone(),
        ),
        (
            "test:current_policy_action",
            realm_action,
            action_value.clone(),
        ),
    ] {
        let wire = serde_json::json!({"selector":selector,"revision":revision,"value":value});
        registry.validate_value(schema_id, &wire).unwrap();
        let selector: CurrentSelector = serde_json::from_value(wire["selector"].clone()).unwrap();
        assert_eq!(serde_json::to_value(selector).unwrap(), wire["selector"]);
    }
    for invalid in [
        serde_json::json!({"kind":"policy_action","branch":"realm_action","action_id":"local_approval"}),
        serde_json::json!({"kind":"policy_action","target_kind":"policy_ref","policy_id":"ak:policy:01904100-0000-7000-8000-000000000001","action":"ak.message.send","action_id":"local_approval"}),
        serde_json::json!({"kind":"policy_action","target_kind":"realm_action","action_id":"local_approval","policy_id":"ak:policy:01904100-0000-7000-8000-000000000001"}),
        serde_json::json!({"kind":"policy_action","target_kind":"realm_action","action_id":"ak:policy:typed"}),
    ] {
        let wire = serde_json::json!({"selector":invalid,"revision":revision,"value":action_value});
        assert!(
            registry
                .validate_value("test:current_policy_action", &wire)
                .is_err()
        );
        assert!(serde_json::from_value::<CurrentSelector>(invalid).is_err());
    }
}

#[test]
fn device_selectors_match_formal_complete_current_states() {
    let Some(artifacts_dir) = local_spec_artifacts_dir() else {
        return;
    };
    let mut registry = schema_registry_from_spec_artifacts(artifacts_dir).unwrap();
    let schema = registry
        .schema("ak.schema.current_state.v1")
        .unwrap()
        .clone();
    for (name, fragment) in [
        (
            "test:current_device_authorization",
            "#/$defs/current_device_authorization",
        ),
        (
            "test:current_device_generation",
            "#/$defs/current_device_generation",
        ),
        (
            "test:current_device_revocation_proposals",
            "#/$defs/current_device_revocation_proposals",
        ),
    ] {
        registry
            .register_fragment(name, schema.clone(), fragment)
            .unwrap();
    }
    let device = "ak:device:019a0000-0000-7000-8000-000000000001";
    let fixture = read_spec_json_artifact("fixtures/pcr-genesis-fixture.json").unwrap();
    let mut authorization = fixture["founding_authorize"]["payload"].clone();
    authorization.as_object_mut().unwrap().remove("device_id");
    authorization["device_authorize_event_id"] =
        serde_json::json!("ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM");
    let revision = serde_json::json!({
        "commit_id": arkret_wire::StreamCommitId::from_digest([0x44; 32]),
        "stream_position": 2
    });
    let samples = [
        (
            "test:current_device_authorization",
            serde_json::json!({"kind":"device_authorization","device_id":device}),
            authorization,
        ),
        (
            "test:current_device_generation",
            serde_json::json!({"kind":"device_generation"}),
            serde_json::json!({"current_device_generation":1}),
        ),
        (
            "test:current_device_revocation_proposals",
            serde_json::json!({"kind":"device_revocation_proposals","device_id":device}),
            serde_json::json!({"proposals":[]}),
        ),
    ];
    for (schema_id, selector, value) in samples {
        let wire = serde_json::json!({"selector":selector,"revision":revision,"value":value});
        registry.validate_value(schema_id, &wire).unwrap();
        let typed: CurrentSelector = serde_json::from_value(selector.clone()).unwrap();
        assert_eq!(serde_json::to_value(typed).unwrap(), selector);
        let mut mirrored = wire;
        mirrored["selector"]["account_id"] = serde_json::json!({
            "principal_id":"ak:did_core:web:alice.example",
            "station_id":"ak:did_core:web:station.example"
        });
        assert!(registry.validate_value(schema_id, &mirrored).is_err());
        assert!(serde_json::from_value::<CurrentSelector>(mirrored["selector"].clone()).is_err());
    }
    let wrong_singleton = serde_json::json!({
        "selector":{"kind":"device_generation","device_id":device},
        "revision":revision,
        "value":{"current_device_generation":1}
    });
    assert!(
        registry
            .validate_value("test:current_device_generation", &wrong_singleton)
            .is_err()
    );
    assert!(
        serde_json::from_value::<CurrentSelector>(wrong_singleton["selector"].clone()).is_err()
    );
}

#[test]
fn agent_selectors_match_formal_complete_current_states() {
    let Some(artifacts_dir) = local_spec_artifacts_dir() else {
        return;
    };
    let mut registry = schema_registry_from_spec_artifacts(artifacts_dir).unwrap();
    let schema = registry
        .schema("ak.schema.current_state.v1")
        .unwrap()
        .clone();
    for (name, fragment) in [
        ("test:current_agent_key", "#/$defs/current_agent_key"),
        ("test:current_agent_status", "#/$defs/current_agent_status"),
    ] {
        registry
            .register_fragment(name, schema.clone(), fragment)
            .unwrap();
    }
    let agent_id = "ak:did_core:web:agent.example";
    let revision = serde_json::json!({
        "commit_id": arkret_wire::StreamCommitId::from_digest([0x55; 32]),
        "stream_position": 2
    });
    for (schema_id, selector, value) in [
        (
            "test:current_agent_key",
            serde_json::json!({"kind":"agent_key","agent_id":agent_id,"agent_key_id":"runtime_key-1"}),
            serde_json::json!({"authorizations":[]}),
        ),
        (
            "test:current_agent_status",
            serde_json::json!({"kind":"agent_status","agent_id":agent_id}),
            serde_json::json!("active"),
        ),
    ] {
        let wire = serde_json::json!({"selector":selector,"revision":revision,"value":value});
        registry.validate_value(schema_id, &wire).unwrap();
        let typed: CurrentSelector = serde_json::from_value(selector.clone()).unwrap();
        assert_eq!(serde_json::to_value(typed).unwrap(), selector);
        let mut unknown = wire;
        unknown["selector"]["account_id"] = serde_json::json!(agent_id);
        assert!(registry.validate_value(schema_id, &unknown).is_err());
        assert!(serde_json::from_value::<CurrentSelector>(unknown["selector"].clone()).is_err());
    }
}

#[test]
fn active_registry_entries_missing_from_generated_coverage_fail_closed() {
    let registry = serde_json::json!({
        "schemas": [
            {"schema_id": "ak.schema.covered.v1", "status": "active"},
            {"schema_id": "ak.schema.injected.v1", "status": "active"},
            {"schema_id": "ak.schema.future.v1", "status": "candidate"}
        ]
    });

    assert_eq!(
        unlisted_active_registry_values(
            &registry,
            "schemas",
            "schema_id",
            &["ak.schema.covered.v1"],
        ),
        vec!["ak.schema.injected.v1"]
    );
}

fn local_spec_artifacts_dir() -> Option<PathBuf> {
    if let Some(dir) = default_spec_artifacts_dir() {
        return Some(dir);
    }
    let candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join("arkret")
        .join("spec")
        .join("v1")
        .join("artifacts");
    candidate.is_dir().then_some(candidate)
}

fn generated_error_codes() -> Vec<String> {
    ErrorCode::ALL
        .iter()
        .map(|code| code.as_str().to_owned())
        .collect()
}

fn live_registry_codes(field: &str) -> Option<Vec<String>> {
    let artifacts_dir = local_spec_artifacts_dir()?;
    let registry_path = artifacts_dir
        .join("registry")
        .join("error-code-registry.json");
    let text = fs::read_to_string(&registry_path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", registry_path.display()));
    let registry: Value = serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("failed to parse {}: {error}", registry_path.display()));
    Some(
        registry
            .get(field)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("live error-code-registry missing {field}"))
            .iter()
            .filter(|entry| entry.get("status").and_then(Value::as_str) == Some("active"))
            .map(|entry| {
                entry
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| panic!("live {field} entry missing code"))
                    .to_owned()
            })
            .collect(),
    )
}

fn configured_registry_codes(field: &str) -> Vec<String> {
    let registry = read_spec_json_artifact("registry/error-code-registry.json")
        .expect("configured error-code-registry must load");
    registry
        .get(field)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("configured error-code-registry missing {field}"))
        .iter()
        .filter(|entry| entry.get("status").and_then(Value::as_str) == Some("active"))
        .map(|entry| {
            entry
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("configured {field} entry missing code"))
                .to_owned()
        })
        .collect()
}

#[test]
fn generated_error_codes_match_configured_registry() {
    let mut configured = configured_registry_codes("codes");
    let mut generated = generated_error_codes();
    configured.sort_unstable();
    generated.sort_unstable();
    assert_eq!(generated, configured);
}

#[test]
fn generated_error_code_context_statuses_match_configured_registry() {
    let registry = read_spec_json_artifact("registry/error-code-registry.json")
        .expect("configured error-code-registry must load");
    let entries = registry
        .get("codes")
        .and_then(Value::as_array)
        .expect("configured error-code-registry missing codes");
    let mut contexts_seen = 0usize;
    for entry in entries {
        if entry.get("status").and_then(Value::as_str) != Some("active") {
            continue;
        }
        let wire = entry
            .get("code")
            .and_then(Value::as_str)
            .expect("registry code entry missing code");
        let code = ErrorCode::from_wire(wire)
            .unwrap_or_else(|| panic!("generated table missing error code {wire}"));
        let expected = entry
            .get("http_status_by_context")
            .and_then(Value::as_object);
        let generated = code.descriptor().http_status_by_context;
        let Some(expected) = expected else {
            assert!(
                generated.is_empty(),
                "{wire} carries context statuses the registry does not declare"
            );
            continue;
        };
        assert_eq!(
            generated.len(),
            expected.len(),
            "{wire} context status count drifted from the registry"
        );
        for (context, status) in generated {
            let declared = expected
                .get(context.as_str())
                .and_then(Value::as_u64)
                .unwrap_or_else(|| panic!("{wire} registry missing context {context}"));
            assert_eq!(u64::from(*status), declared, "{wire} context {context}");
            assert_eq!(
                code.http_status_in(*context),
                *status,
                "{wire} lookup disagrees with its descriptor for {context}"
            );
            contexts_seen += 1;
        }
        for context in ErrorStatusContext::ALL {
            if expected.contains_key(context.as_str()) {
                continue;
            }
            assert_eq!(
                code.http_status_in(*context),
                code.http_status(),
                "{wire} must fall back to its default status for {context}"
            );
        }
    }
    assert!(
        contexts_seen > 0,
        "registry declares no context-specific statuses; generator coverage is untested"
    );
}

#[test]
fn generated_error_codes_match_live_registry_when_available() {
    let Some(mut live) = live_registry_codes("codes") else {
        return;
    };
    let mut generated = generated_error_codes();
    live.sort_unstable();
    generated.sort_unstable();
    assert_eq!(generated, live);
}

#[test]
fn generated_reason_codes_match_configured_registry() {
    let mut configured = configured_registry_codes("reason_codes");
    let mut generated: Vec<String> = REASON_CODE_DESCRIPTORS
        .iter()
        .map(|descriptor| descriptor.code.to_owned())
        .collect();
    configured.sort_unstable();
    generated.sort_unstable();
    assert_eq!(generated, configured);
}

#[test]
fn generated_reason_codes_match_live_registry_when_available() {
    let Some(mut live) = live_registry_codes("reason_codes") else {
        return;
    };
    let mut generated: Vec<String> = REASON_CODE_DESCRIPTORS
        .iter()
        .map(|descriptor| descriptor.code.to_owned())
        .collect();
    live.sort_unstable();
    generated.sort_unstable();
    assert_eq!(generated, live);
}

#[test]
fn generated_operation_errors_match_configured_mapping() {
    let mapping = read_spec_json_artifact("registry/operations-error-mapping.json")
        .expect("configured operations-error-mapping must load");
    let entries = mapping
        .get("operations")
        .and_then(Value::as_array)
        .expect("configured operations-error-mapping missing operations");
    assert_eq!(entries.len(), ServiceOperationId::ALL.len());
    for entry in entries {
        let wire = entry
            .get("operation_id")
            .and_then(Value::as_str)
            .expect("mapping entry missing operation_id");
        let operation = ServiceOperationId::from_wire(wire)
            .unwrap_or_else(|| panic!("mapping contains unknown operation {wire}"));
        let expected: Vec<&str> = entry
            .get("operation_specific")
            .and_then(Value::as_array)
            .expect("mapping entry missing operation_specific")
            .iter()
            .map(|value| value.as_str().expect("mapping error is not a string"))
            .collect();
        let generated: Vec<&str> = operation
            .operation_specific_errors()
            .iter()
            .map(|error| match error {
                OperationSpecificError::Code(code) => code.as_str(),
                OperationSpecificError::Reason(reason) => reason.as_str(),
            })
            .collect();
        assert_eq!(generated, expected, "operation error mapping drift: {wire}");
    }
}

#[test]
fn generated_capability_action_reads_core_write_surface() {
    let message =
        capability_action("ak.message.create").expect("message create should be generated");
    assert_eq!(message.risk_tier, CapabilityRiskTier::Medium);
    assert_eq!(message.profile, None);
    assert_eq!(message.target_event_kinds, vec!["ak.message.create"]);

    let policy = capability_action("ak.policy.manage").expect("policy manage should be generated");
    assert_eq!(policy.risk_tier, CapabilityRiskTier::High);
    assert_eq!(policy.event_mapping_kind, "aggregate_admin");
}

#[test]
fn generated_capability_actions_for_event_kind_inverts_target_event_kinds() {
    // A kind whose string coincides with its governing action.
    assert!(
        capability_actions_for_event_kind("ak.message.create")
            .any(|descriptor| descriptor.action.as_str() == "ak.message.create")
    );

    // An unregistered kind yields no candidates rather than an error, so
    // the caller can fall back to its own fail-closed verdict.
    assert!(
        capability_actions_for_event_kind("ak.not.a.registered.kind")
            .next()
            .is_none()
    );
}

#[test]
fn live_applet_bridge_profile_parses_event_grant_authority_rule_when_available() {
    let Some(artifacts_dir) = local_spec_artifacts_dir() else {
        return;
    };
    let bundle = SpecArtifactBundle::load(artifacts_dir).unwrap();
    let requirement = bundle
        .profile_requirement("ak.profile.applet_bridge.v1")
        .unwrap()
        .expect("applet bridge profile must exist");
    assert_eq!(requirement.event_grant_authority_rules.len(), 1);
    let rule = &requirement.event_grant_authority_rules[0];
    assert!(!rule.issuer_owner_authority_allowed);
    assert_eq!(rule.issuer_action, "ak.realm.admin");
    assert_eq!(rule.grantable_action, "ak.realm.ghost.create");
    assert_eq!(
        rule.epoch_binding,
        "constraint.registration_epoch_exact_registration"
    );
}

#[test]
fn generated_capability_action_returns_none_for_unknown_action() {
    assert!(capability_action("ak.unknown.action.v1").is_none());
}
