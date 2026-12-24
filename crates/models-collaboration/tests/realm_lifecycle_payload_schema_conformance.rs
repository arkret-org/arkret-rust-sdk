use std::fs;

use arkret_models_kernel::governance::realm_lifecycle::RealmLifecycleSetPayload;
use arkret_schema_conformance::schema_registry_from_spec_artifacts;
use serde_json::{Value, json};

fn schema_accepts(fragment: &str, value: &Value) -> bool {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &fs::read(artifacts.join("schemas/event-payload.schema.json")).unwrap(),
    )
    .unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    registry
        .register_fragment(
            format!("test:{fragment}"),
            schema,
            format!("#/$defs/{fragment}"),
        )
        .unwrap();
    registry
        .validate_value(&format!("test:{fragment}"), value)
        .is_ok()
}

#[test]
fn lifecycle_requires_complete_state_and_commit() {
    let valid = json!({"expected_commit_id":null,"archived":false,"frozen":true});
    assert!(schema_accepts("realm_lifecycle_set_payload", &valid));
    let state: RealmLifecycleSetPayload = serde_json::from_value(valid.clone()).unwrap();
    assert_eq!(serde_json::to_value(state).unwrap(), valid);
    for key in ["expected_commit_id", "archived", "frozen"] {
        let mut bad = valid.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(!schema_accepts("realm_lifecycle_set_payload", &bad));
        assert!(serde_json::from_value::<RealmLifecycleSetPayload>(bad).is_err());
    }
}
#[test]
fn member_count_hysteresis_counts_match_the_exact_formal_boundaries() {
    use arkret_models_kernel::governance::realm_lifecycle::MemberCountHysteresis;
    for value in [
        json!({"absolute_count":2}),
        json!({"ratio_basis_points":1000}),
        json!({"ratio_basis_points":10000}),
    ] {
        let count: MemberCountHysteresis = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(count).unwrap(), value);
    }
    for value in [
        json!({}),
        json!({"absolute_count":null}),
        json!({"absolute_count":0}),
        json!({"absolute_count":1}),
        json!({"ratio_basis_points":null}),
        json!({"ratio_basis_points":999}),
        json!({"ratio_basis_points":10001}),
        json!({"absolute":2}),
    ] {
        assert!(serde_json::from_value::<MemberCountHysteresis>(value).is_err());
    }
    let invalid = MemberCountHysteresis {
        absolute_count: Some(1),
        ratio_basis_points: None,
    };
    assert!(serde_json::to_value(invalid).is_err());
}

#[test]
fn settings_require_a_complete_authorized_replacement_at_the_locked_revision() {
    use arkret_models_collaboration::events_payloads::RealmSettingsUpdatePayload;
    let mut wire = json!({"expected_commit_id":null,"settings":{
        "join_rule":"invite","discoverability":{"discoverability":"invite_only"},
        "history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
        "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
        "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
        "read_receipt_policy":{"disclosure":"disabled"},
        "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
        "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}
    }});
    assert!(schema_accepts("realm_settings_update_payload", &wire));
    let initial: RealmSettingsUpdatePayload = serde_json::from_value(wire.clone()).unwrap();
    initial.validate_transition(None, false, |_| true).unwrap();
    let revision = arkret_wire::StreamCommitId::from_digest([11; 32]);
    let current = Some((&revision, &initial.settings));
    assert!(
        initial
            .validate_transition(current, false, |_| true)
            .is_err()
    );
    wire["expected_commit_id"] = json!(revision);
    wire["settings"]["join_rule"] = json!("public");
    wire["settings"]["read_receipt_policy"]["disclosure"] = json!("optional");
    let next: RealmSettingsUpdatePayload = serde_json::from_value(wire.clone()).unwrap();
    assert!(next.validate_transition(current, true, |_| true).is_err());
    assert!(
        next.validate_transition(current, false, |name| name == "join_rule")
            .is_err()
    );
    next.validate_transition(current, false, |_| true).unwrap();
    for (field, value, reason) in [
        (
            "join_rule",
            json!("restricted"),
            "join_rule_policy_mismatch",
        ),
        (
            "policy_components",
            json!({"policy_revision":3,"federation_policy":"restricted"}),
            "policy_revision_gap",
        ),
        (
            "policy_components",
            json!({"policy_revision":1,"federation_policy":"restricted"}),
            "policy_revision_rollback",
        ),
    ] {
        let mut invalid = wire.clone();
        invalid["settings"][field] = value;
        let update: RealmSettingsUpdatePayload = serde_json::from_value(invalid).unwrap();
        let error = update
            .validate_transition(current, false, |_| true)
            .unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
    }
    wire["settings"]
        .as_object_mut()
        .unwrap()
        .remove("default_strand_id");
    assert!(serde_json::from_value::<RealmSettingsUpdatePayload>(wire).is_err());
}
