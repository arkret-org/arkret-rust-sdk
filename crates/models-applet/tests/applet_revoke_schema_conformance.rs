//! Applet revoke plans bind every Grant intent to its exact current revision.

use std::fs;

use arkret_models_applet::{AppletRevokePlan, AppletRevokeResponseBody};
use arkret_schema_conformance::schema_registry_from_spec_artifacts;
use serde_json::{Value, json};

fn fixture() -> Value {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    serde_json::from_slice(
        &fs::read(artifacts.join("fixtures/applet-revoke-atomic-fixture.json")).unwrap(),
    )
    .unwrap()
}

fn schema_accepts(value: &Value) -> bool {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &fs::read(
            artifacts
                .join("schemas")
                .join("applet-install-operations.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    registry
        .register_fragment(
            "test:applet-revoke-plan",
            schema,
            "#/$defs/applet_revoke_plan",
        )
        .unwrap();
    registry
        .validate_value("test:applet-revoke-plan", value)
        .is_ok()
}

fn receipt_schema_accepts(value: &Value) -> bool {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &fs::read(
            artifacts
                .join("schemas")
                .join("applet-install-operations.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    registry
        .register_fragment(
            "test:applet-revoke-receipt",
            schema,
            "#/$defs/applet_revoke_response_body",
        )
        .unwrap();
    registry
        .validate_value("test:applet-revoke-receipt", value)
        .is_ok()
}

#[test]
fn formal_plan_round_trips_exact_grant_revision_and_digest() {
    let fixture = fixture();
    let value = fixture["preview_plan_digest_kat"]["revoke_plan"].clone();
    assert!(schema_accepts(&value));

    let plan: AppletRevokePlan = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(plan.capability_revocations.len(), 1);
    assert_eq!(
        serde_json::to_value(&plan.capability_revocations[0].expected_commit_id).unwrap(),
        value["capability_revocations"][0]["expected_commit_id"]
    );
    assert_eq!(serde_json::to_value(&plan).unwrap(), value);

    let digest = arkret_canonical::canonical_sha256(&value).unwrap();
    assert_eq!(
        digest.as_str(),
        fixture["preview_plan_digest_kat"]["expected_revoke_plan_digest"]
            .as_str()
            .unwrap()
    );

    let mut changed = value;
    changed["capability_revocations"][0]["expected_commit_id"] =
        json!(arkret_wire::StreamCommitId::from_digest([42; 32]));
    assert_ne!(
        arkret_canonical::canonical_sha256(&changed).unwrap(),
        digest
    );
}

#[test]
fn missing_untyped_or_unknown_revision_carriers_are_rejected() {
    let value = fixture()["preview_plan_digest_kat"]["revoke_plan"].clone();

    let mut missing = value.clone();
    missing["capability_revocations"][0]
        .as_object_mut()
        .unwrap()
        .remove("expected_commit_id");
    assert!(!schema_accepts(&missing));
    assert!(serde_json::from_value::<AppletRevokePlan>(missing).is_err());

    let mut untyped = value.clone();
    untyped["capability_revocations"][0]["expected_commit_id"] = json!(41);
    assert!(!schema_accepts(&untyped));
    assert!(serde_json::from_value::<AppletRevokePlan>(untyped).is_err());

    let mut unknown = value;
    unknown["capability_revocations"][0]["expected_commit_id"] =
        json!({"commit_id":arkret_wire::StreamCommitId::from_digest([41;32]),"stream_position":41});
    assert!(!schema_accepts(&unknown));
    assert!(serde_json::from_value::<AppletRevokePlan>(unknown).is_err());

    let mut legacy = fixture()["preview_plan_digest_kat"]["revoke_plan"].clone();
    legacy["capability_revocations"][0]["expected_revision"] = json!(null);
    assert!(!schema_accepts(&legacy));
    assert!(serde_json::from_value::<AppletRevokePlan>(legacy).is_err());
}

#[test]
fn plan_carries_no_delegated_session_inventory() {
    let value = fixture()["preview_plan_digest_kat"]["revoke_plan"].clone();
    for (field, carrier) in [
        ("delegated_session_refs", json!([])),
        (
            "delegated_session_snapshot_digest",
            json!(format!("sha256:{}", "a".repeat(64))),
        ),
    ] {
        let mut extended = value.clone();
        extended[field] = carrier;
        assert!(!schema_accepts(&extended), "formal schema accepted {field}");
        assert!(
            serde_json::from_value::<AppletRevokePlan>(extended).is_err(),
            "SDK accepted {field}"
        );
    }

    let mut delegated_mode = value;
    delegated_mode["revoke_mode"] = json!("revoke_delegated_sessions");
    assert!(!schema_accepts(&delegated_mode));
    assert!(serde_json::from_value::<AppletRevokePlan>(delegated_mode).is_err());
}

#[test]
fn atomic_receipt_requires_all_arrays_and_rejects_partial_progress() {
    let value = fixture()["receipt"].clone();
    assert!(receipt_schema_accepts(&value));
    let receipt: AppletRevokeResponseBody = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(receipt).unwrap(), value);
    for field in [
        "capability_revoke_commit_refs",
        "membership_state_commit_refs",
        "applied_fence_refs",
        "revoked_widget_token_ids",
        "effective_stream_head",
    ] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(!receipt_schema_accepts(&missing));
        assert!(serde_json::from_value::<AppletRevokeResponseBody>(missing).is_err());
    }
    for field in [
        "status",
        "steps",
        "revoked_refs",
        "rejections",
        "local_effect_refs",
    ] {
        let mut expanded = value.clone();
        expanded[field] = json!([]);
        assert!(!receipt_schema_accepts(&expanded));
        assert!(serde_json::from_value::<AppletRevokeResponseBody>(expanded).is_err());
    }
}

#[test]
fn fences_distinguish_first_use_empty_replay_and_reinstallation() {
    use arkret_models_applet::{AppletFenceRef, AppletFenceScope};
    let mut plan: AppletRevokePlan =
        serde_json::from_value(fixture()["preview_plan_digest_kat"]["revoke_plan"].clone())
            .unwrap();
    let receipt: AppletRevokeResponseBody =
        serde_json::from_value(fixture()["receipt"].clone()).unwrap();
    assert_eq!(
        plan.local_effects().unwrap(),
        (
            receipt.applied_fence_refs.clone(),
            receipt.revoked_widget_token_ids.clone()
        )
    );
    let mut swapped = plan.clone();
    swapped.planned_fence_refs.reverse();
    assert!(swapped.local_effects().is_err());
    plan.revoke_mode = arkret_wire::AppletRevokeMode::RevokeWidgetOnly;
    plan.capability_revocations.clear();
    plan.planned_fence_refs =
        AppletRevokePlan::fences(&plan.registration_event_id, plan.revoke_mode, false, false);
    let first = arkret_canonical::canonical_sha256(&plan).unwrap();
    assert_eq!(
        plan.local_effects().unwrap().0,
        vec![AppletFenceRef::new(
            plan.registration_event_id.clone(),
            AppletFenceScope::Widget,
        )]
    );
    plan.planned_fence_refs =
        AppletRevokePlan::fences(&plan.registration_event_id, plan.revoke_mode, false, true);
    assert!(plan.local_effects().unwrap().0.is_empty());
    let repeated = arkret_canonical::canonical_sha256(&plan).unwrap();
    assert_ne!(first, repeated);
    plan.registration_event_id = receipt.capability_revoke_commit_refs[0].event_id.clone();
    assert_ne!(repeated, arkret_canonical::canonical_sha256(&plan).unwrap());
    plan.planned_fence_refs = receipt.applied_fence_refs;
    assert!(plan.local_effects().is_err());
}

#[test]
fn full_widget_inventory_and_both_fences_fit_one_receipt() {
    let mut plan: AppletRevokePlan =
        serde_json::from_value(fixture()["preview_plan_digest_kat"]["revoke_plan"].clone())
            .unwrap();
    plan.widget_token_refs = (0..256)
        .map(|i| format!("ak:widget_token:01904100-0000-7000-8000-{i:012}"))
        .collect();
    assert!(schema_accepts(&json!(plan)));
    for invalid in ["not-a-widget-token", "ak:widget_token:001"] {
        let mut bad = plan.clone();
        bad.widget_token_refs[0] = invalid.to_owned();
        assert!(bad.local_effects().is_err());
        assert!(!schema_accepts(&json!(bad)));
    }
    let (fences, tokens) = plan.local_effects().unwrap();
    assert_eq!(fences.len(), 2);
    assert_eq!(tokens.len(), 256);
    assert!(fences.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(
        tokens
            .windows(2)
            .all(|pair| pair[0].as_str().as_bytes() < pair[1].as_str().as_bytes())
    );
    let mut receipt = fixture()["receipt"].clone();
    receipt["applied_fence_refs"] = json!(fences);
    receipt["revoked_widget_token_ids"] = json!(tokens);
    assert!(receipt_schema_accepts(&receipt));
    plan.widget_token_refs
        .push("ak:widget_token:01904100-0000-7000-8000-000000000256".into());
    assert!(plan.local_effects().is_err());
    assert!(!schema_accepts(&json!(plan)));
}
