//! Schema and runtime binding checks for the exact current-state read.

use std::fs;

use arkret_models_applet::exact_current_state::{
    CurrentPolicy, ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
};
use arkret_schema_conformance::schema_registry_from_spec_artifacts;
use serde_json::{Value, json};

fn fixture() -> Value {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    serde_json::from_slice(
        &fs::read(artifacts.join("fixtures/exact-current-state-read-fixture.json")).unwrap(),
    )
    .unwrap()
}

fn schema_accepts(fragment: &str, value: &Value) -> bool {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &fs::read(artifacts.join("schemas/exact-current-state-read.schema.json")).unwrap(),
    )
    .unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    let id = format!("test:exact-current-state-{}", fragment.replace('#', "@"));
    registry
        .register_fragment(id.clone(), schema, fragment)
        .unwrap();
    registry.validate_value(&id, value).is_ok()
}

fn moderation_request(outcome: &Value) -> Value {
    json!({
        "stream_ref": outcome["effective_stream_head"]["stream_ref"].clone(),
        "selector": outcome["current_state"]["selector"].clone()
    })
}

fn moderation_outcome(fixture: &Value) -> Value {
    fixture["valid_outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "authorized_moderation_present")
        .expect("the formal fixture must include an authorized moderation result")["value"]
        .clone()
}

fn policy_outcome() -> Value {
    let mut value = moderation_outcome(&fixture());
    let policy = "ak:policy:0198ff00-0000-7000-8000-000000000001";
    value["current_state"]["selector"] = json!({"kind":"policy", "policy_id":policy});
    value["current_state"]["value"] = json!({
        "realm_id":value["effective_stream_head"]["stream_ref"]["realm_id"],
        "policy_kind":"agent", "default_effect":"deny",
        "rules":[{"rule_key":"owned_join", "kind":"agent", "effect":"allow",
            "agent_target":{"kind":"all"}, "agent_operations":["join"]}],
        "created_by":{"kind":"service", "service_id":"ak:did_core:web:policy.example"},
        "created_at":"2026-09-16T00:00:00.000Z"
    });
    value
}

#[test]
fn managed_policy_current_reconstructs_the_document_from_its_selector() {
    let value = policy_outcome();
    assert!(schema_accepts(
        "#/$defs/exact_current_state_read_response_body",
        &value
    ));
    let request = serde_json::from_value(moderation_request(&value)).unwrap();
    let outcome: ExactCurrentStateReadResponseBody = serde_json::from_value(value.clone()).unwrap();
    outcome.validate_for_request(&request, 4).unwrap();
    assert_eq!(serde_json::to_value(outcome).unwrap(), value);
}

#[test]
fn policy_current_rejects_submit_payload_wrappers_and_other_policy_identity() {
    let value = policy_outcome();
    let mut wrapped = value.clone();
    wrapped["current_state"]["value"] = json!({
        "policy_id":value["current_state"]["selector"]["policy_id"],
        "expected_commit_id":null, "value":value["current_state"]["value"]
    });
    assert!(!schema_accepts(
        "#/$defs/exact_current_state_read_response_body",
        &wrapped
    ));
    assert!(serde_json::from_value::<ExactCurrentStateReadResponseBody>(wrapped).is_err());
    let request = serde_json::from_value(moderation_request(&value)).unwrap();
    let other = json!("ak:policy:0198ff00-0000-7000-8000-000000000002");
    for (name, field) in [
        ("id", other.clone()),
        ("schema", json!("ak.schema.policy.v1")),
        ("priority", Value::Null),
    ] {
        let mut extra = value.clone();
        extra["current_state"]["value"][name] = field;
        assert!(!schema_accepts(
            "#/$defs/exact_current_state_read_response_body",
            &extra
        ));
        assert!(serde_json::from_value::<ExactCurrentStateReadResponseBody>(extra).is_err());
    }
    let mut wrong_id = value.clone();
    wrong_id["current_state"]["selector"]["policy_id"] = other.clone();
    let outcome: ExactCurrentStateReadResponseBody = serde_json::from_value(wrong_id).unwrap();
    assert!(outcome.validate_for_request(&request, 4).is_err());
    let mut current: CurrentPolicy =
        serde_json::from_value(value["current_state"].clone()).unwrap();
    current.selector.policy_id = serde_json::from_value(other).unwrap();
    assert!(serde_json::to_value(current).is_err());
}

#[test]
fn override_cleared_is_present_without_prior_commits() {
    use arkret_models_applet::exact_current_state::ExactCurrentState;
    let cases = fixture();
    let find = |id: &str| {
        cases["valid_outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["case_id"] == id)
            .unwrap()["value"]
            .clone()
    };
    let present = find("override_cleared_present");
    let request: ExactCurrentStateReadRequestBody =
        serde_json::from_value(moderation_request(&present)).unwrap();
    let cleared: ExactCurrentStateReadResponseBody = serde_json::from_value(present).unwrap();
    cleared.validate_for_request(&request, 4).unwrap();
    let never: ExactCurrentStateReadResponseBody =
        serde_json::from_value(find("override_never_written")).unwrap();
    never.validate_for_request(&request, 4).unwrap();
    let ExactCurrentStateReadResponseBody::Present {
        current_state: ExactCurrentState::ActorProfileRealmOverride(row),
        ..
    } = cleared
    else {
        panic!("expected override")
    };
    assert_eq!(serde_json::to_value(&row.value).unwrap(), json!({}));
    row.validate().unwrap();
}

#[test]
fn formal_fixture_round_trips_through_strong_types() {
    let fixture = fixture();
    let request_value = fixture["request"].clone();
    assert!(schema_accepts(
        "#/$defs/exact_current_state_read_request_body",
        &request_value
    ));
    let relation_request: ExactCurrentStateReadRequestBody =
        serde_json::from_value(request_value.clone()).unwrap();
    relation_request.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&relation_request).unwrap(),
        request_value
    );

    for case in fixture["valid_outcomes"].as_array().unwrap() {
        let value = case["value"].clone();
        assert!(schema_accepts(
            "#/$defs/exact_current_state_read_response_body",
            &value
        ));
        let outcome: ExactCurrentStateReadResponseBody =
            serde_json::from_value(value.clone()).unwrap();
        let request = if case["case_id"] == "authorized_relation_never_written" {
            relation_request.clone()
        } else if value["status"] == "never_written" {
            serde_json::from_value(json!({"stream_ref":value["effective_stream_head"]["stream_ref"],"selector":value["selector"]})).unwrap()
        } else if value["status"] == "member_cleanup_basis" {
            serde_json::from_value(json!({"stream_ref":{"kind":"realm","realm_id":value["realm_id"]},"selector":value["selector"]})).unwrap()
        } else {
            serde_json::from_value(moderation_request(&value)).unwrap()
        };
        outcome.validate_for_request(&request, 4).unwrap();
        assert_eq!(serde_json::to_value(outcome).unwrap(), value);
    }
}

#[test]
fn moderation_never_written_is_rejected_by_schema_and_sdk() {
    let fixture = fixture();
    let case = &fixture["schema_validation_cases"][0];
    assert_eq!(case["expect_valid"], false);
    let value = case["instance"].clone();
    assert!(!schema_accepts(
        "#/$defs/exact_current_state_read_response_body",
        &value
    ));
    assert!(serde_json::from_value::<ExactCurrentStateReadResponseBody>(value).is_err());
}

#[test]
fn extra_source_stream_is_rejected_by_schema_and_sdk() {
    let fixture = fixture();
    let mut value = moderation_outcome(&fixture);
    value["current_state"]["source_stream_ref"] = json!({
        "kind": "realm",
        "realm_id": "ak:realm:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9"
    });
    assert!(!schema_accepts(
        "#/$defs/exact_current_state_read_response_body",
        &value
    ));
    assert!(serde_json::from_value::<ExactCurrentStateReadResponseBody>(value).is_err());
}

#[test]
fn stale_or_mismatched_same_cut_response_fails_closed() {
    let fixture = fixture();
    let value = moderation_outcome(&fixture);
    let request: ExactCurrentStateReadRequestBody =
        serde_json::from_value(moderation_request(&value)).unwrap();

    let outcome: ExactCurrentStateReadResponseBody = serde_json::from_value(value.clone()).unwrap();
    assert!(outcome.validate_for_request(&request, 5).is_err());

    let mut wrong_selector = value.clone();
    wrong_selector["current_state"]["selector"]["target_ref"] =
        json!("ak:message:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9");
    let outcome: ExactCurrentStateReadResponseBody =
        serde_json::from_value(wrong_selector).unwrap();
    assert!(outcome.validate_for_request(&request, 4).is_err());

    let mut future_revision = value.clone();
    future_revision["current_state"]["revision"]["stream_position"] = json!(13);
    let outcome: ExactCurrentStateReadResponseBody =
        serde_json::from_value(future_revision).unwrap();
    assert!(outcome.validate_for_request(&request, 4).is_err());

    let mut wrong_head_commit = value;
    wrong_head_commit["effective_stream_head"]["commit_id"] =
        json!("ak:stream_commit:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD");
    let outcome: ExactCurrentStateReadResponseBody =
        serde_json::from_value(wrong_head_commit).unwrap();
    assert!(outcome.validate_for_request(&request, 4).is_err());
}

#[test]
fn target_and_event_dot_are_validated_without_raw_json_carriers() {
    let fixture = fixture();
    let value = moderation_outcome(&fixture);

    let mut bad_target = moderation_request(&value);
    bad_target["selector"]["target_ref"] = json!("not-an-object-ref");
    assert!(serde_json::from_value::<ExactCurrentStateReadRequestBody>(bad_target).is_err());

    let mut bare_event = value.clone();
    bare_event["current_state"]["value"]["active_decisions"][0]["decision_event_id"] =
        json!("invalid");
    assert!(serde_json::from_value::<ExactCurrentStateReadResponseBody>(bare_event).is_err());

    let mut leading_zero = value;
    leading_zero["current_state"]["value"]["active_decisions"][0]["decision_event_id"] =
        json!("ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD:00");
    assert!(serde_json::from_value::<ExactCurrentStateReadResponseBody>(leading_zero).is_err());
}

#[test]
fn recovery_policy_projection_preserves_extensions_and_required_null_predecessor() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/key-backup-fixture.json").unwrap();
    let mut body = fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "recovery_policy_trusted_recovery_service_valid")
        .unwrap()["instance"]
        .clone();
    let fields = body.as_object_mut().unwrap();
    assert_eq!(
        fields.remove("schema").unwrap(),
        "ak.schema.recovery_policy.v1"
    );
    let id = fields.remove("policy_id").unwrap();
    fields.insert("x_note".into(), json!({"fixture":true}));
    let mut current = policy_outcome()["current_state"].clone();
    current["selector"]["policy_id"] = id;
    current["value"] = body;
    let restored: CurrentPolicy = serde_json::from_value(current.clone()).unwrap();
    assert_eq!(restored.value.policy_id(), &restored.selector.policy_id);
    assert_eq!(serde_json::to_value(restored).unwrap(), current);
    current["value"]
        .as_object_mut()
        .unwrap()
        .remove("supersedes_id");
    assert!(serde_json::from_value::<CurrentPolicy>(current).is_err());
}

#[test]
fn active_set_reserves_emergency_capacity_and_resolves_exact_candidates() {
    use arkret_models_applet::exact_current_state::{
        ModerationAssertionValue, ModerationStateValue,
    };
    use arkret_wire::{EventId, StreamCommitId};
    let fixture = fixture();
    let row = moderation_outcome(&fixture);
    let target = &row["current_state"]["selector"]["target_ref"];
    let id = |n: u32| {
        EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            arkret_canonical::sha256_bytes(&n.to_be_bytes()),
        )
    };
    let at = arkret_canonical::Timestamp::now();
    let issuer = "ak:did_core:web:moderator.example";
    let digest = |n: u32| format!("sha256:{n:064x}");
    let decision = |verb: &str, n| {
        serde_json::from_value::<ModerationAssertionValue>(json!({
        "target_ref":target,"issuer_id":issuer,"decision":verb,"request_canonical_digest":digest(n),"reason":"audit only"
    })).unwrap()
    };
    let mut state = ModerationStateValue::default();
    let limit = fixture["projection_vectors"][3]["pending_count"]
        .as_u64()
        .unwrap() as u32;
    for n in 0..limit {
        state = state
            .apply(&id(n), &decision("require_review", n % 2), at)
            .unwrap();
    }
    assert!(
        state
            .clone()
            .apply(&id(513), &decision("quarantine", 0), at)
            .is_err()
    );
    state = state
        .apply(&id(514), &decision("hard_deny", 0), at)
        .unwrap();
    assert!(
        state
            .clone()
            .apply(&id(515), &decision("hard_deny", 1), at)
            .is_err()
    );
    let pending: Vec<_> = state
        .active_decisions
        .iter()
        .filter(|r| {
            r.decision == "require_review" && r.request_canonical_digest.as_str() == digest(0)
        })
        .map(|r| r.decision_event_id.clone())
        .collect();
    let resolution=serde_json::from_value(json!({"target_ref":target,"issuer_id":issuer,"request_canonical_digest":digest(0),
        "expected_commit_id":StreamCommitId::from_digest([1;32]),"decision_event_ids":pending,"resolution":"quarantine"})).unwrap();
    state = state.apply(&id(516), &resolution, at).unwrap();
    assert_eq!(state.active_decisions.len(), 130);
    let lift=serde_json::from_value(json!({"target_ref":target,"decision_event_id":id(516),"expected_commit_id":StreamCommitId::from_digest([2;32])})).unwrap();
    state = state.apply(&id(517), &lift, at).unwrap();
    assert_eq!(state.active_decision_at(&id(514), at), Some("hard_deny"));
    assert_eq!(state.active_decisions.len(), 129);
    assert!(
        !serde_json::to_string(&state)
            .unwrap()
            .contains("audit only")
    );
    state.active_decisions[0].expires_at = Some(at);
    let bytes = serde_json::to_vec(&state).unwrap();
    assert_eq!(
        state.active_decision_at(&state.active_decisions[0].decision_event_id, at),
        None
    );
    assert_eq!(bytes, serde_json::to_vec(&state).unwrap());
}

#[test]
fn full_length_issuers_keep_resolution_and_lift_capacity() {
    use arkret_models_applet::exact_current_state::{
        ModerationAssertionValue, ModerationStateValue,
    };
    use arkret_wire::{CurrentRevision, EventId, StreamCommitId};
    let bounds = &fixture()["projection_vectors"][3];
    let count = bounds["pending_count"].as_u64().unwrap() as u32;
    let total = count + bounds["emergency_count"].as_u64().unwrap() as u32;
    let target = format!("did:web:{}", "a".repeat(504));
    let at = arkret_canonical::Timestamp::from_utc_calendar(2026, 12, 24, 0, 0, 0).unwrap();
    let revision = CurrentRevision {
        commit_id: StreamCommitId::from_digest([42; 32]),
        stream_position: 9007199254740991,
    };
    let id = |n: u32| {
        EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            arkret_canonical::sha256_bytes(&n.to_be_bytes()),
        )
    };
    let issuer = |n: u32| format!("ak:did_core:webvh:{n:0494}");
    assert_eq!(issuer(0).len(), 512);
    let decision = |n: u32| {
        serde_json::from_value::<ModerationAssertionValue>(json!({
        "target_ref":target,"issuer_id":issuer(n),"request_canonical_digest":format!("sha256:{n:064x}"),
        "decision":if n<count {"require_review"} else {"hard_deny"},
        "action":"deny_restricted_join","reason_code":"a".repeat(64),"expires_at":"2030-01-01T00:00:00.000Z"
    })).unwrap()
    };
    let mut state = ModerationStateValue::default();
    for n in 0..total {
        state = state.apply(&id(n), &decision(n), at).unwrap();
        if n + 1 == count {
            assert!(state.row_bytes(&target, &revision).unwrap().1 <= 262_144);
            assert!(
                state
                    .clone()
                    .apply_at_commit(&id(total), &decision(0), at, &revision)
                    .is_err()
            );
        }
    }
    assert!(
        state
            .clone()
            .apply_at_commit(&id(total), &decision(total), at, &revision)
            .is_err()
    );
    let pending = state
        .active_decisions
        .iter_mut()
        .find(|d| d.decision_event_id == id(0))
        .unwrap();
    pending.issuer_id = "ak:did_core:web:a".parse().unwrap();
    pending.action = None;
    pending.reason_code = None;
    pending.expires_at = None;
    let (before, reserved) = state.row_bytes(&target, &revision).unwrap();
    assert!(reserved <= 1_032_192 && reserved > before);
    let resolve=serde_json::from_value(json!({
        "target_ref":target,"issuer_id":issuer(total),"request_canonical_digest":format!("sha256:{:064x}",0),
        "expected_commit_id":revision.commit_id,"decision_event_ids":[id(0)],"resolution":"hard_deny",
        "action":"deny_restricted_join","reason_code":"a".repeat(64),"expires_at":"2030-01-01T00:00:00.000Z"
    })).unwrap();
    let state = state
        .apply_at_commit(&id(total), &resolve, at, &revision)
        .unwrap();
    let (after, effective) = state.row_bytes(&target, &revision).unwrap();
    assert!(after > before && effective <= reserved);
    let lift=serde_json::from_value(json!({"target_ref":target,"decision_event_id":id(total),"expected_commit_id":revision.commit_id})).unwrap();
    let next = state
        .apply_at_commit(&id(total + 1), &lift, at, &revision)
        .unwrap();
    assert_eq!(next.active_decisions.len(), 1023);
}
