use arkret_models_applet::{AppletEventTransactionRequestBody, AppletTransactionRequestBody};
use serde_json::{Value, json};

fn signal_example() -> Value {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let document = std::fs::read_to_string(
        artifacts
            .parent()
            .unwrap()
            .join("zh/extensions/applet-integration.md"),
    )
    .unwrap()
    .replace("\r\n", "\n");
    let marker = "```json schema=schemas/applet-edge-operations.schema.json#/$defs/applet_event_transaction_request_body\n";
    let body = document
        .split_once(marker)
        .unwrap()
        .1
        .split_once("```")
        .unwrap()
        .0;
    serde_json::from_str(body).unwrap()
}

#[test]
fn normative_signal_only_example_selects_its_owning_realm_without_events() {
    let body: AppletEventTransactionRequestBody = serde_json::from_value(signal_example()).unwrap();
    body.validate().unwrap();
    assert!(body.events.is_empty());
    assert_eq!(
        body.owning_realm().unwrap(),
        body.signals[0].scope_ref.require_realm_id().unwrap()
    );
    assert!(
        serde_json::to_value(body)
            .unwrap()
            .get("committed_events")
            .is_none()
    );
}

#[test]
fn retired_delivery_member_and_empty_present_batches_fail_closed() {
    for (field, value) in [
        ("committed_events", json!([])),
        ("events", json!([])),
        ("signals", json!([])),
        ("signals", Value::Null),
    ] {
        let mut body = signal_example();
        body[field] = value;
        assert!(
            serde_json::from_value::<AppletTransactionRequestBody>(body).is_err(),
            "{field}"
        );
    }
    let mut empty = signal_example();
    empty.as_object_mut().unwrap().remove("signals");
    let parsed: AppletEventTransactionRequestBody = serde_json::from_value(empty).unwrap();
    assert!(parsed.validate().is_err());
}

#[test]
fn a_batch_cannot_borrow_another_signal_realm_or_scope() {
    let mut body: AppletEventTransactionRequestBody =
        serde_json::from_value(signal_example()).unwrap();
    let mut other = body.signals[0].clone();
    let alternate_realm = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [72; 32],
    ));
    other.scope_ref = arkret_wire::ScopeRef::realm(alternate_realm);
    body.signals.push(other);
    assert!(body.validate().is_err());
    body.signals.pop();
    body.signals[0].scope_ref = arkret_wire::ScopeRef::RealmGenesis;
    assert!(body.validate().is_err());
}

#[test]
fn mixed_producer_event_and_signal_share_the_explicit_authentication_realm() {
    let mut body: AppletEventTransactionRequestBody =
        serde_json::from_value(signal_example()).unwrap();
    let signal = &body.signals[0];
    let account = signal.sender_actor_id.as_account_id().unwrap();
    let event = arkret_wire::test_support::raw_event(
        "ak.message.create",
        signal.scope_ref.clone(),
        account.principal_id.clone(),
        account.station_id.clone(),
        json!({"content":{"kind":"ak.content.text","body":"hello"}}),
    )
    .unwrap();
    body.events.push(event);
    body.validate().unwrap();
    body.events[0].scope_ref = arkret_wire::ScopeRef::realm(arkret_wire::RealmId::from_event_id(
        &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [72; 32]),
    ));
    assert!(body.validate().is_err());
}

#[test]
fn revoke_receipt_cannot_hide_pending_effects_or_borrow_another_applet_fence() {
    use arkret_models_applet::{AppletRevokeRequestBody, AppletRevokeResponseBody};
    let applet = "ak:applet:01904100-0000-7000-8000-aaaaaaaaaaaa";
    let request: AppletRevokeRequestBody = serde_json::from_value(json!({
        "revoke_plan_digest": format!("sha256:{}", "1".repeat(64)),
        "service_id": "ak:did_core:web:applet.example",
        "effective_scope": signal_example()["signals"][0]["scope_ref"],
        "reason_code": "policy_revoked", "revoke_mode": "revoke_runtime_only",
        "capability_revoke_events": [], "membership_state_events": []
    }))
    .unwrap();
    let fence = json!({
        "registration_event_id": "ak:event:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV",
        "fence_scope": "runtime"
    });
    let complete = json!({
        "revoke_plan_digest": request.revoke_plan_digest,
        "effective_stream_head":{"stream_ref":arkret_wire::StreamRef::from_scope(&request.effective_scope,None).unwrap(),"stream_position":42,"commit_id":arkret_wire::StreamCommitId::from_digest([7;32])},
        "capability_revoke_commit_refs":[],"membership_state_commit_refs":[],"applied_fence_refs":[fence],"revoked_widget_token_ids":[]
    });
    let parsed: AppletRevokeResponseBody = serde_json::from_value(complete.clone()).unwrap();
    parsed
        .validate_for_applet(&applet.parse().unwrap(), &request)
        .unwrap();
    for mutation in [
        "pending",
        "wrong_applet",
        "wrong_digest",
        "duplicate_local",
        "surplus_ref",
        "widget_token_in_runtime_only",
    ] {
        let mut changed = complete.clone();
        match mutation {
            "pending" => {
                changed["status"] = json!("pending");
                assert!(serde_json::from_value::<AppletRevokeResponseBody>(changed).is_err());
                continue;
            }
            "wrong_applet" => {
                changed["applied_fence_refs"][0] =
                    json!("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb");
            }
            "wrong_digest" => {
                changed["revoke_plan_digest"] = json!(format!("sha256:{}", "2".repeat(64)))
            }
            "duplicate_local" => {
                changed["applied_fence_refs"] = json!([fence, fence]);
            }
            "surplus_ref" => {
                changed["revoked_widget_token_ids"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("ak:widget:unrelated"));
            }
            _ => {
                changed["revoked_widget_token_ids"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(
                        "ak:widget_token:01904100-0000-7000-8000-000000000001"
                    ));
            }
        }
        if matches!(mutation, "wrong_applet" | "surplus_ref") {
            assert!(serde_json::from_value::<AppletRevokeResponseBody>(changed).is_err());
            continue;
        }
        let parsed: AppletRevokeResponseBody = serde_json::from_value(changed).unwrap();
        assert!(
            parsed
                .validate_for_applet(&applet.parse().unwrap(), &request)
                .is_err(),
            "{mutation}"
        );
    }
}
