//! Exact current revisions and branch-specific consent freshness bounds.

use arkret_canonical::{Timestamp, format_timestamp_canonical};
use arkret_models_collaboration::call_invitation::{
    ConsentCurrentReadRequestBody, ConsentCurrentReadResponseBody,
    HumanSelfConsentCurrentReadResponseBody,
};
use arkret_schema_conformance::spec_json_artifact;
use jiff::SignedDuration;
use serde_json::{Value, json};

fn fixtures() -> (ConsentCurrentReadRequestBody, Value, Timestamp) {
    let rows = spec_json_artifact("fixtures/protocol-simplification-fixture.json").unwrap();
    let empty = rows["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "empty_current_keeps_revision")
        .unwrap();
    let kats = spec_json_artifact("fixtures/crypto-signature-fixture.json").unwrap();
    let signed = kats["domain_separation_kats"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["domain"] == "ak.consent.current_read.v1")
        .unwrap();
    let peer = &empty["instance"]["selector"]["peer_actor_id"];
    let holder = &peer["account_id"];
    let request: ConsentCurrentReadRequestBody = serde_json::from_value(json!({
        "holder_account_id": holder,
        "peer": {"kind": "actor", "actor_id": peer},
        "audience_actor_id": {"kind": "service", "service_id": holder["station_id"]},
        "nonce": arkret_canonical::base64url_encode([8; 16])
    }))
    .unwrap();
    let mut value = signed["signed_object"].clone();
    value["request_digest"] = json!(request.digest().unwrap());
    value["current"] = json!({"state": "present", "current_state": empty["instance"]});
    value["effective_stream_head"]["stream_position"] = json!(13);
    let now = serde_json::from_value(value["evaluated_at"].clone()).unwrap();
    (request, value, now)
}

fn without_proof(mut value: Value) -> Value {
    value.as_object_mut().unwrap().remove("proof");
    value
        .as_object_mut()
        .unwrap()
        .remove("governance_generation");
    value
}

fn assert_cut(
    request: &ConsentCurrentReadRequestBody,
    value: Value,
    now: Timestamp,
    valid: bool,
    label: &str,
) {
    // This checks model preconditions only, not the independently anchored authority or signature.
    let signed: ConsentCurrentReadResponseBody = serde_json::from_value(value.clone()).unwrap();
    let human: HumanSelfConsentCurrentReadResponseBody =
        serde_json::from_value(without_proof(value)).unwrap();
    assert_eq!(
        signed.validate_for_request(request, 0, now).is_ok(),
        valid,
        "signed: {label}"
    );
    assert_eq!(
        human.validate_for_request(request, now).is_ok(),
        valid,
        "Human self: {label}"
    );
}

#[test]
fn consent_current_revision_must_name_a_positive_position_in_the_bound_realm_cut() {
    let (request, original, now) = fixtures();
    assert_cut(
        &request,
        original.clone(),
        now,
        true,
        "older positive revision with empty present permissions",
    );

    let mut same_head = original.clone();
    same_head["current"]["current_state"]["revision"] = json!({
        "stream_position": same_head["effective_stream_head"]["stream_position"],
        "commit_id": same_head["effective_stream_head"]["commit_id"],
    });
    assert_cut(&request, same_head, now, true, "identical latest Commit");

    for (position, label) in [
        (0, "genesis"),
        (13, "same position with different Commit"),
        (14, "ahead"),
    ] {
        let mut invalid = original.clone();
        invalid["current"]["current_state"]["revision"]["stream_position"] = json!(position);
        assert_cut(&request, invalid, now, false, label);
    }

    let mut wrong_stream = original.clone();
    wrong_stream["effective_stream_head"]["stream_ref"]["kind"] = json!("realm_control");
    assert_cut(&request, wrong_stream, now, false, "wrong stream kind");

    let mut never_written = original.clone();
    never_written["current"] = json!({"state": "never_written"});
    never_written["effective_stream_head"]["stream_position"] = json!(0);
    assert_cut(
        &request,
        never_written,
        now,
        true,
        "never written at genesis",
    );

    let mut old_row = original;
    old_row["current"]["current_state"]["source_stream_ref"] =
        old_row["effective_stream_head"]["stream_ref"].clone();
    assert!(serde_json::from_value::<ConsentCurrentReadResponseBody>(old_row.clone()).is_err());
    assert!(
        serde_json::from_value::<HumanSelfConsentCurrentReadResponseBody>(without_proof(old_row))
            .is_err()
    );
}

#[test]
fn consent_current_time_window_obeys_clock_tolerance_and_exclusive_expiry() {
    let (request, original, now) = fixtures();
    let mut signed_window = original.clone();
    signed_window["expires_at"] = json!(format_timestamp_canonical(
        now + SignedDuration::from_secs(60)
    ));
    let signed: ConsentCurrentReadResponseBody =
        serde_json::from_value(signed_window.clone()).unwrap();
    let human: HumanSelfConsentCurrentReadResponseBody =
        serde_json::from_value(without_proof(signed_window)).unwrap();
    assert!(signed.validate_for_request(&request, 0, now).is_ok());
    assert!(human.validate_for_request(&request, now).is_err());
    for (evaluated_delta_ms, expires_delta_ms, valid, label) in [
        (0, 30_000, true, "starts now with full window"),
        (-1, 29_999, true, "already started and still valid"),
        (30_000, 60_000, true, "maximum permitted verifier skew"),
        (30_001, 60_001, false, "beyond verifier skew"),
        (-1, 0, false, "expires exactly now"),
        (0, 0, false, "zero window"),
        (0, 60_001, false, "overlong window"),
    ] {
        let mut value = original.clone();
        value["evaluated_at"] = json!(format_timestamp_canonical(
            now + SignedDuration::from_millis(evaluated_delta_ms)
        ));
        value["expires_at"] = json!(format_timestamp_canonical(
            now + SignedDuration::from_millis(expires_delta_ms)
        ));
        assert_cut(&request, value, now, valid, label);
    }
}
