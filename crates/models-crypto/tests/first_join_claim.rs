use arkret_models_crypto::{KeyPackagesClaimResponseBody, MlsFirstJoinClaimRequestBody};
use arkret_schema_conformance::spec_json_artifact;
use serde_json::Value;

#[test]
fn original_signed_first_join_request_and_issued_batch_round_trip() {
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let allocation = &fixture["first_join_allocation"];
    let query: MlsFirstJoinClaimRequestBody = serde_json::from_value(allocation["governor_query"].clone()).unwrap();
    let original = serde_json::to_value(&query).unwrap();
    assert_eq!(original, allocation["governor_query"]);
    query.claim.validate_shape().unwrap();
    let outcome: KeyPackagesClaimResponseBody = serde_json::from_value(allocation["claim_outcome"].clone()).unwrap();
    outcome.validate_shape().unwrap();
    assert_eq!(serde_json::to_value(outcome).unwrap(), allocation["claim_outcome"]);
    let mut changed = original;
    changed["claim"]["first_join_evidence"]["authority_locator_hints"][0]["source"] = Value::String("cache".into());
    let changed: MlsFirstJoinClaimRequestBody = serde_json::from_value(changed).unwrap();
    assert!(changed.claim.validate_shape().is_err());
}

#[test]
fn reservation_distinguishes_a_new_device_signature_on_the_same_event() {
    use arkret_models_crypto::MlsJoinReservation;
    use arkret_wire::Event;

    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let case = &fixture["resigned_member_events"]["cases"][0];
    let mut event = fixture["reserved_member_event"].clone();
    let original = fixture["schema_validation_cases"].as_array().unwrap().iter()
        .find(|v| v["name"] == "rejoin_join_signed_receipt").unwrap();
    let reservation: MlsJoinReservation = serde_json::from_value(
        original["instance"]["commitment"]["reservation"].clone()).unwrap();
    reservation.verify_member_event(&serde_json::from_value(event.clone()).unwrap()).unwrap();
    event["producer_proof"] = case["producer_proof"].clone();
    let resigned: Event = serde_json::from_value(event).unwrap();
    assert_eq!(resigned.event_id, reservation.join_event_ref);
    assert!(reservation.verify_member_event(&resigned).is_err());
    let replacement: MlsJoinReservation = serde_json::from_value(case["new_reservation"].clone()).unwrap();
    replacement.verify_member_event(&resigned).unwrap();
    assert_ne!(replacement.admission_id, reservation.admission_id);
}
