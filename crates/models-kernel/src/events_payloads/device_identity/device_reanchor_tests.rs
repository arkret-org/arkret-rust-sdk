use arkret_schema_conformance::event_payload_validator_catalog;
use serde_json::json;

use super::*;

fn payload_value(authority_kind: &str) -> Value {
    // A DTO shape test. Changing the generation invalidates the KAT
    // signature, so this carrier must not be used as verified evidence.
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/crypto-signature-fixture.json")
            .unwrap();
    let mut certificate =
        fixture["transcript_kats"]["ak.endpoint_auth.generation_anchor_pop.v1"]["carrier"].clone();
    certificate["device_generation"] = json!(8);
    certificate["previous_generation_cert_digest"] = json!(format!("sha256:{}", "c".repeat(64)));
    certificate["previous_policy_digest"] = json!(format!("sha256:{}", "d".repeat(64)));

    let mut value = json!({
        "account_generation_certificate":certificate,
    "recovery_authority_kind": authority_kind,
        "recovery_policy_id": "ak:policy:0198ff00-0000-7000-8000-000000000001",
        "recovery_policy_revision": 3,
        "recovery_session_id": "ak:recovery_session:0198ff00-0000-7000-8000-00000000000c",
        "previous_device_generation": 7,
        "new_device_generation": 8,
        "replacement_authorize_payload_digest": format!("sha256:{}", "a".repeat(64))
    });
    if authority_kind == "did_root" {
        value.as_object_mut().unwrap().insert(
            "did_root_evidence_digest".to_owned(),
            json!(format!("sha256:{}", "b".repeat(64))),
        );
    }
    value
}

#[test]
fn payload_round_trips_and_matches_the_registered_schema() {
    for authority_kind in ["pcr_policy", "did_root"] {
        let value = payload_value(authority_kind);
        event_payload_validator_catalog()
            .unwrap()
            .validate_payload("ak.device.reanchor", &value)
            .unwrap();
        let payload: DeviceReanchorPayload = serde_json::from_value(value.clone()).unwrap();
        payload.validate().unwrap();
        assert_eq!(serde_json::to_value(payload).unwrap(), value);
    }
}

#[test]
fn reanchor_rejects_abbreviated_certificate_member() {
    let mut value = payload_value("pcr_policy");
    let certificate = value
        .as_object_mut()
        .unwrap()
        .remove("account_generation_certificate")
        .unwrap();
    value["account_generation_cert"] = certificate;
    assert!(serde_json::from_value::<DeviceReanchorPayload>(value).is_err());
}

#[test]
fn reanchor_requires_a_matching_generation_certificate() {
    let mut value = payload_value("pcr_policy");
    value["account_generation_certificate"]["device_generation"] = json!(9);
    assert!(serde_json::from_value::<DeviceReanchorPayload>(value.clone()).is_err());
    value
        .as_object_mut()
        .unwrap()
        .remove("account_generation_certificate");
    assert!(serde_json::from_value::<DeviceReanchorPayload>(value).is_err());
}

#[test]
fn payload_requires_exactly_one_monotonic_generation_step() {
    for (previous, next) in [(0, 1), (7, 7), (7, 9), (u64::MAX, u64::MAX)] {
        let mut value = payload_value("pcr_policy");
        value["previous_device_generation"] = json!(previous);
        value["new_device_generation"] = json!(next);
        value["account_generation_certificate"]["device_generation"] = json!(next);
        assert!(serde_json::from_value::<DeviceReanchorPayload>(value).is_err());
    }
}

#[test]
fn did_root_evidence_is_closed_by_the_authority_branch() {
    let mut pcr_with_did_root_evidence = payload_value("pcr_policy");
    pcr_with_did_root_evidence.as_object_mut().unwrap().insert(
        "did_root_evidence_digest".to_owned(),
        json!(format!("sha256:{}", "b".repeat(64))),
    );
    assert!(serde_json::from_value::<DeviceReanchorPayload>(pcr_with_did_root_evidence).is_err());

    let mut did_root_without_evidence = payload_value("did_root");
    did_root_without_evidence
        .as_object_mut()
        .unwrap()
        .remove("did_root_evidence_digest");
    assert!(serde_json::from_value::<DeviceReanchorPayload>(did_root_without_evidence).is_err());
}

#[test]
fn unknown_or_missing_members_are_rejected() {
    for member in [
        "recovery_authority_kind",
        "recovery_policy_id",
        "recovery_policy_revision",
        "recovery_session_id",
        "previous_device_generation",
        "new_device_generation",
        "replacement_authorize_payload_digest",
    ] {
        let mut value = payload_value("pcr_policy");
        value.as_object_mut().unwrap().remove(member);
        assert!(
            serde_json::from_value::<DeviceReanchorPayload>(value).is_err(),
            "{member} must be required"
        );
    }

    let mut value = payload_value("pcr_policy");
    value["stream_commit_id"] = json!(format!("sha256:{}", "c".repeat(64)));
    assert!(serde_json::from_value::<DeviceReanchorPayload>(value).is_err());
}
