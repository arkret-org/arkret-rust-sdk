use serde_json::json;

use super::*;

const DEVICE: &str = "ak:device:01964137-0000-7000-8000-000000000001";
const OTHER_DEVICE: &str = "ak:device:01964137-0000-7000-8000-000000000002";

fn payload_value() -> Value {
    json!({
        "device_id": DEVICE,
        "revoked_by": "ak:did_core:webvh:z6mkcontroller",
        "revoked_at": "2026-09-16T00:00:00.000Z",
        "reason": "device_lost",
        "proof": "ak.proof.detached"
    })
}

#[test]
fn payload_round_trips_in_schema_property_order() {
    let payload: DeviceRevokePayload = serde_json::from_value(payload_value()).unwrap();
    assert_eq!(payload.device_id.as_str(), DEVICE);
    assert_eq!(payload.reason.as_str(), "device_lost");
    payload.validate().unwrap();
    assert_eq!(serde_json::to_value(&payload).unwrap(), payload_value());
}

#[test]
fn proof_is_the_only_optional_member() {
    for member in ["device_id", "revoked_by", "revoked_at", "reason"] {
        let mut missing = payload_value();
        missing.as_object_mut().unwrap().remove(member);
        assert!(
            serde_json::from_value::<DeviceRevokePayload>(missing).is_err(),
            "{member} must be required"
        );
    }
    let mut without_proof = payload_value();
    without_proof.as_object_mut().unwrap().remove("proof");
    let payload: DeviceRevokePayload = serde_json::from_value(without_proof.clone()).unwrap();
    assert!(payload.proof.is_none());
    assert_eq!(serde_json::to_value(&payload).unwrap(), without_proof);
}

#[test]
fn the_payload_never_mirrors_a_principal_id() {
    let mut mirrored = payload_value();
    mirrored.as_object_mut().unwrap().insert(
        "principal_id".to_owned(),
        json!("ak:did_core:webvh:z6mksubject"),
    );
    assert!(serde_json::from_value::<DeviceRevokePayload>(mirrored).is_err());
}

#[test]
fn no_checkpoint_or_generation_member_is_accepted() {
    for member in ["generation", "checkpoint", "revocation_pending"] {
        let mut extended = payload_value();
        extended
            .as_object_mut()
            .unwrap()
            .insert(member.to_owned(), json!(1));
        assert!(
            serde_json::from_value::<DeviceRevokePayload>(extended).is_err(),
            "{member} is reducer-derived and must not be producer-supplied"
        );
    }
}

#[test]
fn reason_follows_the_registered_pattern() {
    for accepted in ["a", "device_lost", "k9_rotated", &"a".repeat(64)] {
        DeviceRevocationReason::new(accepted).unwrap();
    }
    for refused in [
        "",
        "Device_lost",
        "9lost",
        "device-lost",
        "device lost",
        "device.lost",
        &"a".repeat(65),
    ] {
        assert!(
            DeviceRevocationReason::new(refused).is_err(),
            "{refused:?} must be refused"
        );
    }
    let mut invalid = payload_value();
    invalid
        .as_object_mut()
        .unwrap()
        .insert("reason".to_owned(), json!("Device Lost"));
    assert!(serde_json::from_value::<DeviceRevokePayload>(invalid).is_err());
}

#[test]
fn a_device_cannot_be_its_own_revoking_authority() {
    let mut self_revoking = payload_value();
    self_revoking
        .as_object_mut()
        .unwrap()
        .insert("revoked_by".to_owned(), json!(DEVICE));
    let payload: DeviceRevokePayload = serde_json::from_value(self_revoking).unwrap();
    assert!(payload.validate().is_err());

    let mut peer_revoking = payload_value();
    peer_revoking
        .as_object_mut()
        .unwrap()
        .insert("revoked_by".to_owned(), json!(OTHER_DEVICE));
    let payload: DeviceRevokePayload = serde_json::from_value(peer_revoking).unwrap();
    payload.validate().unwrap();
}

#[test]
fn revoked_at_must_be_a_canonical_timestamp() {
    let mut loose = payload_value();
    loose
        .as_object_mut()
        .unwrap()
        .insert("revoked_at".to_owned(), json!("2026-09-16T00:00:00Z"));
    assert!(serde_json::from_value::<DeviceRevokePayload>(loose).is_err());
}
