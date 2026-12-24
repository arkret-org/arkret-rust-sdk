use serde_json::{Value, json};

use super::*;

fn registration_payload_value() -> Value {
    arkret_schema_conformance::registration_authorization_example().unwrap()
}

#[test]
fn authorization_rejects_abbreviated_certificate_members() {
    for name in ["account_generation_cert", "endpoint_capability_cert"] {
        let mut value = registration_payload_value();
        value[name] = value["account_generation_certificate"].clone();
        assert!(serde_json::from_value::<DeviceAuthorizePayload>(value).is_err());
    }
}

#[test]
fn generation_ref_round_trips_and_enters_the_possession_transcript() {
    let payload: DeviceAuthorizePayload =
        serde_json::from_value(registration_payload_value()).unwrap();
    assert_eq!(payload.authorized_device_generation, 1);
    assert_eq!(
        serde_json::to_value(&payload).unwrap(),
        registration_payload_value()
    );

    let account_id = &payload
        .account_generation_certificate
        .as_ref()
        .unwrap()
        .account_id;
    let input = payload
        .device_possession_signature_input(account_id)
        .unwrap();
    let body: Value =
        serde_json::from_slice(input.splitn(2, |b| *b == b'\n').nth(1).unwrap()).unwrap();
    assert_eq!(body["device_generation"], 1);
    assert!(body.get("authority_proof").is_none());
}

#[test]
fn expiry_preserves_absent_null_and_canonical_finite_values() {
    let absent: DeviceAuthorizePayload =
        serde_json::from_value(registration_payload_value()).unwrap();
    assert_eq!(absent.expires_at, None);
    assert!(
        serde_json::to_value(absent)
            .unwrap()
            .get("expires_at")
            .is_none()
    );
    let mut value = registration_payload_value();
    value["expires_at"] = Value::Null;
    assert!(serde_json::from_value::<DeviceAuthorizePayload>(value.clone()).is_err());
    for expiry in ["2026-12-17T00:00:00.000Z", "2026-12-17T00:00:00.123Z"] {
        value["expires_at"] = json!(expiry);
        let finite: DeviceAuthorizePayload = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(finite.expires_at, Some(expiry.parse().unwrap()));
        assert_eq!(serde_json::to_value(finite).unwrap(), value);
    }
}

#[test]
fn authorization_times_reject_noncanonical_wire_spelling() {
    for field in ["not_before", "expires_at"] {
        for invalid in [
            "2026-12-17T00:00:00Z",
            "2026-12-17T00:00:00.1Z",
            "2026-12-17T00:00:00.123456Z",
            "2026-12-17T00:00:00.123456789Z",
            "2026-12-17T00:00:00.123+00:00",
            "2026-12-17T00:00:00.123z",
            "2026-02-30T00:00:00.123Z",
        ] {
            let mut value = registration_payload_value();
            value[field] = json!(invalid);
            assert!(
                serde_json::from_value::<DeviceAuthorizePayload>(value).is_err(),
                "{field}: {invalid}"
            );
        }
    }
}

#[test]
fn registration_rejects_signature_mirrors_including_null() {
    for extra in [Value::Null, json!("c2lnbmF0dXJl")] {
        let mut value = registration_payload_value();
        value["device_signature"] = extra;
        assert!(serde_json::from_value::<DeviceAuthorizePayload>(value).is_err());
    }
}

#[test]
fn generation_ref_is_required_positive_and_registration_is_one() {
    let mut missing = registration_payload_value();
    missing
        .as_object_mut()
        .unwrap()
        .remove("authorized_device_generation");
    assert!(serde_json::from_value::<DeviceAuthorizePayload>(missing).is_err());

    for invalid in [0, 2] {
        let mut payload = registration_payload_value();
        payload
            .as_object_mut()
            .unwrap()
            .insert("authorized_device_generation".to_owned(), json!(invalid));
        assert!(
            serde_json::from_value::<DeviceAuthorizePayload>(payload).is_err(),
            "registration generation {invalid} must fail closed"
        );
    }
}

#[test]
fn registration_rejects_unregistered_applet_authority_fields() {
    for key in [
        "applet_id",
        "expected_control_commit_id",
        "expected_device_commit_id",
    ] {
        let mut payload = registration_payload_value();
        payload[key] = Value::Null;
        assert!(
            serde_json::from_value::<DeviceAuthorizePayload>(payload).is_err(),
            "{key}"
        );
    }
}
