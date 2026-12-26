use serde_json::json;

use super::*;

#[test]
fn registration_intent_and_exact_unregistration_are_closed() {
    let mut register = json!({
        "push_gateway_url": "https://push.example",
        "push_key": "provider-token",
    });
    assert!(serde_json::from_value::<PushRegisterDeviceRequestBody>(register.clone()).is_err());
    register["request_id"] = json!("ak:request:01964137-0000-7000-8000-000000000001");
    assert!(serde_json::from_value::<PushRegisterDeviceRequestBody>(register.clone()).is_err());
    let intent: PushRegisterDeviceIntent = serde_json::from_value(register.clone()).unwrap();
    let digest = intent.registration_intent_digest().unwrap();
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/push-notify-outcome-fixture.json")
            .unwrap();
    let vectors = &fixture["registration_intents"];
    assert_eq!(vectors[0]["body"], register);
    assert_eq!(vectors[0]["registration_intent_digest"], digest.as_str());
    assert_ne!(
        digest.as_str(),
        canonical::canonical_sha256(
            &json!({"body":register,"operation_id":vectors[0]["operation"]})
        )
        .unwrap()
    );
    for key in [
        "device_id",
        "display_name",
        "platform",
        "app_id",
        "visible_notification_opted_in",
    ] {
        let mut bad = register.clone();
        bad[key] = if key == "device_id" {
            json!("ak:device:01904100-0000-7000-8000-000000000001")
        } else if key == "display_name" {
            json!("Alice")
        } else {
            serde_json::Value::Null
        };
        assert!(serde_json::from_value::<PushRegisterDeviceIntent>(bad).is_err());
    }
    let mut tampered = register.clone();
    tampered["push_key"] = json!("other-provider-token");
    assert_ne!(
        digest,
        serde_json::from_value::<PushRegisterDeviceIntent>(tampered)
            .unwrap()
            .registration_intent_digest()
            .unwrap()
    );
    register["visible_notification_opted_in"] = json!(false);
    assert_ne!(
        digest,
        serde_json::from_value::<PushRegisterDeviceIntent>(register)
            .unwrap()
            .registration_intent_digest()
            .unwrap()
    );
    let mut unregister = json!({"push_registration_handle":"registration_0123456789abcdef"});
    assert!(serde_json::from_value::<PushUnregisterDeviceRequestBody>(unregister.clone()).is_err());
    let body: PushUnregisterDeviceIntent = serde_json::from_value(unregister.clone()).unwrap();
    assert_eq!(vectors[1]["body"], unregister);
    let revoke = body.registration_intent_digest().unwrap();
    assert_eq!(vectors[1]["registration_intent_digest"], revoke.as_str());
    assert_ne!(
        revoke.as_str(),
        canonical::canonical_sha256(
            &json!({"body":unregister,"operation_id":vectors[1]["operation"]})
        )
        .unwrap()
    );
    let mut changed = unregister.clone();
    changed["push_registration_handle"] = json!("registration_1123456789abcdef");
    assert_ne!(
        body.registration_intent_digest().unwrap(),
        serde_json::from_value::<PushUnregisterDeviceIntent>(changed)
            .unwrap()
            .registration_intent_digest()
            .unwrap()
    );
    assert_eq!(serde_json::to_value(body).unwrap(), unregister);
    for field in ["device_id", "app_id", "push_key", "request_id"] {
        unregister[field] = json!("unexpected");
        assert!(serde_json::from_value::<PushUnregisterDeviceIntent>(unregister.clone()).is_err());
        unregister.as_object_mut().unwrap().remove(field);
    }
}

#[test]
fn response_requires_a_real_registration_identifier_shape() {
    let valid = json!({"accepted_event_id":EventId::from_digest(canonical::DigestSuite::Sha256,[7;32]),"revision":"1","push_target_id":"ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8","push_registration_handle":"registration-test-00000001"});
    let response: PushRegisterDeviceResponseBody = serde_json::from_value(valid.clone()).unwrap();
    assert_eq!(serde_json::to_value(response).unwrap(), valid);
    let mut missing = valid.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("push_registration_handle");
    assert!(serde_json::from_value::<PushRegisterDeviceResponseBody>(missing).is_err());
    for identifier in [
        json!(null),
        json!("short"),
        json!("push:registration-test-00000001"),
        json!("ak:request:01904100-0000-7000-8000-000000000001"),
    ] {
        let mut changed = valid.clone();
        changed["push_registration_handle"] = identifier;
        assert!(serde_json::from_value::<PushRegisterDeviceResponseBody>(changed).is_err());
    }
    let mut expiry = valid.clone();
    expiry["expires_at"] = json!(null);
    assert!(serde_json::from_value::<PushRegisterDeviceResponseBody>(expiry).is_err());
    let mut extra = valid;
    extra["unexpected"] = json!(true);
    assert!(serde_json::from_value::<PushRegisterDeviceResponseBody>(extra).is_err());
}
