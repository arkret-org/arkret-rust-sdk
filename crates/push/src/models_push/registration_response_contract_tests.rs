use serde_json::json;

use super::*;

#[test]
fn registration_intent_and_exact_unregistration_are_closed() {
    let mut register = json!({
        "device_id": "ak:device:01904100-0000-7000-8000-000000000001",
        "push_gateway_url": "https://push.example",
        "push_key": "provider-token",
    });
    assert!(serde_json::from_value::<PushRegisterDeviceRequestBody>(register.clone()).is_err());
    register["request_id"] = json!("ak:request:01964137-0000-7000-8000-000000000001");
    assert!(serde_json::from_value::<PushRegisterDeviceRequestBody>(register.clone()).is_err());
    let intent: PushRegisterDeviceIntent = serde_json::from_value(register.clone()).unwrap();
    let digest = intent.registration_intent_digest().unwrap();
    assert_eq!(digest.as_str(),canonical::canonical_sha256(&json!({"body":register,"operation_id":"ak.edge.push.device_registration.command.register.v1"})).unwrap());
    register["visible_notification_opted_in"] = json!(false);
    assert_ne!(
        digest,
        serde_json::from_value::<PushRegisterDeviceIntent>(register)
            .unwrap()
            .registration_intent_digest()
            .unwrap()
    );
    let mut unregister = json!({"registration_id":"registration_0123456789abcdef"});
    assert!(serde_json::from_value::<PushUnregisterDeviceRequestBody>(unregister.clone()).is_err());
    let body: PushUnregisterDeviceIntent = serde_json::from_value(unregister.clone()).unwrap();
    assert_eq!(serde_json::to_value(body).unwrap(), unregister);
    for field in ["device_id", "app_id", "push_key", "request_id"] {
        unregister[field] = json!("unexpected");
        assert!(serde_json::from_value::<PushUnregisterDeviceIntent>(unregister.clone()).is_err());
        unregister.as_object_mut().unwrap().remove(field);
    }
}

#[test]
fn response_requires_a_real_registration_identifier_shape() {
    let valid = json!({"accepted_event_id":EventId::from_digest(canonical::DigestSuite::Sha256,[7;32]),"revision":"1","push_target_id":"ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8","registration_id":"registration-test-00000001"});
    let response: PushRegisterDeviceResponseBody = serde_json::from_value(valid.clone()).unwrap();
    assert_eq!(serde_json::to_value(response).unwrap(), valid);
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("registration_id");
    assert!(serde_json::from_value::<PushRegisterDeviceResponseBody>(missing).is_err());
    for identifier in [
        json!(null),
        json!("short"),
        json!("push:registration-test-00000001"),
        json!("ak:request:01904100-0000-7000-8000-000000000001"),
    ] {
        let mut changed = valid.clone();
        changed["registration_id"] = identifier;
        assert!(serde_json::from_value::<PushRegisterDeviceResponseBody>(changed).is_err());
    }
    let mut expiry = valid.clone();
    expiry["expires_at"] = json!(null);
    assert!(serde_json::from_value::<PushRegisterDeviceResponseBody>(expiry).is_err());
    let mut extra = valid;
    extra["unexpected"] = json!(true);
    assert!(serde_json::from_value::<PushRegisterDeviceResponseBody>(extra).is_err());
}
