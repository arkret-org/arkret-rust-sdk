#![cfg(feature = "collaboration")]

use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
use arkret_signatures::{
    verify_device_authorize_possession,
};
use arkret_wire::{AccountId, DidCoreId};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};

#[test]
fn device_possession_canonical_milliseconds_verify_after_wire_roundtrip() {
    let account = AccountId::new(
        DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        DidCoreId::new("ak:did_core:web:home.example").unwrap(),
    );
    for branch in [
        "registration_anchor",
        "pcr_recovery",
    ] {
        for expiry in ["2026-12-17T00:00:00.000Z", "2026-12-17T00:00:00.123Z"] {
            let mut value =
                arkret_schema_conformance::registration_authorization_example().unwrap();
            let mut account = account.clone();
            let mut key = SigningKey::from_bytes(&[2; 32]);
            value["authorization_binding_kind"] = json!(branch);
            if branch == "pcr_recovery" {
                let vectors = arkret_schema_conformance::spec_json_artifact(
                    "fixtures/security-transaction-resilience-fixture.json",
                )
                .unwrap();
                let case = vectors["schema_validation_cases"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|case| case["case_id"] == "single_submit_recovery_receipt")
                    .unwrap();
                value = case["instance"]["recovery_unit"]["events"][1]["event"]["payload"].clone();
                account = serde_json::from_value(
                    value["account_generation_certificate"]["account_id"].clone(),
                )
                .unwrap();
                key = SigningKey::from_bytes(&std::array::from_fn(|i| (i + 1) as u8));
            }
            value["not_before"] = json!("2026-12-16T00:00:00.000Z");
            value["expires_at"] = json!(expiry);
            let mut payload: DeviceAuthorizePayload = serde_json::from_value(value).unwrap();
            if expiry.ends_with(".123Z") {
                payload.expires_at = Some("2026-12-17T00:00:00.123456789Z".parse().unwrap());
            }
            let input = payload.device_possession_signature_input(&account).unwrap();
            let body: Value =
                serde_json::from_slice(input.splitn(2, |byte| *byte == b'\n').nth(1).unwrap())
                    .unwrap();
            assert_eq!(body["not_before"], "2026-12-16T00:00:00.000Z");
            assert_eq!(body["expires_at"], expiry);
            payload.device_signature = serde_json::from_value(json!(
                arkret_canonical::base64url_encode(key.sign(&input).to_bytes())
            ))
            .unwrap();
            let wire = serde_json::to_value(payload).unwrap();
            assert_eq!(wire["not_before"], body["not_before"]);
            assert_eq!(wire["expires_at"], body["expires_at"]);
            let mut received: DeviceAuthorizePayload = serde_json::from_value(wire).unwrap();
            {
                verify_device_authorize_possession(&received, &account).unwrap();
            }
            received.expires_at =
                Some(received.expires_at.unwrap() + jiff::SignedDuration::from_millis(1));
            {
                assert!(verify_device_authorize_possession(&received, &account).is_err());
            }
        }
    }
}
