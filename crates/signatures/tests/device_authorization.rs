#![cfg(feature = "collaboration")]

use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
use arkret_signatures::{
    verify_device_authorize_possession, verify_realm_device_authorize_possession,
};
use arkret_wire::{AccountId, ActorId, DidCoreId, RealmActorId};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};

#[test]
fn device_possession_canonical_milliseconds_verify_after_wire_roundtrip() {
    let account = AccountId::new(
        DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        DidCoreId::new("ak:did_core:web:home.example").unwrap(),
    );
    let scopes =
        arkret_schema_conformance::spec_json_artifact("fixtures/applet-device-scope-fixture.json")
            .unwrap();
    let realm = serde_json::from_value(scopes["cases"][0]["scope"]["realm_id"].clone()).unwrap();
    let actor = ActorId::realm(RealmActorId::new(realm, account.principal_id.clone()).unwrap());
    for branch in [
        "registration_anchor",
        "pcr_recovery",
        "realm_managed_delegation",
    ] {
        for expiry in ["2026-12-17T00:00:00.000Z", "2026-12-17T00:00:00.123Z"] {
            let mut value =
                arkret_schema_conformance::registration_authorization_example().unwrap();
            let mut account = account.clone();
            let mut key = SigningKey::from_bytes(&[2; 32]);
            value["authorization_binding_kind"] = json!(branch);
            let managed = branch == "realm_managed_delegation";
            if managed {
                value
                    .as_object_mut()
                    .unwrap()
                    .remove("account_generation_cert");
                value["applet_id"] = json!("ak:applet:01964137-0000-7000-8000-000000000002");
                value["scopes"] = json!([scopes["cases"][0]["scopes"][0]]);
                value["expected_control_commit_id"] =
                    json!(arkret_wire::StreamCommitId::from_digest([42; 32]));
                value["expected_device_commit_id"] = Value::Null;
            } else if branch == "pcr_recovery" {
                let vectors = arkret_schema_conformance::spec_json_artifact(
                    "fixtures/security-transaction-resilience-fixture.json",
                )
                .unwrap();
                let case = vectors["schema_validation_cases"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|case| case["name"] == "single_submit_recovery_receipt")
                    .unwrap();
                value = case["instance"]["recovery_unit"]["events"][1]["event"]["payload"].clone();
                account =
                    serde_json::from_value(value["account_generation_cert"]["account_id"].clone())
                        .unwrap();
                key = SigningKey::from_bytes(&std::array::from_fn(|i| (i + 1) as u8));
            }
            value["not_before"] = json!("2026-12-16T00:00:00.000Z");
            value["expires_at"] = json!(expiry);
            let mut payload: DeviceAuthorizePayload = serde_json::from_value(value).unwrap();
            if expiry.ends_with(".123Z") {
                payload.expires_at = Some(Some("2026-12-17T00:00:00.123456789Z".parse().unwrap()));
            }
            let input = if managed {
                payload
                    .realm_device_possession_signature_input(&actor)
                    .unwrap()
            } else {
                payload.device_possession_signature_input(&account).unwrap()
            };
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
            if managed {
                verify_realm_device_authorize_possession(&received, &actor).unwrap();
            } else {
                verify_device_authorize_possession(&received, &account).unwrap();
            }
            received.expires_at = Some(Some(
                received.expires_at.flatten().unwrap() + jiff::SignedDuration::from_millis(1),
            ));
            if managed {
                assert!(verify_realm_device_authorize_possession(&received, &actor).is_err());
            } else {
                assert!(verify_device_authorize_possession(&received, &account).is_err());
            }
        }
    }
}
