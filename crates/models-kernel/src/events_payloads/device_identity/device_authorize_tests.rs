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

    let account_id = AccountId::new(
        DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        DidCoreId::new("ak:did_core:web:home.example").unwrap(),
    );
    let transcript = payload
        .device_possession_signature_input(&account_id)
        .unwrap();
    let (_, body) =
        transcript.split_at(transcript.iter().position(|byte| *byte == b'\n').unwrap() + 1);
    let body: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body["authorized_device_generation"], json!(1));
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
fn possession_transcripts_bind_canonical_milliseconds_after_wire_roundtrip() {
    let account = AccountId::new(
        DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        DidCoreId::new("ak:did_core:web:home.example").unwrap(),
    );
    for managed in [false, true] {
        for expiry in ["2026-12-17T00:00:00.000Z", "2026-12-17T00:00:00.123Z"] {
            let mut value = registration_payload_value();
            value["expires_at"] = json!(expiry);
            let scopes = arkret_schema_conformance::spec_json_artifact(
                "fixtures/applet-device-scope-fixture.json",
            )
            .unwrap();
            let realm: arkret_wire::RealmId =
                serde_json::from_value(scopes["cases"][0]["scope"]["realm_id"].clone()).unwrap();
            let actor = arkret_wire::ActorId::realm(
                arkret_wire::RealmActorId::new(realm, account.principal_id.clone()).unwrap(),
            );
            if managed {
                value
                    .as_object_mut()
                    .unwrap()
                    .remove("account_generation_certificate");
                value["authorization_binding_kind"] = json!("realm_managed_delegation");
                value["applet_id"] = json!("ak:applet:01964137-0000-7000-8000-000000000002");
                value["scopes"] = json!([scopes["cases"][0]["scopes"][0]]);
                value["expected_control_commit_id"] =
                    json!(arkret_wire::StreamCommitId::from_digest([42; 32]));
                value["expected_device_commit_id"] = Value::Null;
            }
            let mut payload: DeviceAuthorizePayload = serde_json::from_value(value).unwrap();
            // Typed producers may start with a finer instant. Both the
            // payload and its proof must freeze the same millisecond.
            if expiry.ends_with(".123Z") {
                payload.expires_at = Some("2026-12-17T00:00:00.123456789Z".parse().unwrap());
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
            let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
            let mut registry =
                arkret_schema_conformance::schema_registry_from_spec_artifacts(&artifacts).unwrap();
            let fragment = if managed {
                "device_authorize_realm_actor_possession_transcript"
            } else {
                "device_authorize_possession_transcript"
            };
            let schema: Value = serde_json::from_slice(
                &std::fs::read(artifacts.join("schemas/event-payload.schema.json")).unwrap(),
            )
            .unwrap();
            registry
                .register_fragment(
                    "test:device-possession-canonical-time",
                    schema,
                    format!("#/$defs/{fragment}"),
                )
                .unwrap();
            registry
                .validate_value("test:device-possession-canonical-time", &body)
                .unwrap();
            let wire = serde_json::to_value(&payload).unwrap();
            assert_eq!(wire["expires_at"], expiry);
            let mut received: DeviceAuthorizePayload = serde_json::from_value(wire).unwrap();
            if managed {
                assert_eq!(
                    received
                        .realm_device_possession_signature_input(&actor)
                        .unwrap(),
                    input
                );
            } else {
                assert_eq!(
                    received
                        .device_possession_signature_input(&account)
                        .unwrap(),
                    input
                );
            }
            received.expires_at =
                Some(received.expires_at.unwrap() + jiff::SignedDuration::from_millis(1));
            if managed {
                assert_ne!(
                    received
                        .realm_device_possession_signature_input(&actor)
                        .unwrap(),
                    input
                );
            } else {
                assert_ne!(
                    received
                        .device_possession_signature_input(&account)
                        .unwrap(),
                    input
                );
            }
        }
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
fn only_the_accepted_device_target_proof_omits_the_generation_ref() {
    let account_id = AccountId::new(
        DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        DidCoreId::new("ak:did_core:web:home.example").unwrap(),
    );
    let transcript = |generation: u64| {
        let mut value = registration_payload_value();
        let vectors =
            arkret_schema_conformance::spec_json_artifact("fixtures/crypto-signature-fixture.json")
                .unwrap();
        let mut cert =
            vectors["transcript_kats"]["ak.endpoint_auth.endpoint_capability_cert.v1"]["carrier"]
                .clone();
        // The paired target signs prior to issuance. Only compare inputs;
        // do not use the changed certificate as an authorization proof.
        cert["device_generation"] = json!(generation);
        value
            .as_object_mut()
            .unwrap()
            .remove("account_generation_certificate");
        value["device_id"] = cert["endpoint_subject"]["device_id"].clone();
        value["device_public_key_did"] =
            json!("did:key:z6MkvRXNYcE7MMduynWTgeKbDaT1iijDSC8pZqXZc8rHPrf2");
        value["authorized_by"] = cert["issuer_device_id"].clone();
        value["not_before"] = cert["not_before"].clone();
        value["expires_at"] = cert["expires_at"].clone();
        value["endpoint_capability_certificate"] = cert;
        value["authorization_binding_kind"] = json!("accepted_device");
        value["pairing_challenge_transcript_digest"] = json!(format!("sha256:{}", "a".repeat(64)));
        value["pairing_proof_context"] = json!({
            "gate_audience_uri":"https://home.example/",
            "client_nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "issued_at":"2026-12-16T00:00:00.000Z"
        });
        value["authorized_device_generation"] = json!(generation);
        serde_json::from_value::<DeviceAuthorizePayload>(value)
            .unwrap()
            .device_possession_signature_input(&account_id)
            .unwrap()
    };
    assert_eq!(transcript(2), transcript(3));

    let mut recovery = registration_payload_value();
    let object = recovery.as_object_mut().unwrap();
    object.insert(
        "authorization_binding_kind".to_owned(),
        json!("pcr_recovery"),
    );
    object.insert(
        "recovery_session_id".to_owned(),
        json!("ak:recovery_session:01964137-0000-7000-8000-000000000003"),
    );
    let recovery_transcript = |generation: u64| {
        let mut value = recovery.clone();
        value["account_generation_certificate"]["device_generation"] = json!(generation);
        value
            .as_object_mut()
            .unwrap()
            .insert("authorized_device_generation".to_owned(), json!(generation));
        serde_json::from_value::<DeviceAuthorizePayload>(value)
            .unwrap()
            .device_possession_signature_input(&account_id)
            .unwrap()
    };
    assert_ne!(recovery_transcript(2), recovery_transcript(3));
}
