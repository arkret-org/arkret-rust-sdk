use arkret_models_crypto::KeyPackagesUploadRequestBody;
use serde_json::{Value, json};

fn fixture() -> Value {
    arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap()
}

fn upload_case<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == name)
        .unwrap()
}

fn upload(name: &str) -> Value {
    upload_case(&fixture(), name)["unsigned_request"].clone()
}

#[test]
fn uploads_match_the_formal_closed_requests_and_reject_retired_batch_proofs() {
    for name in ["upload_batch_required_fields", "upload_batch_agent_runtime"] {
        let mut original = upload(name);
        let request: KeyPackagesUploadRequestBody =
            serde_json::from_value(original.clone()).unwrap();
        assert_eq!(serde_json::to_value(request).unwrap(), original);
        original["endpoint_signature"] =
            json!({"verification_method":"did:web:station.example#station","signature":"AQID"});
        assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(original).is_err());
    }
}

#[test]
fn upload_rejects_algorithm_and_principal_mirrors() {
    let mut wire = upload("upload_batch_required_fields");
    wire["endpoint_signature"]["signature_algorithm"] = json!("Ed25519");
    assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(wire).is_err());
    let mut wire = upload("upload_batch_required_fields");
    wire["principal_id"] = wire["actor_id"]["account_id"]["principal_id"].clone();
    assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(wire).is_err());
}

#[test]
fn upload_accepts_only_closed_human_and_agent_branches() {
    let agent = upload("upload_batch_agent_runtime");
    let human = upload("upload_batch_required_fields");
    for valid in [human.clone(), agent.clone()] {
        let parsed: KeyPackagesUploadRequestBody = serde_json::from_value(valid.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), valid);
        for value in [Value::Null, json!("non-null")] {
            let mut invalid = valid.clone();
            invalid["unknown"] = value;
            assert!(
                serde_json::from_value::<KeyPackagesUploadRequestBody>(invalid.clone()).is_err()
            );
            invalid
                .as_object_mut()
                .unwrap()
                .remove("endpoint_signature");
            assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(invalid).is_err());
        }
    }
    let mut mixed = agent.clone();
    mixed["device_id"] = human["endpoint"]["device_id"].clone();
    assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(mixed).is_err());
    for missing in ["endpoint", "agent_key_authorize_event_id"] {
        let mut incomplete = agent.clone();
        incomplete.as_object_mut().unwrap().remove(missing);
        assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(incomplete).is_err());
    }
    let mut missing = human.clone();
    missing.as_object_mut().unwrap().remove("endpoint");
    assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(missing).is_err());
    let mut wrong_branch = agent.clone();
    wrong_branch["endpoint"] = human["endpoint"].clone();
    assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(wrong_branch).is_err());
    let mut mixed_endpoint = agent.clone();
    mixed_endpoint["endpoint"]["device_id"] = human["endpoint"]["device_id"].clone();
    assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(mixed_endpoint).is_err());
    let mut wrong_kid = agent;
    wrong_kid["endpoint_signature"]["kid"] = json!("did:web:another.example#key");
    assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(wrong_kid).is_err());
    let mut empty = human.clone();
    empty["keypackages"] = json!([]);
    assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(empty).is_err());
    for field in [
        "endpoint",
        "device_id",
        "agent_verification_method",
        "agent_key_authorize_event_id",
        "expires_at",
        "strand_id",
        "mls_group_id",
        "endpoint_auth_bundles",
    ] {
        let mut null = human.clone();
        null[field] = Value::Null;
        assert!(
            serde_json::from_value::<KeyPackagesUploadRequestBody>(null).is_err(),
            "{field}"
        );
    }
    let mut null = human;
    null["keypackages"][0]["last_resort_only"] = Value::Null;
    assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(null).is_err());
}

#[test]
fn every_present_optional_and_entry_order_survive_publication() {
    let mut full =
        upload_case(&fixture(), "upload_batch_required_fields")["unsigned_request"].clone();
    for (field, value) in [
        ("expires_at", "2026-07-29T00:00:00.000Z"),
        (
            "strand_id",
            "ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7",
        ),
        (
            "mls_group_id",
            "_eWozxgdBxDHaOyjY_q0ZstYlzkfbmcnpTqLf9g2aDQ",
        ),
    ] {
        let mut invalid = full.clone();
        invalid[field] = json!(value);
        assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(invalid).is_err());
    }
    assert!(
        serde_json::from_value::<arkret_models_crypto::KeyPackagesUploadResponseBody>(
            json!({"accepted_count": 1,"rejections":[]})
        )
        .is_err()
    );
    let packages = full["keypackages"].as_array_mut().unwrap();
    assert!(packages.len() >= 2);
    packages.last_mut().unwrap()["last_resort_only"] = json!(true);
    let original: KeyPackagesUploadRequestBody = serde_json::from_value(full.clone()).unwrap();
    assert_eq!(serde_json::to_value(&original).unwrap(), full);
    let mut receipt = arkret_models_crypto::KeyPackagesUploadResponseBody {
        accepted_count: original.keypackages.len() as u32,
        keypackage_refs: original
            .keypackages
            .iter()
            .map(|entry| entry.keypackage_ref.clone())
            .collect(),
    };
    receipt.validate_for_request(&original).unwrap();
    receipt.accepted_count += 1;
    assert!(receipt.validate_for_request(&original).is_err());
    receipt.accepted_count -= 1;
    full["keypackages"].as_array_mut().unwrap().reverse();
    let reversed: KeyPackagesUploadRequestBody = serde_json::from_value(full.clone()).unwrap();
    assert_eq!(serde_json::to_value(&reversed).unwrap(), full);
    assert!(receipt.validate_for_request(&reversed).is_err());
    assert_ne!(
        original.keypackages[0].keypackage_id,
        reversed.keypackages[0].keypackage_id
    );
    full["endpoint_auth_bundles"] = json!([]);
    assert!(serde_json::from_value::<KeyPackagesUploadRequestBody>(full).is_err());
}

#[test]
fn invalid_constructed_request_cannot_be_published() {
    let mut unsigned: KeyPackagesUploadRequestBody = serde_json::from_value(
        upload_case(&fixture(), "upload_batch_agent_runtime")["unsigned_request"].clone(),
    )
    .unwrap();
    unsigned.agent_key_authorize_event_id = None;
    assert!(unsigned.validate_shape().is_err());
}

#[test]
fn revoke_requires_exactly_the_endpoint_authorization_for_its_branch() {
    use arkret_models_crypto::KeyPackagesRevokeRequestBody;
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/keypackage-lifecycle-fixture.json")
            .unwrap();
    let agent = fixture["runtime_revocation"]["request"].clone();
    let parsed: KeyPackagesRevokeRequestBody = serde_json::from_value(agent.clone()).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), agent);
    let mut malformed = agent.clone();
    malformed["keypackage_refs"] = json!(["not-a-digest"]);
    assert!(serde_json::from_value::<KeyPackagesRevokeRequestBody>(malformed).is_err());
    let mut missing = agent.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("agent_key_authorize_event_id");
    assert!(serde_json::from_value::<KeyPackagesRevokeRequestBody>(missing).is_err());
    let mut device = agent.clone();
    device["endpoint"] =
        json!({"kind":"device", "device_id":"ak:device:01904100-0000-7000-8000-bbbbbbbbbbbb"});
    assert!(serde_json::from_value::<KeyPackagesRevokeRequestBody>(device.clone()).is_err());
    device["agent_key_authorize_event_id"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<KeyPackagesRevokeRequestBody>(device.clone()).is_err());
    device
        .as_object_mut()
        .unwrap()
        .remove("agent_key_authorize_event_id");
    serde_json::from_value::<KeyPackagesRevokeRequestBody>(device.clone()).unwrap();
    device["device_id"] = device["endpoint"]["device_id"].clone();
    assert!(serde_json::from_value::<KeyPackagesRevokeRequestBody>(device).is_err());
}
