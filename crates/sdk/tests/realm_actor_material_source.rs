//! Same-cut private current sources and their signed material boundary.
use arkret::*;
use arkret_signatures::PublicKeyMaterial;
use serde_json::{Value, json};

fn fixture() -> (Value, PublicKeyMaterial) {
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../../arkret/spec/v1/artifacts/fixtures/realm-actor-signature-kat-fixture.json",
        ))
        .unwrap(),
    )
    .unwrap();
    let case = &fixture["cases"][3];
    let mut value = case["unsigned_projection"].clone();
    if let Some(entry) = value["material"]["entries"][0]["current_state"].as_object_mut() {
        entry.remove("source_stream_ref");
    }
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[73u8; 32]);
    let method: DidUrl =
        serde_json::from_value(case["signature"]["verification_method"].clone()).unwrap();
    let created_at = serde_json::from_value(case["signature"]["created_at"].clone()).unwrap();
    let sig = sign_detached_object(
        &value,
        DetachedSignatureContext::RealmActorMaterial,
        method,
        created_at,
        &signing_key,
    )
    .unwrap();
    value["signature"] = serde_json::to_value(sig).unwrap();
    let key = PublicKeyMaterial::Ed25519Raw {
        bytes: signing_key.verifying_key().to_bytes().to_vec(),
    };
    (value, key)
}

#[test]
fn private_current_source_is_required_and_matches_exact_row_cut() {
    let (value, _) = fixture();
    let valid: RealmActorMaterialResponseBody = serde_json::from_value(value.clone()).unwrap();
    valid.validate().unwrap();
    let mut missing = value.clone();
    missing["material"]["entries"][0]
        .as_object_mut()
        .unwrap()
        .remove("source_ref");
    assert!(serde_json::from_value::<RealmActorMaterialResponseBody>(missing).is_err());
    let stream = value["material"]["entries"][0]["source_ref"]["stream_ref"].clone();
    for (field, replacement) in [
        ("commit_id", json!(StreamCommitId::from_digest([91; 32]))),
        ("stream_position", json!(1)),
        (
            "stream_ref",
            json!({"kind":"realm","realm_id":stream["realm_id"]}),
        ),
    ] {
        let mut changed = value.clone();
        changed["material"]["entries"][0]["source_ref"][field] = replacement;
        let changed: RealmActorMaterialResponseBody = serde_json::from_value(changed).unwrap();
        assert!(
            changed.validate().is_err(),
            "source mismatch accepted: {field}"
        );
    }
    let mut later_head = value;
    later_head["control_stream_head"]["stream_position"] = json!(7);
    later_head["control_stream_head"]["commit_id"] = json!(StreamCommitId::from_digest([92; 32]));
    let later: RealmActorMaterialResponseBody = serde_json::from_value(later_head).unwrap();
    later.validate().unwrap();
}

#[test]
fn event_identity_in_private_current_source_is_covered_by_material_signature() {
    let (value, key) = fixture();
    let verify = |value: Value| {
        let material: RealmActorMaterialResponseBody = serde_json::from_value(value).unwrap();
        verify_detached_object_signature(
            &material.signature,
            &arkret_canonical::canonical::unsigned_value(&material, &["signature"]).unwrap(),
            DetachedSignatureContext::RealmActorMaterial,
            &key,
        )
    };
    verify(value.clone()).unwrap();
    let mut changed = value;
    changed["material"]["entries"][0]["source_ref"]["event_id"] =
        json!(EventId::from_digest(DigestSuite::Sha256, [93; 32]));
    assert!(verify(changed).is_err());
}
