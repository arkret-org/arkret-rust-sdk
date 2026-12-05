use arkret_canonical::base64url_decode;
use arkret_models_crypto::key_transparency::KeyTransparencyEvidence;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

fn fixture() -> Value {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir()
        .expect("key transparency evidence requires the protocol artifacts");
    let bytes = std::fs::read(artifacts.join("fixtures/key-transparency-fixture.json")).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn evidence(fixture: &Value, name: &str) -> Value {
    fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()["instance"]
        .clone()
}

#[test]
fn inclusion_checks_the_exact_subject_and_complete_proof_path() {
    let fixture = fixture();
    let account: KeyTransparencyEvidence =
        serde_json::from_value(evidence(&fixture, "log_backed_witness_evidence_valid")).unwrap();
    let history: KeyTransparencyEvidence =
        serde_json::from_value(evidence(&fixture, "did_method_history_has_its_own_subject"))
            .unwrap();
    let swapped: KeyTransparencyEvidence = serde_json::from_value(evidence(
        &fixture,
        "same_principal_wrong_station_fails_inclusion",
    ))
    .unwrap();
    account
        .verify_inclusion(&account.subject, &account.key_material_digest)
        .unwrap();
    history
        .verify_inclusion(&history.subject, &history.key_material_digest)
        .unwrap();
    assert!(
        swapped
            .verify_inclusion(&account.subject, &account.key_material_digest)
            .is_err()
    );
    assert!(
        swapped
            .verify_inclusion(&swapped.subject, &swapped.key_material_digest)
            .is_err()
    );

    let mut extra = account.clone();
    extra
        .inclusion_proof
        .audit_path
        .push(account.log_head.tree_root.clone());
    assert!(
        extra
            .verify_inclusion(&extra.subject, &extra.key_material_digest)
            .is_err()
    );
    assert!(
        serde_json::from_value::<KeyTransparencyEvidence>(evidence(
            &fixture,
            "account_subject_without_station_is_closed",
        ))
        .is_err()
    );
}

#[test]
fn witnesses_sign_the_exact_log_identity_and_head() {
    let fixture = fixture();
    let value = evidence(&fixture, "log_backed_witness_evidence_valid");
    let account: KeyTransparencyEvidence = serde_json::from_value(value.clone()).unwrap();
    let transcript = account.log_head_signing_bytes().unwrap();
    for witness in &account.witness_signatures {
        let public_key = fixture["witness_public_keys"][witness.witness_id.as_str()]
            .as_str()
            .unwrap();
        let raw_key = base64url_decode(public_key).unwrap().try_into().unwrap();
        let key = VerifyingKey::from_bytes(&raw_key).unwrap();
        let signature =
            Signature::from_slice(&base64url_decode(&witness.signature).unwrap()).unwrap();
        key.verify_strict(&transcript, &signature).unwrap();
    }

    let mut noncanonical = value;
    let mut signature = account.witness_signatures[0].signature.clone();
    signature.pop();
    signature.push('B');
    noncanonical["witness_signatures"][0]["signature"] = signature.into();
    assert!(serde_json::from_value::<KeyTransparencyEvidence>(noncanonical).is_err());
}
