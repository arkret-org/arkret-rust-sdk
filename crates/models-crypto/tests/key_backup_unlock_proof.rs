use arkret_models_crypto::{
    AccountKeyBackupUnlockProof, KeyBackupUnlockProof, KeysBackupsDeleteChallenge,
    KeysBackupsUnlockRequestBody,
};
use serde_json::{Value, json};

fn recovery_fixture() -> Value {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/key-backup-fixture.json").unwrap();
    fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "key_backup_unlock_proof_valid")
        .unwrap()["instance"]
        .clone()
}

#[test]
fn unlock_proof_roundtrips_both_closed_authority_branches() {
    let recovery = recovery_fixture();
    let mut current = recovery.clone();
    let object = current.as_object_mut().unwrap();
    object.remove("recovery_session_id");
    object.insert("kind".into(), "current_device".into());
    object.insert("challenge_token".into(), "AAAAAAAAAAAAAAAAAAAAAA".into());

    for input in [recovery, current] {
        let proof: AccountKeyBackupUnlockProof = serde_json::from_value(input.clone()).unwrap();
        let encoded = serde_json::to_vec(&proof).unwrap();
        let restored: AccountKeyBackupUnlockProof = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(serde_json::to_value(restored).unwrap(), input);
        let request: KeysBackupsUnlockRequestBody =
            serde_json::from_value(json!({"proof": input.clone()})).unwrap();
        assert!(matches!(
            (&request.proof, input["kind"].as_str().unwrap()),
            (KeyBackupUnlockProof::CurrentDevice(_), "current_device")
                | (KeyBackupUnlockProof::RecoverySession(_), "recovery_session")
        ));
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({"proof": input})
        );
    }
}

#[test]
fn unlock_proof_rejects_unknown_and_cross_branch_fields() {
    let mut recovery = recovery_fixture();
    recovery["unexpected"] = Value::Bool(true);
    assert!(serde_json::from_value::<AccountKeyBackupUnlockProof>(recovery).is_err());

    let mut recovery = recovery_fixture();
    recovery["nonce"] = Value::String("BBBBBBBBBBBBBBBBBBBBBB".into());
    assert!(serde_json::from_value::<AccountKeyBackupUnlockProof>(recovery).is_err());

    let mut current = recovery_fixture();
    current["kind"] = Value::String("current_device".into());
    current["challenge_token"] = Value::String("AAAAAAAAAAAAAAAAAAAAAA".into());
    current["nonce"] = Value::String("BBBBBBBBBBBBBBBBBBBBBB".into());
    assert!(serde_json::from_value::<AccountKeyBackupUnlockProof>(current).is_err());
}

#[test]
fn delete_intent_transcript_includes_exact_challenge_and_null_reason() {
    let challenge: KeysBackupsDeleteChallenge = serde_json::from_value(json!({
        "challenge_token": "AAAAAAAAAAAAAAAAAAAAAA",
        "challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "operation": "ak.self.keys.backup.command.erase.v1",
        "account_id": {
            "principal_id": "ak:did_core:web:alice.example",
            "station_id": "ak:did_core:web:station.example"
        },
        "backup_id": "ak:backup:01964137-1000-7000-8000-000000000001",
        "tail_backup_id": "ak:backup:01964137-1000-7000-8000-000000000001",
        "policy_authority_commit_ref": null,
        "root_authority_commit_ref": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
        "active_series_id": "ak:backup_series:01964137-1000-7000-8000-000000000000",
        "series_pointer_revision": "1",
        "series_tail_mutation_revision": "1",
        "audience": "https://station.example",
        "service_id": "ak:did_core:web:station.example",
        "request_id": "ak:request:01964137-0000-7000-8000-000000000003",
        "issued_at": "2026-04-27T00:00:00.000Z",
        "expires_at": "2026-04-27T00:05:00.000Z"
    }))
    .unwrap();
    let transcript = challenge.delete_intent_transcript(None);
    assert_eq!(transcript["reason"], Value::Null);
    assert_eq!(transcript["context"], "ak.key_backup_delete_proof.v1");
    assert_eq!(transcript["issued_at"], "2026-04-27T00:00:00.000Z");
    assert!(transcript.get("nonce").is_none());
    let expected = arkret_canonical::canonical_sha256(&transcript).unwrap();
    assert_eq!(
        challenge.delete_intent_digest(None).unwrap().as_str(),
        "sha256:85f356a3b5251d04ab4b2303a139e0ba7aa3bd97aec871d517d51c1562ed3886"
    );
    assert_eq!(
        expected,
        challenge.delete_intent_digest(None).unwrap().as_str()
    );
    assert_ne!(
        challenge
            .delete_intent_digest(Some("user_requested"))
            .unwrap(),
        challenge.delete_intent_digest(None).unwrap()
    );
}
