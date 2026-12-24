use serde_json::json;

use super::{fixtures, *};

#[test]
fn recovery_policy_round_trips_and_keeps_null_supersedes() {
    let value = fixtures::policy();
    let parsed: RecoveryPolicy = serde_json::from_value(value.clone()).expect("closed policy");
    parsed.validate_shape().expect("valid policy");
    assert!(parsed.supersedes_id.is_none());
    assert!(!parsed.revokes_recovery());
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
}

#[test]
fn recovery_policy_rejects_missing_required_members() {
    for member in [
        "schema",
        "policy_id",
        "account_id",
        "signature_proof",
        "methods",
    ] {
        let mut missing = fixtures::policy();
        missing.as_object_mut().unwrap().remove(member);
        assert!(
            serde_json::from_value::<RecoveryPolicy>(missing).is_err(),
            "{member} is a required policy member"
        );
    }
}

#[test]
fn genesis_policy_serializes_its_null_predecessor() {
    let parsed: RecoveryPolicy = serde_json::from_value(fixtures::policy()).expect("closed policy");
    let encoded = serde_json::to_value(&parsed).unwrap();
    assert_eq!(encoded["supersedes_id"], serde_json::Value::Null);
    assert!(encoded.as_object().unwrap().contains_key("supersedes_id"));
}

#[test]
fn recovery_policy_extension_members_stay_in_the_x_map() {
    let mut value = fixtures::policy();
    value
        .as_object_mut()
        .unwrap()
        .insert("x_deployment_note".to_owned(), json!("staged"));
    let parsed: RecoveryPolicy = serde_json::from_value(value.clone()).expect("x_ extension");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
}

#[test]
fn recovery_policy_signature_transcript_matches_the_formal_known_answer() {
    use ed25519_dalek::{Signer as _, SigningKey, Verifier as _};

    let mut value = fixtures::policy();
    value["methods"] = json!([]);
    value
        .as_object_mut()
        .unwrap()
        .insert("cooldown_ms".to_owned(), json!(0));
    value
        .as_object_mut()
        .unwrap()
        .insert("x_deployment_note".to_owned(), json!("covered"));
    let policy: RecoveryPolicy = serde_json::from_value(value).unwrap();
    let transcript = recovery_policy_signature_transcript_bytes(&policy).unwrap();
    assert_eq!(
        String::from_utf8(transcript.clone()).unwrap(),
        concat!(
            "ak.identity.recovery_policy.signature.v1\n",
            "{\"account_id\":{\"principal_id\":\"ak:did_core:webvh:z6mkfixture:alice.example\",",
            "\"station_id\":\"ak:did_core:web:station.example\"},\"cooldown_ms\":0,",
            "\"issued_at\":\"2026-08-01T00:00:00.000Z\",\"methods\":[],",
            "\"policy_id\":\"ak:policy:0198ff00-0000-7000-8000-000000000001\",\"policy_revision\":1,",
            "\"schema\":\"ak.schema.recovery_policy.v1\",\"supersedes_id\":null,",
            "\"trust_domain\":\"ak:trust_domain:example.net\",",
            "\"x_deployment_note\":\"covered\"}"
        )
    );

    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let signature = signing_key.sign(&transcript);
    assert_eq!(
        arkret_canonical::base64url_encode(signature.to_bytes()),
        "X61mCHJZ9GayCk7N-4SH9lB0cbzxI4E01wKLQcWpHgOozLMwntBjkX1DiBnQgvuOgqECpmKWJY9FIpuN5WDxDQ"
    );
    signing_key
        .verifying_key()
        .verify(&transcript, &signature)
        .unwrap();

    let mut changed_auth = policy.clone();
    changed_auth.signature_proof.verification_method =
        DidUrl::new("did:web:ignored.example#other".to_owned()).unwrap();
    changed_auth.signature_proof.signature = Base64UrlString::new("aGVsbG8").unwrap();
    assert_eq!(
        recovery_policy_signature_transcript_bytes(&changed_auth).unwrap(),
        transcript,
        "the whole top-level signature_proof member is excluded"
    );

    let mut tampered = policy;
    tampered
        .extra
        .insert("x_deployment_note".to_owned(), json!("tampered"))
        .unwrap();
    let tampered_transcript = recovery_policy_signature_transcript_bytes(&tampered).unwrap();
    assert!(
        signing_key
            .verifying_key()
            .verify(&tampered_transcript, &signature)
            .is_err()
    );
}

#[test]
fn recovery_key_entry_is_closed() {
    let mut keys = fixtures::recovery_unlock_method();
    keys["keys"][0]
        .as_object_mut()
        .unwrap()
        .insert("or_set".to_owned(), json!(true));
    assert!(serde_json::from_value::<RecoveryMethod>(keys).is_err());

    let mut without_backup = fixtures::recovery_unlock_method();
    without_backup["keys"][0]
        .as_object_mut()
        .unwrap()
        .remove("backup_hpke");
    assert!(serde_json::from_value::<RecoveryMethod>(without_backup).is_err());
}

#[test]
fn device_quorum_min_device_count_cannot_exceed_its_member_count() {
    let method: RecoveryMethod = serde_json::from_value(json!({
        "kind": "device_quorum",
        "min_device_count": 3,
        "member_ids": [
            "ak:device:0198ff00-0000-7000-8000-00000000000a",
            "ak:device:0198ff00-0000-7000-8000-00000000000b"
        ]
    }))
    .expect("quorum shape");
    assert!(method.validate_shape().is_err());
}

#[test]
fn policy_rejects_repeated_method_kinds() {
    let mut value = fixtures::policy();
    value["methods"] = json!([
        fixtures::recovery_unlock_method(),
        fixtures::recovery_unlock_method()
    ]);
    let parsed: RecoveryPolicy = serde_json::from_value(value).expect("shape parses");
    assert!(parsed.validate_shape().is_err());
}

#[test]
fn set_payload_binds_its_policy_id() {
    let value = json!({"policy_id": fixtures::POLICY_ID, "value": fixtures::policy()});
    let parsed: RecoveryPolicySetPayload =
        serde_json::from_value(value.clone()).expect("closed payload");
    parsed.validate_shape().expect("bound payload");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("state".to_owned(), json!("active"));
    assert!(serde_json::from_value::<RecoveryPolicySetPayload>(unknown).is_err());

    let mut missing = value;
    missing.as_object_mut().unwrap().remove("value");
    assert!(serde_json::from_value::<RecoveryPolicySetPayload>(missing).is_err());
}

fn summary_value() -> serde_json::Value {
    json!({
        "policy_id": fixtures::POLICY_ID,
        "account_id": fixtures::account_id(),
        "policy_revision": 1,
        "acceptance_basis_commit_id": StreamCommitId::from_digest([3; 32]),
        "trust_domain": fixtures::TRUST_DOMAIN,
        "issued_at": "2026-08-01T00:00:00.000Z",
        "policy": fixtures::policy(),
        "methods": [fixtures::recovery_unlock_method()]
    })
}

#[test]
fn policy_summary_round_trips_and_is_closed() {
    let value = summary_value();
    let parsed: RecoveryPolicySummary =
        serde_json::from_value(value.clone()).expect("closed summary");
    parsed.validate_shape().expect("valid summary");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("cas_revision".to_owned(), json!(4));
    assert!(serde_json::from_value::<RecoveryPolicySummary>(unknown).is_err());

    for field in [
        "policy_id",
        "account_id",
        "policy_revision",
        "trust_domain",
        "supersedes_id",
        "issued_at",
        "expires_at",
        "methods",
    ] {
        let mut mismatch = value.clone();
        mismatch[field] = match field {
            "policy_id" | "supersedes_id" => {
                json!("ak:policy:0198ff00-0000-7000-8000-000000000002")
            }
            "account_id" => {
                let mut account = fixtures::account_id();
                account["station_id"] = json!("ak:did_core:web:other.example");
                account
            }
            "policy_revision" => json!(2),
            "trust_domain" => json!("ak:trust_domain:other.example"),
            "issued_at" | "expires_at" => json!("2026-09-01T00:00:00.000Z"),
            _ => json!([]),
        };
        let parsed: RecoveryPolicySummary = serde_json::from_value(mismatch).unwrap();
        assert!(parsed.validate_shape().is_err(), "{field} mismatch");
    }
    let mut absent = value.clone();
    absent.as_object_mut().unwrap().remove("policy");
    assert!(serde_json::from_value::<RecoveryPolicySummary>(absent).is_err());

    let mut missing = value;
    missing.as_object_mut().unwrap().remove("methods");
    assert!(serde_json::from_value::<RecoveryPolicySummary>(missing).is_err());
}

#[test]
fn active_outcome_absent_policy_forbids_a_policy_ref() {
    let value = json!({"active_policy": null});
    let parsed: RecoveryPolicyStatusView =
        serde_json::from_value(value.clone()).expect("closed outcome");
    parsed.validate_shape().expect("null read is a success");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    let with_ref: RecoveryPolicyStatusView = serde_json::from_value(json!({
        "active_policy": null,
        "recovery_policy_ref": {"policy_id": fixtures::POLICY_ID, "policy_revision": 1}
    }))
    .expect("shape parses");
    assert!(with_ref.validate_shape().is_err());

    let mut unknown = json!({"active_policy": null});
    unknown
        .as_object_mut()
        .unwrap()
        .insert("observed_frontier".to_owned(), json!([]));
    assert!(serde_json::from_value::<RecoveryPolicyStatusView>(unknown).is_err());
}

#[test]
fn authority_stream_head_rejects_empty_and_legacy_wrappers() {
    for value in [
        json!({}),
        json!({"event_ids":[]}),
        json!({"source_commit_ref":"sha256:old"}),
        serde_json::Value::Null,
    ] {
        assert!(
            serde_json::from_value::<RecoveryPolicyStatusView>(
                json!({"active_policy":null,"authority_stream_head":value})
            )
            .is_err()
        );
    }
}

#[test]
fn recovery_policy_cooldown_must_fit_session_lifetime() {
    let mut policy: RecoveryPolicy = serde_json::from_value(fixtures::policy()).unwrap();
    for ms in [
        None,
        Some(0),
        Some(899_999),
        Some(900_000),
        Some(3_600_000),
        Some(u64::MAX),
    ] {
        policy.cooldown_ms = ms;
        assert_eq!(
            policy.validate_shape().is_ok(),
            ms.unwrap_or_default() < 900_000
        );
    }
}

#[test]
fn publication_snapshot_matches_canonical_digests_and_drops_only_ineligible_rules() {
    use arkret_wire::{DeviceId, RealmId};

    use crate::PublicationAuthorityContext;
    let mut raw = fixtures::policy();
    let realm = RealmId::new("ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD").unwrap();
    let basis = StreamCommitId::from_digest([3; 32]);
    let at: Timestamp = "2026-10-01T00:00:00.000Z".parse().unwrap();
    let after: Timestamp = "2027-08-01T00:00:00.000Z".parse().unwrap();
    let a = DeviceId::new("ak:device:0198ff00-0000-7000-8000-00000000000a").unwrap();
    let b = DeviceId::new("ak:device:0198ff00-0000-7000-8000-00000000000b").unwrap();
    let devices = [b.clone(), a.clone()]
        .into_iter()
        .map(|id| {
            (
                id.clone(),
                DidUrl::new(format!("did:webvh:z6mkfixture:alice.example#{id}")).unwrap(),
            )
        })
        .collect();
    let root = DidUrl::new("did:webvh:z6mkfixture:alice.example#root").unwrap();
    let build = |value: &serde_json::Value, time| {
        let policy = serde_json::from_value(value.clone()).unwrap();
        PublicationAuthorityContext::at_recovery_cut(
            &policy,
            &basis,
            &realm,
            time,
            &[root.clone(), root.clone()],
            &devices,
        )
        .unwrap()
    };
    let one = build(&raw, at).unwrap();
    assert_eq!(
        one.checked_recovery_digest(&basis).unwrap().as_str(),
        "sha256:1771dadf5e8cb3164a8491407957a186583f7be61060f27b0e6ca13e7a655782"
    );
    assert!(build(&raw, after).is_none());
    raw["methods"] = json!([
        {"kind":"trusted_recovery_service","services":[
            {"service_id":"ak:did_core:web:b.example","audience":"ak:did_core:web:station.example","authorization_verification_method":"did:web:b.example#recovery"},
            {"service_id":"ak:did_core:web:a.example","audience":"ak:did_core:web:station.example","authorization_verification_method":"did:web:a.example#recovery"}
        ]},fixtures::recovery_unlock_method(),{"kind":"did_root"},
        {"kind":"device_quorum","min_device_count":2,"member_ids":[b,a]}
    ]);
    let original = build(&raw, at).unwrap();
    raw["methods"][0]["services"]
        .as_array_mut()
        .unwrap()
        .reverse();
    raw["methods"].as_array_mut().unwrap().reverse();
    assert_eq!(build(&raw, at).unwrap(), original);
    let digest = original.checked_recovery_digest(&basis).unwrap();
    assert_eq!(
        digest.as_str(),
        "sha256:801ae609bce3b548943c24afcec45272f3b6f76d99f1cfa1c548fa0a34eec8d5"
    );
    let expired = build(&raw, after).unwrap();
    assert_eq!(expired.authority_set_policy.authorization_rules.len(), 3);
    assert_ne!(expired.checked_recovery_digest(&basis).unwrap(), digest);
    assert!(
        original
            .checked_recovery_digest(&StreamCommitId::from_digest([4; 32]))
            .is_err()
    );
    let mut raw_policy = fixtures::policy();
    let device =
        arkret_wire::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
    raw_policy["signature_proof"]["verification_method"] =
        json!(format!("did:webvh:z6mkfixture:alice.example#{device}"));
    let policy: RecoveryPolicy = serde_json::from_value(raw_policy.clone()).unwrap();
    let mut bundle =
        crate::keys::device_generation_tests::bundle_entry(&policy.account_id, &device, 1).bundle;
    bundle.generation_entries[0]
        .certificate
        .initial_recovery_policy = policy.endpoint_projection().unwrap();
    let mut active = summary_value();
    active["policy"] = raw_policy;
    let mut status:RecoveryPolicyStatusView=serde_json::from_value(json!({
        "account_id":fixtures::account_id(),"active_policy":active,"current_endpoint_auth_bundle":bundle,"policy_signer_capability_path":[],"evaluated_at":"2026-10-01T00:00:00.000Z",
        "recovery_policy_ref":{"policy_id":fixtures::POLICY_ID,"policy_revision":1},
        "current_device_generation":1,"authority_stream_head":{"stream_ref":{"kind":"realm","realm_id":realm},"stream_position":7,"commit_id":basis},
        "publication_authority_context":one,"publication_authority_context_digest":"sha256:1771dadf5e8cb3164a8491407957a186583f7be61060f27b0e6ca13e7a655782"
    })).unwrap();
    status
        .validate_for_pcr(&status.account_id.clone().unwrap(), &realm)
        .unwrap();
    for field in [
        "current_endpoint_auth_bundle",
        "policy_signer_capability_path",
    ] {
        let mut missing = serde_json::to_value(&status).unwrap();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<RecoveryPolicyStatusView>(missing)
                .unwrap()
                .validate_shape()
                .is_err()
        );
        let mut no_policy = json!({"active_policy":null});
        no_policy[field] = serde_json::to_value(&status).unwrap()[field].clone();
        assert!(
            serde_json::from_value::<RecoveryPolicyStatusView>(no_policy)
                .unwrap()
                .validate_shape()
                .is_err()
        );
    }
    let pinned = RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
    // Both the returned head and signed context agree on the wrong Realm.
    assert!(
        status
            .validate_for_pcr(status.account_id.as_ref().unwrap(), &pinned)
            .is_err()
    );
    let mut forward = status.authority_stream_head.clone().unwrap();
    forward.stream_position += 1;
    forward.commit_id = StreamCommitId::from_digest([7; 32]);
    status.check_successor(&forward).unwrap();
    forward.stream_ref = arkret_wire::StreamRef::Realm { realm_id: pinned };
    assert!(status.check_successor(&forward).is_err());
    let mut next = status.authority_stream_head.clone().unwrap();
    status.check_successor(&next).unwrap();
    next.stream_position -= 1;
    assert!(status.check_successor(&next).is_err());
    next.stream_position += 1;
    next.commit_id = StreamCommitId::from_digest([6; 32]);
    assert!(status.check_successor(&next).is_err());
    next.stream_ref = arkret_wire::StreamRef::RealmControl {
        realm_id: realm.clone(),
    };
    let mut wrong = status.clone();
    wrong.authority_stream_head = Some(next);
    assert!(wrong.validate_shape().is_err());
    status.publication_authority_context_digest = Some(digest);
    assert!(status.validate_shape().is_err());
    status.publication_authority_context_digest = None;
    assert!(status.validate_shape().is_err());
}
