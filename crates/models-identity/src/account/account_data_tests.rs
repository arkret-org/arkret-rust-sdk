use serde_json::json;

use super::*;

#[test]
fn identity_creation_control_signature_covers_algorithm_and_excludes_signature() {
    let value = json!({
        "proof_kind": "did_webvh_inception_update_key",
        "purpose": "account_binding_and_pcr_genesis",
        "account_subject": format!("sha256:{}", "1".repeat(64)),
        "principal_id": "ak:did_core:web:alice.example",
        "did": "did:web:alice.example",
        "registration_anchor_digest": format!("sha256:{}", "2".repeat(64)),
        "did_version_id": "1-fixture",
        "control_key_digest": format!("sha256:{}", "3".repeat(64)),
        "pcr_realm_id": "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
        "realm_create_payload_digest": format!("sha256:{}", "4".repeat(64)),
        "founding_authorize_payload_digest": format!("sha256:{}", "5".repeat(64)),
        "initial_session_request_digest": format!("sha256:{}", "6".repeat(64)),
        "genesis_unit_kinds": ["ak.realm.create", "ak.device.authorize", "ak.policy.set"],
        "identity_creation_lease_handle": "lease-identity-creation-1",
        "lease_fence": 1,
        "dpop_jkt": "A".repeat(43),
        "audience_id": "ak:did_core:web:authority.example",
        "origin": "https://client.example",
        "trust_domain": "ak:trust_domain:example.net",
        "verification_key_multibase": "z6Mkh6h1dMiHWPXNm45oJZhVjZVZJHhZ8cQSRg2WQ2Yh8wXH",
        "signature_algorithm": "Ed25519",
        "signature": "A".repeat(86)
    });
    let proof: IdentityCreationControlProof = serde_json::from_value(value.clone()).unwrap();
    proof.validate_shape().unwrap();
    let signing_bytes = String::from_utf8(proof.canonical_signing_bytes().unwrap()).unwrap();
    assert!(signing_bytes.starts_with(IDENTITY_CREATION_CONTROL_PROOF_DOMAIN));
    assert!(signing_bytes.contains("\"signature_algorithm\":\"Ed25519\""));
    assert!(!signing_bytes.contains("\"signature\":"));

    for retired in ["challenge", "challenge_id", "issued_at", "expires_at"] {
        let mut invalid = value.clone();
        invalid[retired] = json!("retired");
        assert!(serde_json::from_value::<IdentityCreationControlProof>(invalid).is_err());
    }
    let mut missing_algorithm = value;
    missing_algorithm
        .as_object_mut()
        .unwrap()
        .remove("signature_algorithm");
    assert!(serde_json::from_value::<IdentityCreationControlProof>(missing_algorithm).is_err());
}

#[test]
fn account_data_revision_extensions_preserve_revision_without_live_entry() {
    let details: AccountDataRevisionProblemExtensions = serde_json::from_value(json!({
        "account_data_key": "ak.client.ui_state",
        "current_revision": "7"
    }))
    .unwrap();

    assert_eq!(details.current_revision, 7);
    assert!(details.current_entry.is_none());
}

#[test]
fn account_data_revision_extensions_reject_null_entries_and_error_wrappers() {
    for value in [
        json!({"account_data_key":"ak.client.ui_state","current_revision":"7","current_entry":null}),
        json!({"details":{"account_data_key":"ak.client.ui_state","current_revision":"7"}}),
    ] {
        assert!(serde_json::from_value::<AccountDataRevisionProblemExtensions>(value).is_err());
    }
}

#[test]
fn account_data_revision_extensions_reject_unknown_fields() {
    assert!(
        serde_json::from_value::<AccountDataRevisionProblemExtensions>(json!({
            "account_data_key": "ak.client.ui_state",
            "current_revision": "7",
            "expected_revision": 6
        }))
        .is_err()
    );
}

#[test]
fn verified_device_summary_requires_exact_authorization_provenance() {
    let mut value = json!({
        "device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
        "status": "active",
        "verification_state": "verified",
        "verification_source": "pairing_code"
    });
    let summary: AccountDeviceSummary = serde_json::from_value(value.clone()).unwrap();
    assert!(summary.validate().is_err());

    value["authorized_event_id"] = json!("ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e");
    let summary: AccountDeviceSummary = serde_json::from_value(value.clone()).unwrap();
    summary.validate().unwrap();

    let mut survivor = value.clone();
    survivor["verification_source"] = json!("reconfirmation");
    let verified: AccountDeviceSummary = serde_json::from_value(survivor.clone()).unwrap();
    verified.validate().unwrap();
    assert_eq!(serde_json::to_value(&verified).unwrap(), survivor);
    survivor["verification_state"] = json!("stale");
    survivor["status"] = json!("generation_fenced");
    let stale: AccountDeviceSummary = serde_json::from_value(survivor.clone()).unwrap();
    stale.validate().unwrap();
    survivor
        .as_object_mut()
        .unwrap()
        .remove("verification_source");
    let missing: AccountDeviceSummary = serde_json::from_value(survivor).unwrap();
    assert!(missing.validate().is_err());

    let mut retired = value.clone();
    retired["signer_resolution_evidence_ref"] =
        json!("ak:signer_evidence:Aaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq");
    assert!(serde_json::from_value::<AccountDeviceSummary>(retired).is_err());
    value["authorization_ref"] = json!("retired");
    assert!(serde_json::from_value::<AccountDeviceSummary>(value).is_err());
}

#[test]
fn account_cas_revision_preserves_full_width_and_rejects_noncanonical_spellings() {
    let decode = |value| {
        serde_json::from_value::<AccountDataRevisionProblemExtensions>(
            json!({"account_data_key":"ak.client.ui_state", "current_revision":value}),
        )
    };
    for n in [0, 9_007_199_254_740_992, i64::MAX as u64] {
        let decoded = decode(json!(n.to_string())).unwrap();
        assert_eq!(decoded.current_revision, n);
        assert_eq!(json!(decoded)["current_revision"], n.to_string());
    }
    for bad in [
        json!(1),
        json!("01"),
        json!("+1"),
        json!("9223372036854775808"),
    ] {
        assert!(decode(bad).is_err());
    }
}
