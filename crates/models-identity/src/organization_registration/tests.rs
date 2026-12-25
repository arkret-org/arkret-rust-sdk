use arkret_wire::DidUrl;

use super::*;

fn did(value: &str) -> Did {
    Did::new(value.to_owned()).expect("valid DID")
}

fn core(value: &str) -> DidCoreId {
    project_did_to_core_id(&did(value)).expect("registered method adapter")
}

fn service(value: &str) -> DidCoreId {
    project_did_to_core_id(&did(value)).expect("registered method adapter")
}

fn challenge_request() -> OrganizationRegistrationChallengeRequestBody {
    OrganizationRegistrationChallengeRequestBody {
        organization_id: core("did:webvh:zOrg:org.example"),
        organization_did: did("did:webvh:zOrg:org.example"),
        local_admin_subject_id: core("did:webvh:zAdmin:admin.example"),
        requested_scopes: vec![OrganizationRegistrationScope::OrganizationProfileManage],
    }
}

fn payload_proof(created_at: Timestamp, verification_method: &DidUrl) -> PayloadProof {
    PayloadProof {
        verification_method: verification_method.clone(),
        payload_digest: Some(Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap()),
        created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .to_owned(),
        ),
    }
}

#[test]
fn organization_min_signature_count_has_non_null_schema_bounds_and_real_count_validation() {
    let at = "2026-10-21T00:00:00.000Z".parse().unwrap();
    let first = DidUrl::new("did:web:organization.example#control-one").unwrap();
    let second = DidUrl::new("did:web:organization.example#control-two").unwrap();
    let proof = OrganizationControlProof {
        proof_kind: OrganizationControlProofKind::GovernanceQuorum,
        min_signature_count: Some(2),
        proofs: vec![payload_proof(at, &first), payload_proof(at, &second)],
    };
    proof.validate().unwrap();
    let original = serde_json::to_value(&proof).unwrap();
    for count in [
        serde_json::Value::Null,
        serde_json::json!(0),
        serde_json::json!(1),
    ] {
        let mut value = original.clone();
        value["min_signature_count"] = count;
        assert!(serde_json::from_value::<OrganizationControlProof>(value).is_err());
    }
    let mut too_few = proof;
    too_few.proofs.pop();
    assert!(too_few.validate().is_err());
    too_few.min_signature_count = Some(1);
    assert!(serde_json::to_value(too_few).is_err());
}

#[test]
fn challenge_rejects_expiry_and_excessive_lifetime() {
    let request = challenge_request();
    let now = "2026-07-27T12:00:00Z".parse::<Timestamp>().unwrap();
    let base = OrganizationRegistrationChallenge {
        challenge_id: arkret_wire::OrganizationRegistrationChallengeId::from_bytes([0xaa; 32])
            .into_string(),
        organization_id: request.organization_id.clone(),
        organization_did: request.organization_did.clone(),
        purpose: ProofContextId::ORGANIZATION_REGISTRATION_CONTROL_PROOF_V1.to_owned(),
        nonce: "0123456789abcdefghijkl".to_owned(),
        audience_id: service("did:webvh:zService:service.example"),
        origin: WebOrigin::new("https://service.example").unwrap(),
        trust_domain: TrustDomainId::new("ak:trust_domain:example").unwrap(),
        local_admin_subject_id: request.local_admin_subject_id.clone(),
        requested_scopes: request.requested_scopes.clone(),
        created_at: now - jiff::SignedDuration::from_secs(60),
        expires_at: now,
    };
    let mut invalid_wire_value = serde_json::to_value(&base).unwrap();
    invalid_wire_value["trust_domain"] = serde_json::json!("example");
    assert!(
        serde_json::from_value::<OrganizationRegistrationChallenge>(invalid_wire_value).is_err()
    );
    assert!(base.validate_for_at(&request, now).is_err());
    let mut too_long = base;
    too_long.created_at = now;
    too_long.expires_at = now + jiff::SignedDuration::from_secs(301);
    assert!(too_long.validate_for_at(&request, now).is_err());
}

#[test]
fn request_rejects_duplicate_scopes_and_unknown_fields() {
    let mut request = challenge_request();
    request
        .requested_scopes
        .push(OrganizationRegistrationScope::OrganizationProfileManage);
    assert!(request.validate().is_err());
    assert!(
        serde_json::from_value::<OrganizationRegistrationChallengeRequestBody>(serde_json::json!({
            "organization_id": "ak:did_core:webvh:zOrg",
            "organization_did": "did:webvh:zOrg:org.example",
            "local_admin_subject_id": "ak:did_core:webvh:zAdmin",
            "requested_scopes": ["organization_profile_manage"],
            "unexpected": true
        }))
        .is_err()
    );
}

fn bound_ensure() -> (
    OrganizationRegistrationEnsureRequestBody,
    OrganizationRegistrationChallenge,
) {
    let request = challenge_request();
    let created_at = "2026-07-27T12:00:00Z".parse::<Timestamp>().unwrap();
    let challenge = OrganizationRegistrationChallenge {
        challenge_id: arkret_wire::OrganizationRegistrationChallengeId::from_bytes([0xaa; 32])
            .into_string(),
        organization_id: request.organization_id.clone(),
        organization_did: request.organization_did.clone(),
        purpose: ProofContextId::ORGANIZATION_REGISTRATION_CONTROL_PROOF_V1.to_owned(),
        nonce: "0123456789abcdefghijkl".to_owned(),
        audience_id: service("did:webvh:zService:service.example"),
        origin: WebOrigin::new("https://service.example").unwrap(),
        trust_domain: TrustDomainId::new("ak:trust_domain:example").unwrap(),
        local_admin_subject_id: request.local_admin_subject_id.clone(),
        requested_scopes: request.requested_scopes.clone(),
        created_at,
        expires_at: created_at + jiff::SignedDuration::from_secs(300),
    };
    let version_id = "3-zQmPinnedVersion".to_owned();
    let log_head_digest = Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
    let verification_method =
        DidUrl::new(format!("{}#org-control-key-1", request.organization_did)).unwrap();
    let transcript = serde_json::json!({
        "context": ProofContextId::ORGANIZATION_REGISTRATION_CONTROL_PROOF_V1,
        "challenge_id": challenge.challenge_id,
        "organization_id": request.organization_id,
        "organization_did": request.organization_did,
        "local_admin_subject_id": request.local_admin_subject_id,
        "version_id": version_id,
        "log_head_digest": log_head_digest,
        "verification_method": verification_method,
        "created_at": created_at,
    });
    let mut proof = payload_proof(created_at, &verification_method);
    proof.payload_digest = Some(
        Hash::new(arkret_canonical::canonical::canonical_sha256(&transcript).unwrap()).unwrap(),
    );
    let ensure = OrganizationRegistrationEnsureRequestBody {
        organization_id: request.organization_id.clone(),
        organization_did: request.organization_did.clone(),
        challenge_id: challenge.challenge_id.clone(),
        version_id,
        log_head_digest,
        control_proof: OrganizationControlProof {
            proof_kind: OrganizationControlProofKind::ResolvedVerificationMethod,
            min_signature_count: None,
            proofs: vec![proof],
        },
        local_admin_subject_id: request.local_admin_subject_id.clone(),
        requested_scopes: request.requested_scopes,
        handle_attestation: None,
    };
    (ensure, challenge)
}

#[test]
fn ensure_binds_control_proof_to_challenge_and_beneficiary() {
    let (ensure, challenge) = bound_ensure();
    let created_at = challenge.created_at;
    assert!(
        ensure
            .validate_for_challenge_at(&challenge, created_at + jiff::SignedDuration::from_secs(1))
            .is_ok()
    );

    let mut transferred = ensure;
    transferred.local_admin_subject_id = core("did:webvh:zAttacker:attacker.example");
    assert!(
        transferred
            .validate_for_challenge_at(&challenge, created_at + jiff::SignedDuration::from_secs(1))
            .is_err()
    );
}

#[test]
fn receipt_digest_layers_are_non_recursive_and_verified() {
    let issued_at = "2026-07-27T12:00:00Z".parse::<Timestamp>().unwrap();
    let issuer_did = did("did:webvh:zService:service.example");
    let issuer = service(issuer_did.as_str());
    let mut receipt = OrganizationRegistrationReceipt {
        registration_receipt_id: "ak:organization_registration_receipt:placeholder".to_owned(),
        organization_id: core("did:webvh:zOrg:org.example"),
        organization_did: did("did:webvh:zOrg:org.example"),
        registration_generation: 1,
        version_id: "3-zQmPinnedVersion".to_owned(),
        log_head_digest: Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
        control_proof_kind: OrganizationControlProofKind::ResolvedVerificationMethod,
        control_key_digest: Hash::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
        local_admin_subject_id: core("did:webvh:zAdmin:admin.example"),
        delegated_scopes: vec![OrganizationRegistrationScope::OrganizationProfileManage],
        status: OrganizationRegistrationStatus::Active,
        issued_at,
        expires_at: issued_at + jiff::SignedDuration::from_hours((30) * 24),
        issuer_id: issuer,
        proof: payload_proof(
            issued_at,
            &DidUrl::new(format!("{issuer_did}#notary-key")).unwrap(),
        ),
    };
    receipt.registration_receipt_id = receipt.expected_receipt_id().unwrap();
    receipt.proof.payload_digest = Some(receipt.expected_payload_digest().unwrap());
    assert!(receipt.validate().is_ok());
    assert!(!receipt.proof_signing_bytes().unwrap().is_empty());

    receipt.proof.created_at += jiff::SignedDuration::from_secs(1);
    assert!(receipt.validate().is_err());
}

#[test]
fn challenge_replay_requires_the_committed_request_digest() {
    let issued_at = "2026-07-27T12:00:00Z".parse::<Timestamp>().unwrap();
    let issuer_did = did("did:webvh:zService:service.example");
    let issuer = service(issuer_did.as_str());
    let mut receipt = OrganizationRegistrationReceipt {
        registration_receipt_id: "ak:organization_registration_receipt:placeholder".to_owned(),
        organization_id: core("did:webvh:zOrg:org.example"),
        organization_did: did("did:webvh:zOrg:org.example"),
        registration_generation: 1,
        version_id: "3-zQmPinnedVersion".to_owned(),
        log_head_digest: Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
        control_proof_kind: OrganizationControlProofKind::ResolvedVerificationMethod,
        control_key_digest: Hash::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
        local_admin_subject_id: core("did:webvh:zAdmin:admin.example"),
        delegated_scopes: vec![OrganizationRegistrationScope::OrganizationProfileManage],
        status: OrganizationRegistrationStatus::Active,
        issued_at,
        expires_at: issued_at + jiff::SignedDuration::from_hours((30) * 24),
        issuer_id: issuer,
        proof: payload_proof(
            issued_at,
            &DidUrl::new(format!("{issuer_did}#notary-key")).unwrap(),
        ),
    };
    receipt.registration_receipt_id = receipt.expected_receipt_id().unwrap();
    receipt.proof.payload_digest = Some(receipt.expected_payload_digest().unwrap());
    let outcome = OrganizationRegistrationResponseBody {
        registration_receipt: receipt,
        created: true,
    };
    let committed = Hash::new(format!("sha256:{}", "d".repeat(64))).unwrap();
    let different = Hash::new(format!("sha256:{}", "e".repeat(64))).unwrap();
    let replay =
        organization_registration_replay_outcome(&committed, &committed, &outcome).unwrap();
    assert!(!replay.created);
    assert!(organization_registration_replay_outcome(&committed, &different, &outcome).is_err());
}

#[test]
fn high_risk_authorization_checks_current_generation_and_status() {
    let issued_at = "2026-07-27T12:00:00Z".parse::<Timestamp>().unwrap();
    let issuer_did = did("did:webvh:zService:service.example");
    let issuer = service(issuer_did.as_str());
    let mut receipt = OrganizationRegistrationReceipt {
        registration_receipt_id: "ak:organization_registration_receipt:placeholder".to_owned(),
        organization_id: core("did:webvh:zOrg:org.example"),
        organization_did: did("did:webvh:zOrg:org.example"),
        registration_generation: 1,
        version_id: "3-zQmPinnedVersion".to_owned(),
        log_head_digest: Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
        control_proof_kind: OrganizationControlProofKind::ResolvedVerificationMethod,
        control_key_digest: Hash::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
        local_admin_subject_id: core("did:webvh:zAdmin:admin.example"),
        delegated_scopes: vec![OrganizationRegistrationScope::OrganizationRealmEndorse],
        status: OrganizationRegistrationStatus::Active,
        issued_at,
        expires_at: issued_at + jiff::SignedDuration::from_hours((30) * 24),
        issuer_id: issuer,
        proof: payload_proof(
            issued_at,
            &DidUrl::new(format!("{issuer_did}#notary-key")).unwrap(),
        ),
    };
    receipt.registration_receipt_id = receipt.expected_receipt_id().unwrap();
    receipt.proof.payload_digest = Some(receipt.expected_payload_digest().unwrap());
    let now = issued_at + jiff::SignedDuration::from_hours((1) * 24);
    assert!(
        validate_organization_registration_authorization_at(
            &receipt,
            1,
            OrganizationRegistrationStatus::Active,
            now,
        )
        .is_ok()
    );
    assert!(
        validate_organization_registration_authorization_at(
            &receipt,
            2,
            OrganizationRegistrationStatus::Active,
            now,
        )
        .is_err()
    );
    assert!(
        validate_organization_registration_authorization_at(
            &receipt,
            1,
            OrganizationRegistrationStatus::Stale,
            now,
        )
        .is_err()
    );
    assert_eq!(next_organization_registration_generation(None).unwrap(), 1);
    assert_eq!(
        next_organization_registration_generation(Some(1)).unwrap(),
        2
    );
}

#[test]
fn embedded_organization_registration_fixture_has_19_typed_schema_cases() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/organization-registration-fixture.json",
    )
    .unwrap();
    assert_eq!(
        fixture
            .pointer("/runner/kind")
            .and_then(serde_json::Value::as_str),
        Some("json_schema_and_semantic_cases")
    );
    let cases = fixture["schema_validation_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 19);
    for case in cases {
        let instance = case["instance"].clone();
        let schema_ref = case["schema_ref"].as_str().unwrap();
        let schema_only_valid = case["schema_only_valid"].as_bool() == Some(true);
        let accepted = match schema_ref.rsplit('/').next().unwrap() {
            "OrganizationRegistrationChallenge" => {
                serde_json::from_value::<OrganizationRegistrationChallenge>(instance).is_ok()
            }
            "OrganizationRegistrationChallengeRequestBody" => {
                serde_json::from_value::<OrganizationRegistrationChallengeRequestBody>(instance)
                    .is_ok()
            }
            "OrganizationRegistrationEnsureRequestBody" => serde_json::from_value::<
                OrganizationRegistrationEnsureRequestBody,
            >(instance)
            .and_then(|body| {
                if schema_only_valid {
                    Ok(())
                } else {
                    body.validate()
                        .map_err(|error| serde_json::Error::io(std::io::Error::other(error)))
                }
            })
            .is_ok(),
            "OrganizationControlProof" => {
                serde_json::from_value::<OrganizationControlProof>(instance)
                    .and_then(|proof| {
                        if schema_only_valid {
                            Ok(())
                        } else {
                            proof.validate().map_err(|error| {
                                serde_json::Error::io(std::io::Error::other(error))
                            })
                        }
                    })
                    .is_ok()
            }
            "OrganizationRegistrationReceipt" => {
                // Fixture receipt ids, payload digests and JWS values are
                // explicit structural placeholders. Cryptographic and
                // lifecycle semantics are exercised by the focused tests
                // above rather than being silently treated as valid.
                serde_json::from_value::<OrganizationRegistrationReceipt>(instance).is_ok()
            }
            "OrganizationRegistrationResponseBody" => {
                serde_json::from_value::<OrganizationRegistrationResponseBody>(instance).is_ok()
            }
            other => panic!("unhandled organization registration fixture schema: {other}"),
        };
        assert_eq!(
            accepted,
            case["expect_valid"].as_bool().unwrap(),
            "typed schema drift in fixture case {}",
            case["case_id"]
        );
    }
}

fn rebind_proof_time(request: &mut OrganizationRegistrationEnsureRequestBody, at: Timestamp) {
    for proof in &mut request.control_proof.proofs {
        proof.created_at = at;
        let transcript = serde_json::json!({
            "context": ProofContextId::ORGANIZATION_REGISTRATION_CONTROL_PROOF_V1,
            "challenge_id": request.challenge_id,
            "organization_id": request.organization_id,
            "organization_did": request.organization_did,
            "local_admin_subject_id": request.local_admin_subject_id,
            "version_id": request.version_id,
            "log_head_digest": request.log_head_digest,
            "verification_method": proof.verification_method,
            "created_at": proof.created_at,
        });
        proof.payload_digest = Some(
            Hash::new(arkret_canonical::canonical::canonical_sha256(&transcript).unwrap()).unwrap(),
        );
    }
}

#[test]
fn ensure_classifies_time_scope_and_proof_rejections() {
    let (base, challenge) = bound_ensure();
    // The remote proof clock is compared to the verifier, independently of
    // the verifier's own challenge lifetime and strict expiry.
    let last_live = challenge.expires_at - jiff::SignedDuration::from_millis(1);
    for (cut, offset_ms, accepted) in [
        (challenge.created_at, -300_000, false),
        (challenge.created_at, -299_999, true),
        (challenge.created_at, 0, true),
        (last_live, -299_999, true),
        (last_live, 0, true),
        (last_live, 1, true),
        (last_live, 30_000, true),
        (last_live, 30_001, false),
    ] {
        let mut request = base.clone();
        rebind_proof_time(
            &mut request,
            cut + jiff::SignedDuration::from_millis(offset_ms),
        );
        let result = request.validate_for_challenge_at(&challenge, cut);
        if accepted {
            assert!(result.is_ok(), "offset {offset_ms}: {result:?}");
        } else {
            assert!(matches!(
                result,
                Err(OrganizationRegistrationValidationError::Challenge(_))
            ));
        }
    }
    let mut on_time = base.clone();
    rebind_proof_time(&mut on_time, challenge.expires_at);
    assert!(matches!(
        on_time.validate_for_challenge_at(&challenge, challenge.expires_at),
        Err(OrganizationRegistrationValidationError::Challenge(_))
    ));
    let mut altered = base.clone();
    altered.requested_scopes = vec![OrganizationRegistrationScope::OrganizationRealmEndorse];
    assert!(matches!(
        altered.validate_for_challenge_at(&challenge, challenge.created_at),
        Err(OrganizationRegistrationValidationError::Challenge(_))
    ));
    altered.requested_scopes.clear();
    assert!(matches!(
        altered.validate_for_challenge_at(&challenge, challenge.created_at),
        Err(OrganizationRegistrationValidationError::Request(_))
    ));
    let mut altered = base;
    altered.control_proof.proofs[0].payload_digest =
        Some(Hash::new(format!("sha256:{}", "5".repeat(64))).unwrap());
    assert!(matches!(
        altered.validate_for_challenge_at(&challenge, challenge.created_at),
        Err(OrganizationRegistrationValidationError::ControlProof(
            OrganizationControlProofKind::ResolvedVerificationMethod,
            _
        ))
    ));
}
