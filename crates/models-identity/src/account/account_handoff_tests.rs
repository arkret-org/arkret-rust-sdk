use serde_json::json;

use super::*;

#[test]
fn account_subject_matches_the_registered_digest_transcript() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/canonical-json-digest-kat-fixture.json",
    )
    .unwrap();
    let case = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "account_subject")
        .unwrap();
    let transcript = &case["transcript"];
    let issuer = DidCoreId::new(transcript["issuer_id"].as_str().unwrap()).unwrap();
    let key = transcript["authentication_row_key"].as_str().unwrap();
    assert_eq!(
        account_subject_digest(&issuer, key).unwrap().as_str(),
        case["expected_digest"].as_str().unwrap()
    );
}

#[test]
fn account_binding_receipt_rejects_portable_proofs() {
    let now = Timestamp::now();
    let authority_did = Did::new("did:webvh:z6mkaccountauthority:auth.example").unwrap();
    let authority_core_id = project_did_to_core_id(&authority_did).unwrap();
    let principal_did = Did::new("did:webvh:z6mkprincipal:example.com").unwrap();
    let principal_core_id = project_did_to_core_id(&principal_did).unwrap();
    let receipt = AccountBindingReceipt {
        binding_kind: AccountBindingKind::IdentityCreation,
        account_authority_id: authority_core_id,
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        principal_id: principal_core_id,
        did: principal_did,
        did_version_id: "1-fixture".to_owned(),
        control_key_digest: Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
        identity_creation_lease_handle: "lease-fixture".to_owned(),
        lease_fence: 1,
        operation_status: IdentityCreationOperationStatus::Accepted,
        registration_anchor_digest: Hash::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
        issued_at: now,
    };
    receipt.validate_shape().unwrap();
    let mut value = serde_json::to_value(&receipt).unwrap();
    value["proof"] = serde_json::json!({});
    assert!(serde_json::from_value::<AccountBindingReceipt>(value).is_err());
}

fn realm_authority_handoff_request_body() -> AccountHandoffRequestBody {
    AccountHandoffRequestBody {
        request_id: RequestId::new("ak:request:019b0000-0000-7000-8000-000000000001").unwrap(),
        proof_kind: AccountHandoffAuthenticationProofKind::OidcCodeExchange,
        challenge: "challenge-0123456789".to_owned(),
        audience_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        issuer_uri: "https://auth.example".to_owned(),
        client_id: "arkret-client".to_owned(),
        redirect_uri: "https://client.example/callback".to_owned(),
        state: "state-0123456789".to_owned(),
        nonce: "nonce-0123456789".to_owned(),
        authorization_code: "authorization-code".to_owned(),
        code_verifier: "v".repeat(43),
    }
}

#[test]
fn handoff_http_digest_covers_the_flat_complete_request() {
    let body = realm_authority_handoff_request_body();
    body.validate().unwrap();
    let mut value = serde_json::to_value(&body).unwrap();
    let digest = body.canonical_request_digest().unwrap();
    assert_eq!(value.as_object().unwrap().len(), 11);
    assert!(value.get("proof").is_none());
    assert_eq!(
        digest.as_str(),
        arkret_canonical::canonical::canonical_sha256(&value).unwrap()
    );
    for key in value.as_object().unwrap().keys() {
        let mut truncated = value.clone();
        truncated.as_object_mut().unwrap().remove(key);
        assert_ne!(
            digest.as_str(),
            arkret_canonical::canonical::canonical_sha256(&truncated).unwrap()
        );
        assert!(serde_json::from_value::<AccountHandoffRequestBody>(truncated).is_err());
    }
    let mut changed = body.clone();
    changed.authorization_code.push('2');
    assert_ne!(digest, changed.canonical_request_digest().unwrap());
    let mut embedded = value.clone();
    embedded["signature"] = json!("unsupported");
    assert!(serde_json::from_value::<AccountHandoffRequestBody>(embedded).is_err());
    value["proof"] = serde_json::json!({});
    assert!(serde_json::from_value::<AccountHandoffRequestBody>(value).is_err());
}

#[test]
fn account_handoff_outcome_enforces_canonical_allowlist() {
    let outcome = AccountHandoffResponseBody {
        request_id: realm_authority_handoff_request_body().request_id,
        account_handle: Handle::parse("alice:example.com").unwrap(),
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        preferred_locale: Some(arkret_locale::UiLocale::En),
        account_handoff_grant: "g".repeat(32),
        expires_at: Timestamp::now(),
        binding: AccountHandoffBinding::IdentityCreationBusy {
            retry_after_ms: 1,
            expires_at: Timestamp::now(),
        },
    };
    outcome.validate().unwrap();

    let mut wire = serde_json::to_value(&outcome).unwrap();
    wire["allowed_operations"] = serde_json::json!(ACCOUNT_HANDOFF_ALLOWED_OPERATIONS);
    assert!(serde_json::from_value::<AccountHandoffResponseBody>(wire).is_err());
}

#[test]
fn account_handoff_request_rejects_unknown_fields() {
    let mut value = serde_json::to_value(realm_authority_handoff_request_body()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("recovery_secret".to_owned(), json!("must-not-pass"));
    assert!(serde_json::from_value::<AccountHandoffRequestBody>(value).is_err());
}

#[test]
fn account_handoff_outcome_requires_canonical_account_handle() {
    let outcome = AccountHandoffResponseBody {
        request_id: realm_authority_handoff_request_body().request_id,
        account_handle: Handle::parse("alice:example.com").unwrap(),
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        preferred_locale: Some(arkret_locale::UiLocale::Zh),
        account_handoff_grant: "g".repeat(32),
        expires_at: Timestamp::now(),
        binding: AccountHandoffBinding::IdentityCreationBusy {
            retry_after_ms: 1,
            expires_at: Timestamp::now(),
        },
    };
    let mut value = serde_json::to_value(outcome).unwrap();
    value.as_object_mut().unwrap().remove("account_handle");
    assert!(serde_json::from_value::<AccountHandoffResponseBody>(value.clone()).is_err());

    value
        .as_object_mut()
        .unwrap()
        .insert("account_handle".to_owned(), json!("not-a-canonical-handle"));
    assert!(serde_json::from_value::<AccountHandoffResponseBody>(value).is_err());
}

#[test]
fn account_handoff_locale_is_private_typed_metadata() {
    let outcome = AccountHandoffResponseBody {
        request_id: realm_authority_handoff_request_body().request_id,
        account_handle: Handle::parse("alice:example.com").unwrap(),
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        preferred_locale: Some(arkret_locale::UiLocale::En),
        account_handoff_grant: "g".repeat(32),
        expires_at: Timestamp::now(),
        binding: AccountHandoffBinding::IdentityCreationBusy {
            retry_after_ms: 1,
            expires_at: Timestamp::now(),
        },
    };
    let value = serde_json::to_value(&outcome).unwrap();
    assert_eq!(value["preferred_locale"], "en");

    let mut unsupported = value;
    unsupported["preferred_locale"] = json!("fr");
    assert!(serde_json::from_value::<AccountHandoffResponseBody>(unsupported).is_err());
}

#[test]
fn identity_creation_lease_state_is_the_closed_onboarding_authority() {
    let mut lease = IdentityCreationLease {
        identity_creation_lease_handle: "lease-fixture".to_owned(),
        fence: 1,
        state: IdentityCreationLeaseState::Active,
        expires_at: Timestamp::now() + jiff::SignedDuration::from_mins(15),
        reserved_identity: None,
    };
    lease.validate().unwrap();
    assert_eq!(
        lease.allowed_goals(),
        &[IdentityCreationGoal::CompleteIdentity]
    );

    lease.state = IdentityCreationLeaseState::Reserved;
    assert!(lease.validate().is_err());
}

#[test]
fn pcr_acceptance_removes_the_provisional_abandonment_goal() {
    let lease = IdentityCreationLease {
        identity_creation_lease_handle: "lease-fixture".to_owned(),
        fence: 1,
        state: IdentityCreationLeaseState::PcrAccepted,
        expires_at: Timestamp::now() + jiff::SignedDuration::from_mins(15),
        reserved_identity: None,
    };
    assert_eq!(
        lease.allowed_goals(),
        &[IdentityCreationGoal::CompleteIdentity]
    );
    assert!(
        lease
            .required_local_artifacts(IdentityCreationGoal::AbandonProvisionalIdentity)
            .is_err()
    );
}

fn sample_current_endpoint_auth_bundle(
    principal_id: &DidCoreId,
) -> arkret_wire::EndpointAuthBundle {
    let station_id = DidCoreId::new("ak:did_core:webvh:z6mkfixtureps").unwrap();
    let account_id = arkret_wire::AccountId::new(principal_id.clone(), station_id);
    let device_id =
        arkret_wire::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
    let issued_at: Timestamp = "2026-08-01T00:00:00.000Z".parse().unwrap();
    let zero_digest = Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap();
    let sig = arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap();
    let key32 =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([7u8; 32])).unwrap();
    let hpke32 =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([11u8; 32])).unwrap();
    let trust_algorithm = arkret_wire::generated::HPKE_SUITES[2].canonical_id;
    arkret_wire::EndpointAuthBundle {
        account_id: account_id.clone(),
        did_webvh_control_proof: arkret_wire::ResolutionMethodHistoryEvidence::WebvhLog {
            boundary: arkret_wire::ResolutionMethodEvidenceBoundary {
                from_method_history_head: "fixture-head".into(),
                to_method_history_head: "fixture-head".into(),
                from_version_id: "1-fixture".into(),
                to_version_id: "1-fixture".into(),
            },
            evidence: arkret_wire::DidBindingEvidenceReceipt {
                kind: arkret_wire::DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "webvh".into(),
                document_digest: zero_digest.clone(),
                method_proofs: vec![arkret_wire::DidBindingMethodProof {
                    kind: arkret_wire::DidBindingMethodProofKind::WebvhLog,
                    history_head: "fixture-head".into(),
                    witnesses: vec![],
                    witness_proofs_digest: zero_digest.clone(),
                }],
            },
            log_entries: vec![
                serde_json::from_value(serde_json::json!({
                    "versionId": "1-fixture",
                    "versionTime": "2026-08-01T00:00:00.000Z",
                    "parameters": {"method": "did:webvh:1.0"},
                    "state": {"id": "did:webvh:z6mkfixture:example.com"},
                    "proof": [{"type": "DataIntegrityProof"}]
                }))
                .unwrap(),
            ],
            witness_records: vec![],
        },
        generation_entries: vec![arkret_wire::EndpointGenerationEntry {
            certificate: arkret_wire::AccountGenerationCert {
                account_id,
                device_generation: 1,
                anchor_device_id: device_id,
                anchor_signing_key: key32,
                anchor_hpke_key: hpke32,
                anchor_algorithms: vec!["Ed25519".to_owned(), trust_algorithm.to_owned()],
                initial_recovery_policy: arkret_wire::EndpointRecoveryPolicyCore {
                    policy_revision: 1,
                    policy_digest: zero_digest,
                    custody_mode: arkret_wire::EndpointCustodyMode::SelfCustodial,
                    methods: vec![],
                    cooldown_ms: 0,
                    not_before: issued_at,
                    expires_at: None,
                },
                previous_generation_cert_digest: None,
                previous_policy_digest: None,
                issued_at,
                anchor_device_pop_signature: sig.clone(),
                authority_proof: arkret_wire::EndpointAuthorityProof {
                    method: arkret_wire::EndpointAuthorityMethod::DidRoot,
                    signer_kids: vec![
                        arkret_wire::DidUrl::new("did:webvh:z6mkfixture:example.com#root-1")
                            .unwrap(),
                    ],
                    device_witnesses: vec![],
                    recovery_service_audience: None,
                    signatures: vec![sig],
                },
            },
            policy_updates: vec![],
        }],
        capability_certificates: vec![],
        service_resolutions: vec![],
    }
}

#[test]
fn onboarding_state_is_a_closed_server_goal_projection() {
    let did = Did::new("did:webvh:z6mkfixture:example.com").unwrap();
    let principal_id = project_did_to_core_id(&did).unwrap();
    let bundle = sample_current_endpoint_auth_bundle(&principal_id);
    let snapshot = AccountOnboardingState {
        handoff_request_id: realm_authority_handoff_request_body().request_id,
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        observed_at: Timestamp::now(),
        binding: AccountHandoffBinding::Bound {
            principal_id,
            did,
            principal_control_realm_id: arkret_wire::RealmId::new(
                "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD",
            )
            .unwrap(),
        },
        goal: AccountOnboardingGoal::CompleteIdentity,
        current_endpoint_auth_bundle: Some(bundle),
    };

    snapshot.validate().unwrap();
    let mut missing_bundle = snapshot.clone();
    missing_bundle.current_endpoint_auth_bundle = None;
    assert!(missing_bundle.validate().is_err());

    let wire = serde_json::to_value(snapshot).unwrap();
    assert_eq!(wire["goal"], "complete_identity");
    let mut nested = wire.clone();
    nested["goal"] = serde_json::json!({"goal": "complete_identity"});
    assert!(serde_json::from_value::<AccountOnboardingState>(nested).is_err());
    assert!(wire["binding"]["did"].is_string());
    let mut old = wire["binding"].clone();
    old.as_object_mut()
        .unwrap()
        .remove("principal_control_realm_id")
        .unwrap();
    assert!(serde_json::from_value::<AccountHandoffBinding>(old).is_err());
    assert!(wire["current_endpoint_auth_bundle"].is_object());
}

#[test]
fn bound_onboarding_rejects_a_core_and_did_mismatch() {
    let alice = Did::new("did:webvh:z6mkalice:alice.example").unwrap();
    let alice_id = project_did_to_core_id(&alice).unwrap();
    let snapshot = AccountOnboardingState {
        handoff_request_id: realm_authority_handoff_request_body().request_id,
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        observed_at: Timestamp::now(),
        binding: AccountHandoffBinding::Bound {
            principal_control_realm_id: arkret_wire::RealmId::new(
                "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD",
            )
            .unwrap(),
            principal_id: alice_id.clone(),
            did: Did::new("did:webvh:z6mkbob:bob.example").unwrap(),
        },
        goal: AccountOnboardingGoal::CompleteIdentity,
        current_endpoint_auth_bundle: Some(sample_current_endpoint_auth_bundle(&alice_id)),
    };

    let error = snapshot.validate().unwrap_err();
    assert!(error.to_string().contains("does not project"));
}

/// `account-lifecycle.md` section 8.1 says the acceptance outcome omits
/// `withdrawal_window_ends_at` when the deployment grants no withdrawal
/// window, and the schema keeps it out of `required`. The type must
/// therefore round-trip a response that leaves the field out.
#[test]
fn acceptance_outcome_round_trips_without_a_withdrawal_window() {
    let outcome = ErasureApplication {
        request_id: RequestId::new("ak:request:0196419b-0000-7000-8000-00000000000a").unwrap(),
        account_id: arkret_wire::AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ),
        retention_expires_at: Timestamp::from_millisecond(1_775_000_100_000).unwrap(),
        // Canonical timestamps carry millisecond precision, so the
        // fixture is pinned to a whole millisecond: a `now()` with
        // sub-millisecond digits would fail the round-trip on the
        // serializer's truncation rather than on the field's optionality.
        recorded_at: Timestamp::from_millisecond(1_775_000_000_000).ok().unwrap(),
        withdrawal_window_ends_at: None,
    };
    outcome.validate().unwrap();
    let wire = serde_json::to_value(&outcome).unwrap();
    assert!(wire.get("withdrawal_window_ends_at").is_none());
    let parsed: ErasureApplication = serde_json::from_value(wire).unwrap();
    assert_eq!(parsed, outcome);
}

/// A window that does not end after `recorded_at` grants nothing, so it is
/// a malformed acceptance rather than a zero-length window.
#[test]
fn acceptance_outcome_rejects_a_window_that_does_not_outlast_recording() {
    let recorded_at = Timestamp::from_millisecond(1_775_000_000_000).ok().unwrap();
    let outcome = ErasureApplication {
        request_id: RequestId::new("ak:request:0196419b-0000-7000-8000-00000000000b").unwrap(),
        account_id: arkret_wire::AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ),
        retention_expires_at: Timestamp::from_millisecond(1_775_000_100_000).unwrap(),
        recorded_at,
        withdrawal_window_ends_at: Some(recorded_at),
    };
    outcome.validate().unwrap_err();
}

#[test]
fn public_progress_never_implies_recovery_key_possession_or_user_memory() {
    for state in [
        IdentityCreationRecoveryKeyState::Unavailable,
        IdentityCreationRecoveryKeyState::GeneratedPendingConfirmation,
        IdentityCreationRecoveryKeyState::RecoveredPendingConfirmation,
    ] {
        assert!(!state.can_control_identity());
    }
    assert!(
        IdentityCreationRecoveryKeyState::GeneratedLocallyValidatedDurable.can_control_identity()
    );
    assert!(IdentityCreationRecoveryKeyState::ExistingValidatedDurable.can_control_identity());
}
