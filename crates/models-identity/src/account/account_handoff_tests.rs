use serde_json::json;

use super::*;

#[test]
fn account_binding_receipt_rejects_portable_proofs() {
    let now = Timestamp::now();
    let authority_did = Did::new("did:webvh:z6mkaccountauthority:auth.example").unwrap();
    let authority_core_id = project_did_to_core_id(&authority_did).unwrap();
    let principal_did = Did::new("did:webvh:z6mkprincipal:example.com").unwrap();
    let principal_core_id = project_did_to_core_id(&principal_did).unwrap();
    let receipt = AccountBindingReceipt {
        binding_state: AccountBindingState::Bound,
        binding_kind: AccountBindingKind::IdentityCreation,
        account_authority_id: authority_core_id,
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        principal_id: principal_core_id,
        did: principal_did,
        did_version_id: "1-fixture".to_owned(),
        control_key_digest: Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
        identity_creation_lease_id: "lease-fixture".to_owned(),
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
        proof: AccountHandoffAuthenticationProof {
            proof_kind: AccountHandoffAuthenticationProofKind::OidcCodeExchange,
            challenge: "challenge-0123456789".to_owned(),
            request_canonical_digest: Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
            audience_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            issuer_uri: "https://auth.example".to_owned(),
            client_id: "arkret-client".to_owned(),
            redirect_uri: "https://client.example/callback".to_owned(),
            state: "state-0123456789".to_owned(),
            nonce: "nonce-0123456789".to_owned(),
            authorization_code: "authorization-code".to_owned(),
            code_verifier: "v".repeat(43),
            signature: "signature-one".to_owned(),
        },
    }
}

#[test]
fn handoff_request_digest_omits_digest_and_signature_fields() {
    let first = realm_authority_handoff_request_body();
    let mut second = first.clone();
    second.proof.request_canonical_digest =
        Hash::new(format!("sha256:{}", "f".repeat(64))).unwrap();
    second.proof.signature = "signature-two".to_owned();

    assert_eq!(
        first.canonical_request_digest().unwrap(),
        second.canonical_request_digest().unwrap()
    );
    assert_ne!(
        first.proof.canonical_signing_bytes().unwrap(),
        second.proof.canonical_signing_bytes().unwrap()
    );
}

#[test]
fn account_handoff_outcome_enforces_canonical_allowlist() {
    let mut outcome = AccountHandoffResponseBody {
        request_id: realm_authority_handoff_request_body().request_id,
        account_handle: Handle::parse("alice:example.com").unwrap(),
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        preferred_locale: Some(arkret_locale::UiLocale::En),
        account_handoff_grant: "g".repeat(32),
        expires_at: Timestamp::now(),
        allowed_operations: ACCOUNT_HANDOFF_ALLOWED_OPERATIONS,
        binding: AccountHandoffBinding::IdentityCreationBusy {
            retry_after_ms: 1,
            expires_at: Timestamp::now(),
        },
    };
    outcome.validate().unwrap();

    outcome.allowed_operations.swap(0, 1);
    assert!(outcome.validate().is_err());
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
        allowed_operations: ACCOUNT_HANDOFF_ALLOWED_OPERATIONS,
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
        allowed_operations: ACCOUNT_HANDOFF_ALLOWED_OPERATIONS,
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
        identity_creation_lease_id: "lease-fixture".to_owned(),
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
        identity_creation_lease_id: "lease-fixture".to_owned(),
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

#[test]
fn onboarding_state_is_a_closed_server_goal_projection() {
    let did = Did::new("did:webvh:z6mkfixture:example.com").unwrap();
    let snapshot = AccountOnboardingState {
        handoff_request_id: realm_authority_handoff_request_body().request_id,
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        observed_at: Timestamp::now(),
        binding: AccountHandoffBinding::Bound {
            principal_id: project_did_to_core_id(&did).unwrap(),
            did,
        },
        goal: AccountOnboardingGoal::CompleteIdentity,
    };

    snapshot.validate().unwrap();
    let wire = serde_json::to_value(snapshot).unwrap();
    assert_eq!(wire["goal"]["goal"], "complete_identity");
    assert!(wire["binding"]["did"].is_string());
}

#[test]
fn bound_onboarding_rejects_a_core_and_did_mismatch() {
    let alice = Did::new("did:webvh:z6mkalice:alice.example").unwrap();
    let snapshot = AccountOnboardingState {
        handoff_request_id: realm_authority_handoff_request_body().request_id,
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        observed_at: Timestamp::now(),
        binding: AccountHandoffBinding::Bound {
            principal_id: project_did_to_core_id(&alice).unwrap(),
            did: Did::new("did:webvh:z6mkbob:bob.example").unwrap(),
        },
        goal: AccountOnboardingGoal::CompleteIdentity,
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
    let outcome = AccountRequestErasureResponseBody {
        request_id: RequestId::new("ak:request:0196419b-0000-7000-8000-00000000000a").unwrap(),
        principal_id: DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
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
    let parsed: AccountRequestErasureResponseBody = serde_json::from_value(wire).unwrap();
    assert_eq!(parsed, outcome);
}

/// A window that does not end after `recorded_at` grants nothing, so it is
/// a malformed acceptance rather than a zero-length window.
#[test]
fn acceptance_outcome_rejects_a_window_that_does_not_outlast_recording() {
    let recorded_at = Timestamp::from_millisecond(1_775_000_000_000).ok().unwrap();
    let outcome = AccountRequestErasureResponseBody {
        request_id: RequestId::new("ak:request:0196419b-0000-7000-8000-00000000000b").unwrap(),
        principal_id: DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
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
