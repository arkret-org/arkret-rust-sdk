use serde::de::DeserializeOwned;
use serde_json::Value;

use super::*;
use crate::{
    AcceptedDeviceIssuePossessionProof, AcceptedDeviceIssuePossessionPurpose,
    AcceptedDevicePossessionProofContext, AcceptedDeviceRefreshPossessionProof,
    AcceptedDeviceRefreshPossessionPurpose, Base64UrlString, DidCoreId, DidUrl, RequestId,
    SessionGrantId,
};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_parts(1_776_000_000 + seconds, 0).unwrap()
}

fn hash(byte: char) -> Hash {
    Hash::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
}

fn account_id() -> AccountId {
    AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:ps.example").unwrap(),
    )
}

fn device_id() -> DeviceId {
    DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap()
}

fn authorize_event() -> EventId {
    EventId::from_event_digest(&hash('e')).unwrap()
}

fn accepted_commit_id() -> StreamCommitId {
    StreamCommitId::from_digest([9_u8; 32])
}

fn request() -> AccountDeviceRevocationAdmissionInput {
    AccountDeviceRevocationAdmissionInput {
        account_id: account_id(),
        device_id: device_id(),
        expected_device_authorize_event_id: None,
        expected_device_generation_ref: None,
        action_class: DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh,
        intent_digest: hash('a'),
        accepted_device_possession_proof: None,
        requested_at: at(0),
    }
}

fn receipt() -> AccountDeviceRevocationAdmissionRecord {
    AccountDeviceRevocationAdmissionRecord {
        account_id: account_id(),
        device_id: device_id(),
        target_device_authorize_event_id: Some(authorize_event()),
        target_device_generation_ref: Some(7),
        action_class: DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh,
        intent_digest: hash('a'),
        accepted_device_possession_proof_digest: None,
        decision: AccountDeviceRevocationAdmissionDecision::Allow,
        linearization_seq: 9,
        linearized_at: at(1),
        expires_at: at(31),
        accepted_commit_id: None,
    }
}

fn issue_possession_proof(intent_digest: Hash) -> AcceptedDevicePossessionProof {
    AcceptedDevicePossessionProof::Issue(AcceptedDeviceIssuePossessionProof {
        context: AcceptedDevicePossessionProofContext::V1,
        purpose: AcceptedDeviceIssuePossessionPurpose::SessionGrantIssue,
        request_id: RequestId::new("ak:request:01970000-0000-7000-8000-000000000021").unwrap(),
        account_subject: hash('b'),
        account_handoff_grant_digest: hash('c'),
        // Must bind the same account as `request()`: the holder's Station
        // is `ps.example`; `service.example` is only the proof audience.
        account_id: account_id(),
        device_id: device_id(),
        audience_id: DidCoreId::new("ak:did_core:web:service.example").unwrap(),
        holder_jkt: "A".repeat(43),
        session_intent_digest: intent_digest,
        issued_at: at(0),
        expires_at: at(300),
        verification_method: DidUrl::new("did:web:alice.example#device-1").unwrap(),
        signature: Base64UrlString::new(crate::base64url::base64url_encode([0u8; 64])).unwrap(),
    })
}

fn refresh_possession_proof(intent_digest: Hash) -> AcceptedDevicePossessionProof {
    AcceptedDevicePossessionProof::Refresh(AcceptedDeviceRefreshPossessionProof {
        context: AcceptedDevicePossessionProofContext::V1,
        purpose: AcceptedDeviceRefreshPossessionPurpose::SessionGrantRefresh,
        predecessor_session_grant_ref: crate::SessionGrantRef::new(
            DidCoreId::new("ak:did_core:web:authority.example").unwrap(),
            SessionGrantId::new("ak:session_grant:0190c6aa-1234-7000-8000-000000000001").unwrap(),
        ),
        account_id: account_id(),
        device_id: device_id(),
        audience_id: DidCoreId::new("ak:did_core:web:service.example").unwrap(),
        holder_jkt: "A".repeat(43),
        session_intent_digest: intent_digest,
        issued_at: at(0),
        expires_at: at(300),
        verification_method: DidUrl::new("did:web:alice.example#device-1").unwrap(),
        signature: Base64UrlString::new(crate::base64url::base64url_encode([0u8; 64])).unwrap(),
    })
}

/// Round-trip the value and hold it to the schema's closed member set and
/// its `required` list.
fn assert_schema_shape<T>(value: &T, required: &[&str])
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let encoded = serde_json::to_value(value).unwrap();
    let decoded: T = serde_json::from_value(encoded.clone()).unwrap();
    assert_eq!(&decoded, value, "the value must survive a serde round trip");

    let mut carried = encoded.clone();
    carried
        .as_object_mut()
        .unwrap()
        .insert("unexpected_member".to_owned(), Value::Bool(true));
    assert!(
        serde_json::from_value::<T>(carried).is_err(),
        "an unknown member must be rejected outright"
    );

    for member in required {
        let mut missing = encoded.clone();
        assert!(
            missing.as_object_mut().unwrap().remove(*member).is_some(),
            "the fixture must carry required member {member}"
        );
        assert!(
            serde_json::from_value::<T>(missing).is_err(),
            "required member {member} must not be omittable"
        );
    }
}

#[test]
fn every_denied_admission_decision_maps_to_its_device_error_code() {
    for (decision, code) in [
        (AccountDeviceRevocationAdmissionDecision::Allow, None),
        (
            AccountDeviceRevocationAdmissionDecision::RevocationPending,
            Some("device_revocation_pending"),
        ),
        (
            AccountDeviceRevocationAdmissionDecision::Revoked,
            Some("device_revoked"),
        ),
        (
            AccountDeviceRevocationAdmissionDecision::AuthorityMismatch,
            Some("device_unauthorized"),
        ),
        (
            AccountDeviceRevocationAdmissionDecision::GenerationMismatch,
            Some("device_generation_fenced"),
        ),
    ] {
        assert_eq!(
            decision.error_code().map(|code| code.as_str()),
            code,
            "{decision:?}"
        );
    }
}

#[test]
fn gate_request_matches_its_schema_shape() {
    assert_schema_shape(
        &request(),
        &[
            "account_id",
            "device_id",
            "action_class",
            "intent_digest",
            "requested_at",
        ],
    );

    let mut full = request();
    full.expected_device_authorize_event_id = Some(authorize_event());
    full.expected_device_generation_ref = Some(7);
    full.accepted_device_possession_proof =
        Some(issue_possession_proof(full.intent_digest.clone()));
    full.validate().unwrap();
    let encoded = serde_json::to_value(&full).unwrap();
    assert_eq!(
        serde_json::from_value::<AccountDeviceRevocationAdmissionInput>(encoded).unwrap(),
        full,
        "every optional member must survive a round trip too"
    );
}

#[test]
fn gate_receipt_matches_its_schema_shape() {
    assert_schema_shape(
        &receipt(),
        &[
            "account_id",
            "device_id",
            "action_class",
            "intent_digest",
            "decision",
            "linearization_seq",
            "linearized_at",
            "expires_at",
        ],
    );

    let mut revoked = receipt();
    revoked.decision = AccountDeviceRevocationAdmissionDecision::Revoked;
    revoked.target_device_authorize_event_id = None;
    revoked.target_device_generation_ref = None;
    revoked.accepted_commit_id = Some(accepted_commit_id());
    let encoded = serde_json::to_value(&revoked).unwrap();
    assert_eq!(
        serde_json::from_value::<AccountDeviceRevocationAdmissionRecord>(encoded).unwrap(),
        revoked,
        "the revoked branch must survive a round trip with its accepted commit"
    );
}

#[test]
fn gate_outcome_matches_its_schema_shape() {
    assert_schema_shape(
        &AccountDeviceRevocationAdmissionAssessment {
            admission_record: receipt(),
        },
        &["admission_record"],
    );
}

/// The deployment-internal authenticated channel supplies authenticity, so
/// the receipt shape is closed in both directions: either signature member
/// makes the whole receipt undeserializable rather than merely ignored.
#[test]
fn gate_receipt_rejects_any_carried_proof_member() {
    let base = serde_json::to_value(receipt()).unwrap();
    assert!(base.get("proof").is_none());
    assert!(base.get("verification_method").is_none());

    for (member, value) in [
        (
            "verification_method",
            serde_json::json!("did:web:ps.example#assertion-1"),
        ),
        (
            "proof",
            serde_json::json!({
                "kind": "detached_jws",
                "verification_method": "did:web:ps.example#assertion-1",
                "payload_digest": format!("sha256:{}", "a".repeat(64)),
                "created_at": "2026-04-12T00:00:01.000Z",
                "jws": "e30..c2ln"
            }),
        ),
    ] {
        let mut carried = base.clone();
        carried[member] = value;
        assert!(
            serde_json::from_value::<AccountDeviceRevocationAdmissionRecord>(carried).is_err(),
            "a receipt carrying {member} must be rejected outright"
        );
    }
}

#[test]
fn gate_receipt_binds_exact_request() {
    let request = request();
    let receipt = receipt();
    receipt.validate().unwrap();
    receipt.validate_for_request(&request).unwrap();
}

#[test]
fn gate_receipt_rejects_open_branch_or_stale_window() {
    let request = request();
    let mut invalid = receipt();
    invalid.accepted_commit_id = Some(accepted_commit_id());
    assert!(invalid.validate().is_err());
    assert!(invalid.validate_for_request(&request).is_err());

    let mut expired = receipt();
    expired.expires_at = expired.linearized_at;
    assert!(expired.validate().is_err());
    assert!(expired.validate_for_request(&request).is_err());

    let mut overlong = receipt();
    overlong.expires_at = overlong.linearized_at + SignedDuration::from_secs(31);
    assert!(overlong.validate().is_err());

    let mut stray_proof = receipt();
    stray_proof.action_class = DeviceRevocationDeniedAction::EventWrite;
    stray_proof.accepted_device_possession_proof_digest = Some(hash('e'));
    assert!(stray_proof.validate().is_err());
}

#[test]
fn request_generation_must_be_positive() {
    let mut invalid = request();
    invalid.expected_device_authorize_event_id = Some(authorize_event());
    invalid.expected_device_generation_ref = Some(0);
    assert!(invalid.validate().is_err());
}

#[test]
fn registration_issue_omits_the_expected_binding_and_every_other_action_class_requires_it() {
    let registration_issue = request();
    assert!(
        registration_issue
            .expected_device_authorize_event_id
            .is_none()
    );
    registration_issue.validate().unwrap();
    // Omission is not serialized, so the request cannot smuggle a null.
    let value = serde_json::to_value(&registration_issue).unwrap();
    assert!(value.get("expected_device_authorize_event_id").is_none());

    let mut write = request();
    write.action_class = DeviceRevocationDeniedAction::EventWrite;
    assert!(write.validate().is_err());
    write.expected_device_authorize_event_id = Some(authorize_event());
    write.expected_device_generation_ref = Some(7);
    write.validate().unwrap();

    let mut code_claim = request();
    code_claim.action_class = DeviceRevocationDeniedAction::DevicePairingCodeClaim;
    assert!(code_claim.validate().is_err());
    code_claim.expected_device_authorize_event_id = Some(authorize_event());
    code_claim.expected_device_generation_ref = Some(7);
    code_claim.validate().unwrap();
    assert_eq!(
        serde_json::to_value(code_claim.action_class).unwrap(),
        serde_json::json!("device_pairing_code_claim")
    );
    code_claim.accepted_device_possession_proof =
        Some(issue_possession_proof(code_claim.intent_digest.clone()));
    assert!(code_claim.validate().is_err());

    let mut half = request();
    half.expected_device_generation_ref = Some(7);
    assert!(half.validate().is_err());
}

#[test]
fn denied_action_text_is_its_wire_spelling() {
    for action in [
        DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh,
        DeviceRevocationDeniedAction::DevicePairingCodeClaim,
        DeviceRevocationDeniedAction::KeypackageClaim,
        DeviceRevocationDeniedAction::ToDeviceWrite,
        DeviceRevocationDeniedAction::EventWrite,
    ] {
        assert_eq!(
            serde_json::to_value(action).unwrap(),
            serde_json::json!(action.as_str())
        );
    }
}

#[test]
fn issue_and_refresh_share_one_action_class_distinguished_by_their_proof() {
    let registration = request();
    assert!(registration.is_session_grant_issue());
    registration.validate().unwrap();

    let mut returning = request();
    returning.accepted_device_possession_proof =
        Some(issue_possession_proof(returning.intent_digest.clone()));
    assert!(returning.is_session_grant_issue());
    returning.validate().unwrap();

    let mut mismatched = returning;
    mismatched.intent_digest = hash('d');
    assert!(mismatched.validate().is_err());

    let mut refresh = request();
    refresh.accepted_device_possession_proof =
        Some(refresh_possession_proof(refresh.intent_digest.clone()));
    assert!(!refresh.is_session_grant_issue());
    assert!(
        refresh.validate().is_err(),
        "a refresh must name the predecessor grant's exact device binding"
    );
    refresh.expected_device_authorize_event_id = Some(authorize_event());
    refresh.expected_device_generation_ref = Some(7);
    refresh.validate().unwrap();
}

#[test]
fn only_allow_carries_the_derived_binding() {
    let request = request();
    let allow = receipt();
    assert_eq!(
        allow.allowed_binding(),
        Some((&authorize_event(), 7u64)),
        "allow admits the origin-derived binding"
    );
    allow.validate_for_request(&request).unwrap();

    let mut mismatch = receipt();
    mismatch.decision = AccountDeviceRevocationAdmissionDecision::GenerationMismatch;
    assert!(
        mismatch.validate_for_request(&request).is_err(),
        "a mismatch that still discloses the derived binding is rejected"
    );

    mismatch.target_device_authorize_event_id = None;
    mismatch.target_device_generation_ref = None;
    mismatch.validate_for_request(&request).unwrap();
    assert!(mismatch.allowed_binding().is_none());

    let mut allow_without_binding = receipt();
    allow_without_binding.target_device_authorize_event_id = None;
    allow_without_binding.target_device_generation_ref = None;
    assert!(
        allow_without_binding
            .validate_for_request(&request)
            .is_err()
    );
}

#[test]
fn allow_must_answer_the_expected_binding_it_was_given() {
    let mut returning = request();
    returning.accepted_device_possession_proof =
        Some(issue_possession_proof(returning.intent_digest.clone()));
    returning.expected_device_authorize_event_id = Some(authorize_event());
    returning.expected_device_generation_ref = Some(6);
    returning.validate().unwrap();

    let mut upgraded = receipt();
    upgraded.accepted_device_possession_proof_digest = Some(
        returning
            .accepted_device_possession_proof
            .as_ref()
            .unwrap()
            .proof_digest()
            .unwrap(),
    );
    upgraded.validate().unwrap();
    assert!(
        upgraded.validate_for_request(&returning).is_err(),
        "an allow may not answer generation 6 with generation 7"
    );
}

#[test]
fn blocked_or_stale_receipts_admit_nothing() {
    let request = request();
    let outcome = AccountDeviceRevocationAdmissionAssessment {
        admission_record: receipt(),
    };
    assert_eq!(
        outcome.session_grant_admission(&request, at(2)).unwrap(),
        SessionGrantAdmission::Authorized {
            authorization_event_id: &authorize_event(),
            device_generation_ref: 7,
        }
    );
    assert!(
        outcome.session_grant_admission(&request, at(31)).is_err(),
        "a receipt at or past expires_at admits nothing"
    );

    for decision in [
        AccountDeviceRevocationAdmissionDecision::RevocationPending,
        AccountDeviceRevocationAdmissionDecision::Revoked,
        AccountDeviceRevocationAdmissionDecision::GenerationMismatch,
    ] {
        let mut blocked = receipt();
        blocked.decision = decision;
        blocked.target_device_authorize_event_id = None;
        blocked.target_device_generation_ref = None;
        if decision == AccountDeviceRevocationAdmissionDecision::Revoked {
            blocked.accepted_commit_id = Some(accepted_commit_id());
        }
        let outcome = AccountDeviceRevocationAdmissionAssessment {
            admission_record: blocked,
        };
        let admission = outcome.session_grant_admission(&request, at(2)).unwrap();
        assert!(matches!(admission, SessionGrantAdmission::Blocked { .. }));
    }
}

#[test]
fn authority_mismatch_requires_device_setup_and_never_issues_a_grant() {
    let request = request();
    let mut fresh = receipt();
    fresh.decision = AccountDeviceRevocationAdmissionDecision::AuthorityMismatch;
    fresh.target_device_authorize_event_id = None;
    fresh.target_device_generation_ref = None;
    let outcome = AccountDeviceRevocationAdmissionAssessment {
        admission_record: fresh,
    };
    assert_eq!(
        outcome.session_grant_admission(&request, at(2)).unwrap(),
        SessionGrantAdmission::DeviceSetupRequired
    );
}

fn pending_state() -> AccountDeviceRevocationPendingState {
    AccountDeviceRevocationPendingState {
        schema: DeviceRevocationStateSchema::V1,
        account_id: account_id(),
        device_id: device_id(),
        target_device_authorize_event_id: authorize_event(),
        target_device_generation_ref: 7,
        proposal_event_id: EventId::from_event_digest(&hash('f')).unwrap(),
        accepted_at: at(0),
        acceptance_sequence: 1,
        status: DeviceRevocationPendingStatus::RevocationPending,
        denied_actions: DEVICE_REVOCATION_DENIED_ACTIONS,
    }
}

fn revoked_state() -> AccountDeviceRevokedState {
    AccountDeviceRevokedState {
        schema: DeviceRevocationStateSchema::V1,
        account_id: account_id(),
        device_id: device_id(),
        target_device_authorize_event_id: authorize_event(),
        target_device_generation_ref: 7,
        proposal_event_id: EventId::from_event_digest(&hash('f')).unwrap(),
        accepted_at: at(0),
        acceptance_sequence: 1,
        status: DeviceRevokedStatus::Revoked,
        committed_at: at(5),
    }
}

fn rejected_state() -> AccountDeviceRevocationRejectedState {
    AccountDeviceRevocationRejectedState {
        schema: DeviceRevocationStateSchema::V1,
        account_id: account_id(),
        device_id: device_id(),
        target_device_authorize_event_id: authorize_event(),
        target_device_generation_ref: 7,
        proposal_event_id: EventId::from_event_digest(&hash('f')).unwrap(),
        accepted_at: at(0),
        acceptance_sequence: 1,
        status: DeviceRevocationRejectedStatus::RevocationRejected,
    }
}

#[test]
fn durable_records_match_their_schema_shape() {
    let common = [
        "schema",
        "account_id",
        "device_id",
        "target_device_authorize_event_id",
        "target_device_generation",
        "proposal_event_id",
        "accepted_at",
        "acceptance_sequence",
    ];
    let mut pending_required = common.to_vec();
    pending_required.extend(["status", "denied_actions"]);
    assert_schema_shape(&pending_state(), &pending_required);

    let mut rejected_required = common.to_vec();
    rejected_required.push("status");
    assert_schema_shape(&rejected_state(), &rejected_required);

    let mut revoked_required = common.to_vec();
    revoked_required.extend(["status", "committed_at"]);
    assert_schema_shape(&revoked_state(), &revoked_required);
}

#[test]
fn record_status_selects_the_branch_and_the_gate_excludes_rejections() {
    for (record, is_gate_relevant) in [
        (
            AccountDeviceRevocationRecord::Pending(pending_state()),
            true,
        ),
        (
            AccountDeviceRevocationRecord::Rejected(rejected_state()),
            false,
        ),
        (
            AccountDeviceRevocationRecord::Revoked(revoked_state()),
            true,
        ),
    ] {
        record.validate().unwrap();
        let encoded = serde_json::to_value(&record).unwrap();
        assert_eq!(
            serde_json::from_value::<AccountDeviceRevocationRecord>(encoded).unwrap(),
            record,
            "the status const must select the same branch on the way back"
        );
        assert_eq!(record.gate_record().is_some(), is_gate_relevant);
    }

    let gate = AccountDeviceRevocationGateRecord::Pending(pending_state());
    gate.validate().unwrap();
    assert!(gate.is_pending());
    assert!(!gate.is_revoked());
    assert!(
        serde_json::from_value::<AccountDeviceRevocationGateRecord>(
            serde_json::to_value(rejected_state()).unwrap()
        )
        .is_err(),
        "a rejected record is not a gate record"
    );
}

#[test]
fn durable_records_reject_inconsistent_selectors() {
    let mut zero_generation = pending_state();
    zero_generation.target_device_generation_ref = 0;
    assert!(zero_generation.validate().is_err());

    let mut zero_seq = pending_state();
    zero_seq.acceptance_sequence = 0;
    assert!(zero_seq.validate().is_err());

    let mut reordered = pending_state();
    reordered.denied_actions = [
        DeviceRevocationDeniedAction::EventWrite,
        DeviceRevocationDeniedAction::KeypackageClaim,
        DeviceRevocationDeniedAction::ToDeviceWrite,
        DeviceRevocationDeniedAction::DevicePairingCodeClaim,
        DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh,
    ];
    assert!(reordered.validate().is_err());

    let mut early_commit = revoked_state();
    early_commit.committed_at = at(-1);
    assert!(early_commit.validate().is_err());
}
