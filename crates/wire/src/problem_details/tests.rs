use serde_json::json;

use super::*;

#[test]
fn human_approval_details_are_closed_and_round_trip_through_the_problem() {
    let details = AgentHumanApprovalProblemExtensions::new("approval-opaque-01").unwrap();
    let envelope =
        Problem::claim_required_human_approval("controller approval required", details.clone());

    assert_eq!(
        envelope.code(),
        crate::error_codes::ErrorCode::CLAIM_REQUIRED
    );
    assert_eq!(
        envelope.agent_human_approval_details().unwrap(),
        Some(details)
    );
    assert_eq!(
        serde_json::to_value(&envelope).unwrap(),
        json!({
            "type": "https://arkret.org/problems/claim_required",
            "title": "Claim required", "recovery_class": "await_external_gate",
            "status": 403,
            "detail": "controller approval required",
            "reason_code": "human_approval_required",
            "approval_request_handle": "approval-opaque-01",
        })
    );
    assert_eq!(envelope.detail, "controller approval required");
}

#[test]
fn human_approval_details_reject_invalid_shapes() {
    for invalid in [
        json!({"approval_request_handle": "approval-opaque-01"}),
        json!({"reason_code": "human_approval_required"}),
        json!({
            "reason_code": "different_reason",
            "approval_request_handle": "approval-opaque-01",
        }),
        json!({
            "reason_code": "human_approval_required",
            "approval_request_handle": "",
        }),
        json!({
            "reason_code": "human_approval_required",
            "approval_request_handle": "contains a space",
        }),
        json!({
            "reason_code": "human_approval_required",
            "approval_request_handle": "a".repeat(129),
        }),
        json!({
            "reason_code": "human_approval_required",
            "approval_request_handle": "approval-opaque-01",
            "captcha": "not-allowed",
        }),
    ] {
        assert!(serde_json::from_value::<AgentHumanApprovalProblemExtensions>(invalid).is_err());
    }
}

#[test]
fn typed_accessor_ignores_non_claim_required_details() {
    let envelope = Problem::from_code("failed_precondition", "different error")
        .with_extension("reason_code", json!("human_approval_required"))
        .with_extension("approval_request_handle", json!("approval-opaque-01"));

    assert_eq!(envelope.agent_human_approval_details().unwrap(), None);
}

#[test]
fn a_problem_built_from_a_registered_code_takes_the_registry_status() {
    let envelope = Problem::from_code("capability_denied", "session grant is revoked")
        .with_instance("ak:request:test")
        .with_retry_after_ms(None);

    assert_eq!(
        serde_json::to_value(envelope).unwrap(),
        json!({
            "type": "https://arkret.org/problems/capability_denied",
            "title": "Capability denied", "recovery_class": "fail_terminal_no_retry",
            "status": 403,
            "detail": "session grant is revoked",
            "instance": "ak:request:test"
        })
    );
}

#[test]
fn account_stale_continuation_is_typed_exact_and_not_a_new_cut() {
    let after = "ak:cursor:account-backfill";
    let problem = Problem::account_revision_stale(
        "recoverable lag",
        AccountRevisionStaleProblemExtensions::new(after).unwrap(),
    )
    .with_extension("future_hint", json!(true));
    let details = problem.account_revision_stale_details().unwrap().unwrap();
    details.validate_after(after).unwrap();
    assert!(details.validate_after("ak:cursor:YW5vdGhlci1jdXQ").is_err());
    assert_eq!(details.continuation_cursor(), after);
    let mut wrong_status = problem;
    wrong_status.status = 400;
    assert!(wrong_status.account_revision_stale_details().is_err());
    let wrong_code = Problem::from_code("cas_conflict", "not recovery")
        .with_extension("continuation_cursor", json!(after));
    assert!(
        wrong_code
            .account_revision_stale_details()
            .unwrap()
            .is_none()
    );
    assert!(
        Problem::from_code("revision_stale", "missing recovery")
            .account_revision_stale_details()
            .is_err()
    );
    for token in [
        "",
        "ak:cursor:",
        "ak:cursor:with space",
        "ak:cursor:with+plus",
    ] {
        assert!(AccountRevisionStaleProblemExtensions::new(token).is_err());
    }
    assert!(
        AccountRevisionStaleProblemExtensions::new(format!("ak:cursor:{}", "a".repeat(5462)))
            .is_ok()
    );
    assert!(
        AccountRevisionStaleProblemExtensions::new(format!("ak:cursor:{}", "a".repeat(5463)))
            .is_err()
    );
}

#[test]
fn a_problem_decodes_the_rfc_9457_wire() {
    let decoded = serde_json::from_value::<Problem>(json!({
        "type": "https://arkret.org/problems/not_found",
        "title": "Not found", "recovery_class": "fail_terminal_no_retry",
        "status": 404,
        "detail": "not found",
        "instance": "ak:request:test",
        "reason_code": "hidden"
    }))
    .unwrap();
    assert_eq!(decoded.code(), "not_found");
    assert_eq!(decoded.instance.as_deref(), Some("ak:request:test"));
    assert_eq!(decoded.extensions["reason_code"], "hidden");
}

#[test]
fn problem_rejects_invalid_core_fields_in_both_directions() {
    let original = json!({
        "type": "https://arkret.org/problems/not_found",
        "title": "Not found", "recovery_class": "fail_terminal_no_retry", "status": 404, "detail": "not found",
    });
    for (member, invalid) in [
        ("type", json!("not_found")),
        (
            "type",
            json!("https://elsewhere.example/problems/not_found"),
        ),
        ("status", json!(200)),
        ("status", json!(600)),
        ("title", json!("")),
        ("title", json!("x".repeat(161))),
        ("detail", json!("x".repeat(4097))),
        ("instance", Value::Null),
        ("retry_after_ms", json!(0)),
    ] {
        let mut bad = original.clone();
        bad[member] = invalid;
        assert!(serde_json::from_value::<Problem>(bad).is_err(), "{member}");
    }
    let mut problem = Problem::try_new("not_found", 404, "missing").unwrap();
    problem.status = 200;
    assert!(serde_json::to_value(problem).is_err());
    assert!(Problem::try_new("https://example.com/error", 404, "missing").is_err());
}

#[test]
fn unknown_error_code_fails_closed() {
    let problem = Problem::from_code("vendor_remote_error", "remote failure");

    assert_eq!(problem.error_code(), Some(crate::ErrorCode::InternalError));
    assert_eq!(problem.code(), "internal_error");
    assert_eq!(problem.status, 500);
}

fn session_grant_id() -> crate::SessionGrantId {
    crate::SessionGrantId::new("ak:session_grant:0190c6aa-1234-7000-8000-000000000001").unwrap()
}

#[test]
fn session_grant_replay_details_are_code_gated_and_closed() {
    let expired = Problem::session_grant_replay_expired(
        "recorded grant expired",
        SessionGrantReplayExpiredProblemExtensions::new(session_grant_id()),
    );
    let details = expired
        .session_grant_replay_expired_details()
        .unwrap()
        .unwrap();
    assert_eq!(details.session_grant_id(), &session_grant_id());
    assert_eq!(details.state(), "expired");
    assert_eq!(
        expired.session_grant_replay_terminal_details().unwrap(),
        None
    );

    let terminal = Problem::session_grant_replay_terminal(
        "recorded grant is terminal",
        SessionGrantReplayTerminalProblemExtensions::new(
            session_grant_id(),
            SessionGrantReplayTerminalState::Superseded,
        ),
    );
    for (problem, status, wrong_status, wrong_state) in [
        (&expired, 410, 409, "revoked"),
        (&terminal, 409, 410, "expired"),
    ] {
        let value = serde_json::to_value(problem).unwrap();
        assert_eq!(value["status"], status);
        assert_eq!(
            serde_json::from_value::<Problem>(value.clone()).unwrap(),
            *problem
        );
        for (key, replacement) in [
            ("status", json!(wrong_status)),
            ("state", json!(wrong_state)),
            ("session_grant_id", json!(null)),
            ("retry_after_ms", json!(100)),
        ] {
            let mut invalid = value.clone();
            invalid[key] = replacement;
            assert!(serde_json::from_value::<Problem>(invalid).is_err());
        }
    }
    assert_eq!(
        terminal
            .session_grant_replay_terminal_details()
            .unwrap()
            .unwrap()
            .state(),
        SessionGrantReplayTerminalState::Superseded
    );

    for invalid in [
        json!({"session_grant_id": session_grant_id(), "state": "revoked", "extra": true}),
        json!({"session_grant_id": session_grant_id(), "state": "active"}),
        json!({"state": "expired"}),
    ] {
        assert!(
            serde_json::from_value::<SessionGrantReplayExpiredProblemExtensions>(invalid).is_err()
        );
    }
}

#[test]
fn replay_indeterminate_never_fabricates_terminal_details() {
    let envelope = Problem::from_code(
        crate::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
        "replay record no longer decidable",
    )
    .with_extension("session_grant_id", json!(session_grant_id()))
    .with_extension("state", json!("revoked"));
    assert!(envelope.validate().is_err());

    assert_eq!(
        envelope.session_grant_replay_expired_details().unwrap(),
        None
    );
    assert_eq!(
        envelope.session_grant_replay_terminal_details().unwrap(),
        None
    );
}

#[test]
fn expired_predecessor_and_signature_window_require_distinct_recovery() {
    let mut expired = Problem::from_code("auth_expired", "predecessor expired");
    expired.recovery_class = RecoveryClass::ReauthenticateOrRecover;
    assert!(expired.validate().is_ok());
    let mut signature = Problem::from_code("signature_window_invalid", "new signature required");
    assert_eq!(signature.recovery_class, RecoveryClass::RefreshAuthAndRetry);
    assert!(signature.validate().is_ok());
    signature.recovery_class = RecoveryClass::ReauthenticateOrRecover;
    assert!(signature.validate().is_err());
}

#[test]
fn a_registered_reason_projects_the_same_class_as_its_typed_constructor() {
    let from_reason = Problem::from_code("mls_activation_required", "waiting for admission");
    let from_base = Problem::from_code("failed_precondition", "waiting for admission")
        .with_extension("reason_code", serde_json::json!("mls_activation_required"));
    assert_eq!(from_reason.recovery_class, from_base.recovery_class);
    from_base.validate().unwrap();
    assert_eq!(
        from_base.recovery_class,
        crate::RecoveryClass::AwaitExternalGate
    );
    for reason in ["epoch_mismatch", "commit_revision_mismatch"] {
        let mut problem = from_base
            .clone()
            .with_extension("reason_code", json!(reason));
        problem.validate().unwrap();
        assert_eq!(
            problem.recovery_class,
            crate::RecoveryClass::ResyncStateAndRebase
        );
        problem.recovery_class = from_base.recovery_class;
        assert!(problem.validate().is_err());
    }
}

#[test]
fn approval_shortfall_binds_counts_without_disclosing_the_roster() {
    let action = crate::CapabilityActionId::StrandMove;
    let mut p = crate::Problem::approval_shortfall(action, 2, 1).unwrap();
    assert_eq!(p.diagnostic_code(), "approval_required");
    assert_eq!(p.error_code(), Some(crate::ErrorCode::ClaimRequired));
    assert_eq!(p.recovery_class, crate::RecoveryClass::AwaitExternalGate);
    for (required, counted) in [(0, 0), (2, 2), (9, 1)] {
        assert!(crate::Problem::approval_shortfall(action, required, counted).is_err());
    }
    p.extensions
        .insert("grant_id".into(), serde_json::json!("hidden"));
    assert!(p.validate().is_err());
}
