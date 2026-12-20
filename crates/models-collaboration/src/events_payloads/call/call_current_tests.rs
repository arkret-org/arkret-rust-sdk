use serde_json::json;

use super::*;

#[test]
fn signed_call_timeout_basis_is_not_materialized_in_public_current() {
    let transition = CallStateTransition {
        from: CallLifecycleState::Active,
        to: CallLifecycleState::Ended,
        failure_reason_code: None,
        timeout_basis: Some(CallTimeoutBasis {
            expected_commit_id: StreamCommitId::from_digest([4; 32]),
            governance_generation: 7,
            expected_roster_commit_id: Some(StreamCommitId::from_digest([5; 32])),
        }),
    };
    let event = serde_json::to_value(&transition).unwrap();
    assert_eq!(event["timeout_basis"]["governance_generation"], "7");
    let current = CallStateCurrentValue::from(&transition);
    assert!(current.validate().is_ok());
    assert_eq!(
        serde_json::to_value(current).unwrap(),
        serde_json::json!({"from":"active","to":"ended"}),
    );
}

#[test]
fn call_genesis_has_two_initial_states_and_no_calendar_fields() {
    for (wire, state) in [
        ("ringing", CallLifecycleState::Ringing),
        ("connecting", CallLifecycleState::Connecting),
    ] {
        let json = json!({"initial_state":wire});
        let payload: CallCreatePayload = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(CallLifecycleState::from(payload.initial_state), state);
        assert_eq!(serde_json::to_value(payload).unwrap(), json);
    }
    for wire in [
        "scheduled",
        "active",
        "ended",
        "missed",
        "failed",
        "cancelled",
    ] {
        assert!(
            serde_json::from_value::<CallCreatePayload>(json!({"initial_state":wire})).is_err()
        );
    }
    assert!(serde_json::from_value::<CallCreatePayload>(
        json!({"initial_state":"ringing","schedule_binding":{"occurrence":"2026-12-03T10:00:00[Etc/UTC]"}})
    ).is_err());
    assert!(
        serde_json::from_value::<CallStateCurrentValue>(json!({"from":null,"to":"scheduled"}))
            .is_err()
    );
    assert!(
        serde_json::from_value::<CallStateTransition>(json!({"from":"scheduled","to":"missed"}))
            .is_err()
    );
}

#[test]
fn call_current_creation_has_a_required_null_predecessor_only_for_initial_states() {
    for state in ["ringing", "connecting"] {
        let wire = json!({"from":null,"to":state});
        let current: CallStateCurrentValue = serde_json::from_value(wire.clone()).unwrap();
        current.validate().unwrap();
        assert_eq!(serde_json::to_value(current).unwrap(), wire);
    }
    for state in ["active", "ended", "missed", "failed", "cancelled"] {
        let current: CallStateCurrentValue =
            serde_json::from_value(json!({"from":null,"to":state})).unwrap();
        assert_eq!(
            current.validate(),
            Err(ReasonCode::CALL_STATE_TRANSITION_INVALID)
        );
    }
    assert!(serde_json::from_value::<CallStateCurrentValue>(json!({"to":"ringing"})).is_err());
    assert!(
        serde_json::from_value::<CallStateTransition>(json!({"from":null,"to":"ringing"})).is_err()
    );
    assert!(
        serde_json::from_value::<CallStateCurrentValue>(
            json!({"from":null,"to":"ringing","call_id":"extra"})
        )
        .is_err()
    );
}
