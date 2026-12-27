use super::*;

#[test]
fn applet_install_dispatches_the_signed_commit_guard_failure() {
    use crate::{OperationSpecificError, ServiceOperationId};
    assert!(
        ServiceOperationId::SelfAppletCommandInstallV1
            .operation_specific_errors()
            .contains(&OperationSpecificError::Reason(
                ReasonCode::CommitRevisionMismatch
            ))
    );
}

#[test]
fn all_cursor_inputs_share_the_holder_page_error_dispatch() {
    use crate::{OperationSpecificError, Problem, ServiceOperationId};
    let mut inputs = 0;
    for &op in ServiceOperationId::ALL {
        let allows = |reason| {
            op.operation_specific_errors()
                .contains(&OperationSpecificError::Reason(reason))
        };
        let has_cursor = allows(ReasonCode::CursorExpired);
        assert_eq!(allows(ReasonCode::CursorInvalid), has_cursor, "{op:?}");
        assert_eq!(
            allows(ReasonCode::CursorIntegrityInvalid),
            has_cursor,
            "{op:?}"
        );
        if !has_cursor {
            assert_ne!(
                op,
                ServiceOperationId::GateAccountErasureRequestResourceGetV1
            );
            continue;
        }
        inputs += 1;
    }
    // operations-error-mapping.json registers the complete cursor triad
    // on 29 operations, including the holder's erasure feedback read.
    assert_eq!(inputs, 29);
    for (selector, status, base) in [
        (ReasonCode::CURSOR_INVALID, 400, ErrorCode::InvalidRequest),
        (
            ReasonCode::CURSOR_INTEGRITY_INVALID,
            400,
            ErrorCode::StreamResyncRequired,
        ),
        (
            ReasonCode::CURSOR_EXPIRED,
            409,
            ErrorCode::StreamResyncRequired,
        ),
        (
            ReasonCode::ERASURE_FEEDBACK_ORIGIN_SUPERSEDED,
            409,
            ErrorCode::FailedPrecondition,
        ),
        (
            ReasonCode::REVISION_UNAVAILABLE,
            503,
            ErrorCode::TemporarilyUnavailable,
        ),
    ] {
        let problem = Problem::from_code(selector, "recover using the authenticated state");
        assert_eq!(problem.status, status);
        assert_eq!(problem.error_code(), Some(base));
        assert_eq!(problem.diagnostic_code(), selector);
        for other in [400, 403, 409, 410, 503] {
            assert_eq!(
                problem.clone().with_status(other).validate().is_ok(),
                other == status
            );
        }
    }
}

#[test]
fn erasure_delivery_uses_four_distinct_durable_coordination_relations() {
    use crate::generated::{COORDINATION_RELATIONS, CoordinationRelation as Relation};
    for (kind, entry) in [
        (
            Relation::AccountAuthorityStatusErasurePropagation,
            "ak.gate.account.erasure_request.command.create.v1",
        ),
        (
            Relation::StationFederationAccountErasureFeedback,
            "ak.peer.account_status.command.submit.v1",
        ),
        (
            Relation::StationFederationEventErasurePropagation,
            "ak.self.events.command.submit.v1",
        ),
        (
            Relation::StationFederationEventErasureFeedback,
            "ak.peer.events.command.submit.v1",
        ),
    ] {
        let mut rows = COORDINATION_RELATIONS.iter().filter(|r| r.relation == kind);
        let row = rows.next().unwrap();
        assert!(rows.next().is_none());
        assert_eq!(row.entry_operation, entry);
        assert_eq!(row.execution_coupling, "durable_outbox_async");
        assert!(
            row.sub_operations
                .contains(&"ak.peer.erasure_receipt.command.submit.v1")
        );
        if kind == Relation::AccountAuthorityStatusErasurePropagation {
            assert!(
                row.sub_operations
                    .contains(&"ak.peer.account_status.command.submit.v1")
            );
        }
    }
}

#[test]
fn error_codes_round_trip_and_have_http_statuses() {
    for code in ErrorCode::ALL {
        let wire = code.as_str();
        assert_eq!(ErrorCode::from_wire(wire), Some(*code));
        assert_eq!(error_code_http_status(wire), Some(code.http_status()));
        assert!((100..=599).contains(&code.http_status()));
    }
}

#[test]
fn unknown_reason_code_round_trips_without_a_descriptor() {
    let unknown = ReasonCode::from_wire("vendor_custom_reason");
    assert_eq!(unknown.as_str(), "vendor_custom_reason");
    assert!(unknown.descriptor().is_none());
}

#[test]
fn unknown_reason_code_rejects_invalid_wire_syntax() {
    for invalid in ["", "Uppercase", "contains-hyphen", " leading_space"] {
        let wire = serde_json::to_string(invalid).expect("serialize fixture");
        assert!(
            serde_json::from_str::<ReasonCode>(&wire).is_err(),
            "{invalid:?}"
        );
    }
    let overlong = format!("a{}", "b".repeat(64));
    let wire = serde_json::to_string(&overlong).expect("serialize fixture");
    assert!(serde_json::from_str::<ReasonCode>(&wire).is_err());
}

#[test]
fn non_enumerating_not_found_is_bound_to_its_registered_operations() {
    use crate::{OperationSpecificError, ServiceOperationId};
    for operation in [
        ServiceOperationId::PeerRealmActorMaterialReadResolveV1,
        ServiceOperationId::EdgeAppletGhostReadResolveV1,
        ServiceOperationId::SelfRealmActorMaterialReadResolveV1,
        ServiceOperationId::SelfCommittedEventReadScanV1,
    ] {
        assert!(
            operation
                .operation_specific_errors()
                .contains(&OperationSpecificError::Code(ErrorCode::NotFound)),
            "{}",
            operation.as_str()
        );
    }
    assert!(
        !ServiceOperationId::PeerCommittedEventReadScanV1
            .operation_specific_errors()
            .contains(&OperationSpecificError::Code(ErrorCode::NotFound))
    );
    assert!(
        !ServiceOperationId::EdgeAppletReadPingV1
            .operation_specific_errors()
            .contains(&OperationSpecificError::Code(ErrorCode::NotFound))
    );
    assert!(
        !ServiceOperationId::SelfConsentReadListV1
            .operation_specific_errors()
            .contains(&OperationSpecificError::Code(ErrorCode::NotFound))
    );
}
