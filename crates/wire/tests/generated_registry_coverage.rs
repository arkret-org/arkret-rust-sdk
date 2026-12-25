use arkret_wire::{AuthoritySetPolicyKind, AuthoritySetSourceKind, BindingKind, TrackName};

#[test]
fn generated_http_metadata_preserves_head_and_exact_key_carriers() {
    use arkret_wire::{HttpDefaultResponseDescriptor, IdempotencyCarrier, ServiceOperationId};

    let head = ServiceOperationId::SelfBlobResourceHeadV1.http_responses();
    assert!(!head.is_empty());
    assert!(head.iter().all(|response| !response.problem_body));
    let get = ServiceOperationId::SelfBlobResourceGetV1.http_responses();
    for (status, required) in [
        (
            200,
            &["Cache-Control", "Content-Disposition", "Content-Type"][..],
        ),
        (
            206,
            &[
                "Cache-Control",
                "Content-Disposition",
                "Content-Range",
                "Content-Type",
            ][..],
        ),
    ] {
        let download = get
            .iter()
            .find(|response| response.status == status)
            .unwrap();
        assert!(!download.problem_body);
        assert_eq!(download.required_headers, required);
    }
    assert_eq!(
        ServiceOperationId::PeerErasureReceiptCommandSubmitV1.idempotency_carrier(),
        Some(IdempotencyCarrier::Header("Idempotency-Key"))
    );
    assert_eq!(
        ServiceOperationId::SelfContactCommandRequestV1.idempotency_carrier(),
        Some(IdempotencyCarrier::Header("Idempotency-Key"))
    );
    assert_eq!(
        ServiceOperationId::PeerEventsCommandSubmitV1.idempotency_carrier(),
        None
    );

    let default_problem = Some(HttpDefaultResponseDescriptor {
        problem_body: true,
        headers: &[],
        required_headers: &[],
    });
    for op in [
        ServiceOperationId::PeerMlsClaimFinalityReadResolveV1,
        ServiceOperationId::SelfKeysKeypackageDisposalReadResolveV1,
    ] {
        assert_eq!(op.http_default_response(), default_problem);
    }
    assert_eq!(
        ServiceOperationId::SelfContactCommandRequestV1.http_default_response(),
        None
    );
}

#[test]
fn opaque_cursor_has_no_unverifiable_foreign_issuer_error() {
    use arkret_wire::{ErrorCode, ReasonCode};

    assert_eq!(ErrorCode::from_wire("cursor_unrecognized"), None);
    assert!(!ReasonCode::is_registered("cursor_unrecognized"));
}

#[test]
fn account_subscription_declares_registered_cursor_recovery_errors() {
    use arkret_wire::{ErrorCode, OperationSpecificError, ReasonCode, ServiceOperationId};

    let errors = ServiceOperationId::SelfAccountStreamSubscribeV1.operation_specific_errors();
    assert!(errors.contains(&OperationSpecificError::Code(
        ErrorCode::StreamResyncRequired
    )));
    for reason in [
        ReasonCode::CursorExpired,
        ReasonCode::CursorIntegrityInvalid,
        ReasonCode::CursorInvalid,
        ReasonCode::RevisionStale,
        ReasonCode::StreamDropped,
    ] {
        assert!(errors.contains(&OperationSpecificError::Reason(reason)));
    }
}

#[test]
fn generated_closed_registry_types_reject_unregistered_values() {
    assert_eq!(
        TrackName::ALL,
        &[TrackName::Discussion, TrackName::Synthesis]
    );
    assert_eq!(
        TrackName::from_wire("synthesis"),
        Some(TrackName::Synthesis)
    );
    assert_eq!(TrackName::from_wire("injected"), None);

    assert_eq!(
        BindingKind::ALL,
        &[
            BindingKind::HttpJson,
            BindingKind::Tus,
            BindingKind::Websocket,
        ]
    );
    assert_eq!(BindingKind::from_wire("injected"), None);

    assert_eq!(
        AuthoritySetPolicyKind::ALL,
        &[
            AuthoritySetPolicyKind::PrincipalControl,
            AuthoritySetPolicyKind::RealmAdmission,
        ]
    );
    assert_eq!(AuthoritySetPolicyKind::from_wire("injected"), None);
    assert_eq!(AuthoritySetSourceKind::from_wire("injected"), None);
}
