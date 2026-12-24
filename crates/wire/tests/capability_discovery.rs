use arkret_wire::{
    BindingKind, DISCOVERY_BOOTSTRAP_BINDING, ServiceKind, ServiceOperationId,
    operation_binding_is_registered, operation_bundle_descriptor,
};

#[test]
fn root_describe_is_the_only_implicit_bootstrap() {
    assert_eq!(
        DISCOVERY_BOOTSTRAP_BINDING.operation_id,
        ServiceOperationId::ServerReadDescribeV1
    );
    assert_eq!(
        DISCOVERY_BOOTSTRAP_BINDING.binding_kind,
        BindingKind::HttpJson
    );
    assert!(operation_binding_is_registered(
        ServiceOperationId::ServerReadDescribeV1,
        BindingKind::HttpJson
    ));
    assert!(
        arkret_wire::OPERATION_BUNDLES
            .iter()
            .all(|bundle| !bundle.contains(
                ServiceOperationId::ServerReadDescribeV1,
                BindingKind::HttpJson
            ))
    );
}

#[test]
fn alternate_carrier_membership_is_typed() {
    assert!(operation_binding_is_registered(
        ServiceOperationId::SelfCommittedEventStreamSubscribeV1,
        BindingKind::Websocket,
    ));
    assert!(operation_binding_is_registered(
        ServiceOperationId::SelfBlobCommandUploadV1,
        BindingKind::Tus,
    ));
    assert!(!operation_binding_is_registered(
        ServiceOperationId::ServerReadDescribeV1,
        BindingKind::Websocket,
    ));
}

#[test]
fn station_core_base_advertises_service_resolution() {
    let bundle = operation_bundle_descriptor("ak.operation_bundle.station.core_base.v1")
        .expect("Station HTTP core bundle must be registered");

    assert_eq!(bundle.service_kind, ServiceKind::Station);
    assert!(bundle.contains(
        ServiceOperationId::OpenServiceResolutionResourceGetV1,
        BindingKind::HttpJson,
    ));
}

#[test]
fn station_device_pairing_handoff_bundle_closes_open_read_operations() {
    let bundle =
        operation_bundle_descriptor("ak.operation_bundle.station.device_pairing_handoff_read.v1")
            .expect("Station device-pairing handoff read bundle must be registered");

    assert_eq!(bundle.service_kind, ServiceKind::Station);
    assert_eq!(bundle.members.len(), 2);
    assert!(bundle.contains(
        ServiceOperationId::OpenDevicePairingReadResolveV1,
        BindingKind::HttpJson,
    ));
    assert!(bundle.contains(
        ServiceOperationId::OpenDevicePairingReadStatusV1,
        BindingKind::HttpJson,
    ));
}

#[test]
fn current_station_bundles_have_exact_optional_members() {
    assert!(operation_bundle_descriptor("ak.operation_bundle.station.http_core.v1").is_none());
    for (bundle_id, member) in [
        (
            "ak.operation_bundle.station.invite_delivery.v1",
            ServiceOperationId::SelfInvitesCommandDispatchV1,
        ),
        (
            "ak.operation_bundle.station.realm_authority_handoff.v1",
            ServiceOperationId::PeerRealmAuthorityCommandHandoffV1,
        ),
    ] {
        let bundle = operation_bundle_descriptor(bundle_id).unwrap();
        assert_eq!(bundle.service_kind, ServiceKind::Station);
        assert_eq!(bundle.members.len(), 1);
        assert!(bundle.contains(member, BindingKind::HttpJson));
    }
    let pairing =
        operation_bundle_descriptor("ak.operation_bundle.station.account_gate_pairing.v1").unwrap();
    assert_eq!(pairing.service_kind, ServiceKind::Station);
    assert_eq!(pairing.members.len(), 2);
    assert!(pairing.contains(
        ServiceOperationId::GateAccountDevicePairingCommandCreateV1,
        BindingKind::HttpJson,
    ));
    assert!(pairing.contains(
        ServiceOperationId::GateAccountDevicePairingCommandClaimCodeV1,
        BindingKind::HttpJson,
    ));
    let pairing_approval =
        operation_bundle_descriptor("ak.operation_bundle.station.account_gate_pairing_approval.v1")
            .unwrap();
    assert_eq!(pairing_approval.service_kind, ServiceKind::Station);
    assert_eq!(pairing_approval.members.len(), 1);
    assert!(pairing_approval.contains(
        ServiceOperationId::GateAccountDevicePairingCommandApproveV1,
        BindingKind::HttpJson,
    ));
}

#[test]
fn sensitive_commit_projection_uses_registered_payload_fields() {
    use arkret_wire::EventKind;
    use serde_json::json;

    for field in [
        "recording_transition",
        "transcript_transition",
        "moderation_delta",
    ] {
        assert!(EventKind::CallState.requires_authority_signature(&json!({(field): {}}), None));
    }
    assert!(!EventKind::CallState.requires_authority_signature(&json!({"roster_delta": {}}), None));
    let payload = json!({"governance_binding": {"key_access_revision": "18446744073709551615"}});
    assert!(EventKind::MlsCommit.requires_authority_signature(&payload, None));
    assert!(EventKind::MlsCommit.requires_authority_signature(&payload, Some(u64::MAX - 1)));
    assert!(!EventKind::MlsCommit.requires_authority_signature(&payload, Some(u64::MAX)));
    for mode in ["public", "private"] {
        assert!(
            EventKind::AgentInteractionSet
                .requires_authority_signature(&json!({"interaction_mode": mode}), None)
        );
    }
}
