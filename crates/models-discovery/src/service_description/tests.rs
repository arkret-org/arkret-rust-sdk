use std::str::FromStr;

use serde_json::json;

use super::*;

fn station_description() -> ServiceDescribe {
    ServiceDescribe::development(
        Did::new("did:webvh:z6mkfixture:service.example").unwrap(),
        TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        ServiceKind::Station,
        vec!["ak.operation_bundle.station.core_base.v1".to_owned()],
        vec![TransportBinding::HttpJson {
            base_url: "https://service.example".to_owned(),
            extension_profile_required: (),
        }],
    )
}

fn station_account_authority_description() -> ServiceDescribe {
    ServiceDescribe::development(
        Did::new("did:webvh:z6mkfixture:auth.example").unwrap(),
        TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        ServiceKind::Station,
        vec![
            "ak.operation_bundle.station.account_authority_support_current.v1".to_owned(),
            "ak.operation_bundle.station.core_base.v1".to_owned(),
        ],
        vec![TransportBinding::HttpJson {
            base_url: "https://auth.example".to_owned(),
            extension_profile_required: (),
        }],
    )
}

#[test]
fn http_rate_limits_require_scope_and_reject_null_or_unknown_extensions() {
    let mut value = json!({"endpoint":"/","rate_limit_scope":"service","window_ms":60000,"max_request_count":1});
    let entry: RateLimitEntry = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(entry.burst_request_count, None);
    value["burst_request_count"] = json!(0);
    let entry: RateLimitEntry = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(entry).unwrap(), value);
    for name in ["custom_hint", "burst"] {
        let mut extra = value.clone();
        extra[name] = json!(7);
        assert!(serde_json::from_value::<RateLimitEntry>(extra).is_err());
    }
    value["burst_request_count"] = json!(null);
    assert!(serde_json::from_value::<RateLimitEntry>(value).is_err());
    assert!(
        serde_json::from_value::<RateLimitEntry>(json!({"endpoint":"/","retry_after_ms":1}))
            .is_err()
    );
    assert!(serde_json::from_value::<RateLimitPolicy>(json!({"entries":[]})).is_err());
    assert!(serde_json::from_value::<RateLimitPolicy>(json!({"policy_tag":"1"})).is_err());
    assert!(
        serde_json::from_value::<RateLimitPolicy>(
            json!({"policy_tag":"1","entries":[],"extra":true})
        )
        .is_err()
    );
    assert_eq!(
        serde_json::to_value(RateLimitPolicy::unspecified()).unwrap(),
        json!({"policy_tag":"1","entries":[]})
    );
}

#[test]
fn directory_resource_kind_tokens_are_closed_and_round_trip() {
    let tokens = ["realm"];
    assert_eq!(
        DirectoryResourceKind::ALL.map(DirectoryResourceKind::as_str),
        tokens
    );
    for (value, token) in DirectoryResourceKind::ALL.into_iter().zip(tokens) {
        assert_eq!(DirectoryResourceKind::from_str(token), Ok(value));
        assert_eq!(serde_json::to_value(value).unwrap(), token);
    }
    assert!(DirectoryResourceKind::from_str("actor").is_err());
}

#[test]
fn removed_flat_operation_field_is_rejected_during_decode() {
    let description = station_description();
    let mut wire = serde_json::to_value(description).unwrap();
    wire.as_object_mut().unwrap().insert(
        "supported_operations".to_owned(),
        json!([ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1]),
    );

    assert!(serde_json::from_value::<ServiceDescribe>(wire).is_err());
}

#[test]
fn bundle_driven_transport_selection_is_exact() {
    let description = station_description();
    assert!(
        description
            .select_transport_binding(
                ServiceOperationId::SelfCommittedEventReadScanV1,
                &[BindingKind::HttpJson],
            )
            .is_some()
    );
    assert!(
        description
            .select_transport_binding(
                ServiceOperationId::SelfCommittedEventReadScanV1,
                &[BindingKind::Websocket],
            )
            .is_none()
    );
}

#[test]
fn independent_applet_execution_is_discovered_without_station_role() {
    let mut applet = ServiceDescribe::development(
        Did::new("did:webvh:z6mkfixture:applet.example").unwrap(),
        TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        ServiceKind::AppletService,
        vec!["ak.operation_bundle.applet_service.applet_current.v1".to_owned()],
        vec![TransportBinding::HttpJson {
            base_url: "https://applet.example".to_owned(),
            extension_profile_required: (),
        }],
    );
    applet.validate().unwrap();
    let mut station = station_description();
    station
        .supported_operation_bundles
        .push("ak.operation_bundle.station.applet.v1".to_owned());
    station.supported_operation_bundles.sort();
    station.validate().unwrap();
    {
        let operation = ServiceOperationId::EdgeAppletConfigurationCommandExecuteV1;
        assert!(
            applet
                .select_transport_binding(operation, &[BindingKind::HttpJson])
                .is_some()
        );
        assert!(!station.supports_operation(operation));
    }
    assert!(station.supports_operation(ServiceOperationId::EdgeAppletTransactionCommandSubmitV1));
    applet
        .supported_operation_bundles
        .push("ak.operation_bundle.station.applet.v1".to_owned());
    assert!(applet.validate().is_err());
    station
        .supported_operation_bundles
        .push("ak.operation_bundle.applet_service.applet_current.v1".to_owned());
    station.supported_operation_bundles.sort();
    assert!(station.validate().is_err());
}

#[test]
fn station_http_core_bundle_expands_service_resolution_capability() {
    let description = station_account_authority_description();

    assert!(description.supports_operation_binding(
        ServiceOperationId::OpenServiceResolutionResourceGetV1,
        BindingKind::HttpJson,
    ));
    assert!(
        description
            .select_transport_binding(
                ServiceOperationId::OpenServiceResolutionResourceGetV1,
                &[BindingKind::HttpJson],
            )
            .is_some()
    );
}

#[test]
fn auth_grant_exchange_is_the_closed_account_handoff_shape() {
    let exchange: AccountHandoffExchange =
        serde_json::from_value(json!({"kind": "account_handoff"})).unwrap();
    assert_eq!(exchange.kind, AuthGrantExchangeKind::AccountHandoff);
    assert!(exchange.extra.is_empty());
    assert!(
        serde_json::from_value::<AccountHandoffExchange>(
            json!({"kind": "account_handoff", "x_vendor": true})
        )
        .is_ok()
    );
    assert!(
        serde_json::from_value::<AccountHandoffExchange>(
            json!({"kind": "account_handoff", "mode": "vendor"})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<AccountHandoffExchange>(
            json!({"proof_kind": "oidc_code_exchange"})
        )
        .is_err()
    );
}

#[test]
fn auth_metadata_subtree_accepts_only_protocol_inert_extensions() {
    let value = json!({
        "account_authority": {
            "origin": "https://auth.example",
            "gate_account_base_url": "https://auth.example/_arkret/gate/account",
            "x_authority_note": "display-only"
        },
        "methods": [{
            "method": "oidc",
            "issuer_uri": "https://auth.example",
            "openid_configuration_url": "https://auth.example/.well-known/openid-configuration",
            "grant_exchange": {
                "kind": "account_handoff",
                "x_exchange_note": true
            },
            "x_method_note": 7
        }],
        "did_binding_methods": ["session_dpop", "did_http_signature"],
        "x_auth_note": {"display": true}
    });
    let metadata: AuthenticationMetadata = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(
        metadata.did_binding_methods.as_slice(),
        vec![
            DidBindingMethod::SessionDpop,
            DidBindingMethod::DidHttpSignature
        ]
    );
    assert_eq!(serde_json::to_value(metadata).unwrap(), value);

    for invalid in ["password", "session_grant", "did:webvh"] {
        assert!(
            serde_json::from_value::<AuthenticationMetadata>(json!({
                "did_binding_methods": [invalid]
            }))
            .is_err()
        );
    }
    assert!(
        serde_json::from_value::<AuthenticationMetadata>(json!({
            "did_binding_methods": ["session_dpop", "session_dpop"]
        }))
        .is_err()
    );

    assert!(serde_json::from_value::<AuthenticationMetadata>(json!({"mode": "vendor"})).is_err());
    assert!(serde_json::from_value::<AuthenticationMetadata>(json!({"read": "vendor"})).is_err());
    assert!(
        serde_json::from_value::<AuthenticationMethod>(json!({
            "method": "passkey",
            "grant_exchange": {"kind": "account_handoff"},
            "mode": "vendor"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<AccountAuthority>(json!({
            "origin": "https://auth.example",
            "gate_account_base_url": "https://auth.example/_arkret/gate/account",
            "mode": "vendor"
        }))
        .is_err()
    );
}

fn directory_description() -> ServiceDescribe {
    ServiceDescribe {
        service_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        service_resolution: arkret_models_identity::ResolutionCommitment {
            did: Did::new("did:webvh:z6mkfixture:directory.example").unwrap(),
            method_history_head: "fixture-head".to_owned(),
            version_id: "fixture-version".to_owned(),
        },
        trust_domain: TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        service_kind: ServiceKind::DirectoryService,
        protocol_version: ServiceProtocolVersion::V1,
        supported_profiles: vec![],
        profile_bindings: BTreeMap::new(),
        supported_operation_bundles: vec![
            "ak.operation_bundle.directory_service.public_read.v1".to_owned(),
        ],
        transport_bindings: vec![TransportBinding::HttpJson {
            base_url: "https://directory.example".to_owned(),
            extension_profile_required: (),
        }],
        supported_features: vec![],
        calendar_tzdb_versions: vec![],
        authentication_metadata: AuthenticationMetadata::minimal(),
        limits: ServerLimits::default(),
        plaintext_visibility: PlaintextVisibility::none(),
        receive_policy_constraints: None,
        verified_profiles: vec![],
        interop_surfaces: vec![],
        invite_addressing: None,
        development_mode: false,
        rate_limit_policy: RateLimitPolicy::unspecified(),
        egress_network_policy: None,
        resource_kinds: vec![DirectoryResourceKind::Realm],
        extensions: XExtensionMap::default(),
    }
}

#[test]
fn removed_describe_mirrors_are_not_extensions() {
    for (field, value) in [
        ("claimed_profiles", json!([])),
        ("ingest_modes", json!([])),
        (
            "privacy_derivation",
            json!({"push_target_id_derivation": {
                "derivation_profile": "ak.push_target_id.hmac_sha256.v1",
                "secret_scope": "per_service",
                "salt_epoch_id": "ak.push.salt_epoch.1",
                "salt_rotation_seconds": 3600
            }}),
        ),
    ] {
        let mut wire = serde_json::to_value(station_description()).unwrap();
        wire[field] = value;
        if let Ok(description) = serde_json::from_value::<ServiceDescribe>(wire) {
            assert!(description.validate().is_err())
        }
    }
}

#[test]
fn calendar_profile_claim_requires_an_executable_tzdb_release() {
    let mut description = station_description();
    description
        .supported_profiles
        .push("ak.profile.calendar_notification_dispatch.v1".to_owned());
    assert!(description.validate().is_err());

    description.calendar_tzdb_versions = vec!["2025b".to_owned()];
    assert!(description.validate().is_ok());
}

#[test]
fn directory_service_overlay_validates() {
    directory_description().validate().unwrap();
}

#[test]
fn directory_public_read_bundle_advertises_only_current_read_operations() {
    let mut description = directory_description();
    description.supported_operation_bundles =
        vec!["ak.operation_bundle.directory_service.public_read.v1".to_owned()];

    description.validate().unwrap();
    assert!(description.supports_operation(ServiceOperationId::FindDirectoryReadDescribeV1));
    assert!(description.supports_operation(ServiceOperationId::FindDirectoryRealmReadSearchV1));
    assert!(description.supports_operation(ServiceOperationId::FindDirectoryRealmReadResolveV1));
}

#[test]
fn directory_service_requires_nonempty_resource_kinds() {
    let mut description = directory_description();
    description.resource_kinds.clear();
    assert!(matches!(
        description.validate(),
        Err(WireError::Protocol(_))
    ));
}

#[test]
fn directory_service_rejects_non_realm_resource_kinds() {
    let mut wire = serde_json::to_value(directory_description()).unwrap();
    serde_json::from_value::<ServiceDescribe>(wire.clone())
        .unwrap()
        .validate()
        .unwrap();
    wire["resource_kinds"] = json!(["other"]);
    let error = serde_json::from_value::<ServiceDescribe>(wire).unwrap_err();
    assert!(error.is_data());
}

#[test]
fn directory_service_rejects_duplicate_resource_kinds() {
    let mut description = directory_description();
    description
        .resource_kinds
        .push(DirectoryResourceKind::Realm);
    assert!(matches!(
        description.validate(),
        Err(WireError::Protocol(_))
    ));
}
