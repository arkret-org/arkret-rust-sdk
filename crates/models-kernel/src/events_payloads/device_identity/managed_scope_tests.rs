use serde_json::json;

use super::*;

#[test]
fn canonical_spec_scope_vectors_are_consumed_without_cross_pair_expansion() {
    let fixture: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../arkret/spec/v1/artifacts/fixtures/applet-device-scope-fixture.json"
    )))
    .unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let parsed = serde_json::from_value::<AppletManagedDeviceScopes>(case["scopes"].clone());
        assert_eq!(
            parsed.is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["case_id"]
        );
        if let Ok(scopes) = parsed {
            let scope: ScopeRef = serde_json::from_value(case["scope"].clone()).unwrap();
            let actions: Vec<CapabilityActionId> =
                serde_json::from_value(case["actions"].clone()).unwrap();
            assert_eq!(
                scopes.permits(&scope, &actions),
                case["permits"].as_bool().unwrap(),
                "{}",
                case["case_id"]
            );
            assert!(!scopes.permits(&scope, &[]));
            assert_eq!(serde_json::to_value(scopes).unwrap(), case["scopes"]);
        }
    }
}

#[test]
fn operation_descriptors_consume_every_formal_rule_and_reject_other_operations() {
    use arkret_wire::{
        ManagedDeviceControl, ManagedDeviceScopeRule, ServiceOperationId,
        applet_managed_device_scope_rule,
    };
    let registry: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../arkret/spec/v1/artifacts/registry/applet-managed-authority-registry.json"
    )))
    .unwrap();
    let rules = registry["device_authentication"]["operation_scope_rules"]
        .as_array()
        .unwrap();
    let formal_operations: BTreeSet<_> = rules
        .iter()
        .map(|rule| rule["operation_id"].as_str().unwrap())
        .collect();
    assert_eq!(formal_operations.len(), rules.len());
    let described_operations: BTreeSet<_> = ServiceOperationId::ALL
        .iter()
        .copied()
        .filter(|operation| applet_managed_device_scope_rule(*operation).is_some())
        .map(ServiceOperationId::as_str)
        .collect();
    assert_eq!(described_operations, formal_operations);
    for rule in rules {
        let operation =
            ServiceOperationId::from_wire(rule["operation_id"].as_str().unwrap()).unwrap();
        match applet_managed_device_scope_rule(operation).unwrap() {
            ManagedDeviceScopeRule::AllActions(actions) => {
                assert_eq!(rule["mode"], "all_actions");
                assert_eq!(serde_json::to_value(actions).unwrap(), rule["actions"]);
            }
            ManagedDeviceScopeRule::AllActionsAndControl { actions, control } => {
                assert_eq!(rule["mode"], "all_actions");
                assert_eq!(serde_json::to_value(actions).unwrap(), rule["actions"]);
                assert_eq!(control, ManagedDeviceControl::NativeRootBackup);
                assert_eq!(actions.len(), 1);
                assert_eq!(actions[0].as_str(), operation.as_str());
                assert_eq!(
                    rule["control_rule"],
                    "exact_self_native_root_scope_and_current_epoch_for_PUT_same_scope_predecessor_ciphertext_for_reads_no_archive_private_key_or_manager_role"
                );
            }
            ManagedDeviceScopeRule::SubmittedBusinessActions => {
                assert_eq!(rule["mode"], "submitted_business_actions")
            }
            ManagedDeviceScopeRule::DeviceControl(control) => {
                assert_eq!(rule["mode"], "device_control");
                let expected = match control {
                    ManagedDeviceControl::NativeRootBackup => panic!("native backup is an action-plus-control gate, never action-free Device control"),
                    ManagedDeviceControl::OwnExactPreviouslyDeliveredItemsAck => {
                        "own_exact_previously_delivered_items_ack"
                    }
                    ManagedDeviceControl::OwnExactKeypackageDisposal => "own_exact_keypackage_disposal",
                    ManagedDeviceControl::OwnExactKeypackageRevoke => {
                        "own_exact_keypackage_revoke"
                    }
                    ManagedDeviceControl::OwnScopeBoundKeypackageUpload => {
                        "own_scope_bound_keypackage_upload"
                    }
                    ManagedDeviceControl::OwnExactDurableWelcomeReceiptConsume => {
                        "own_exact_durable_welcome_receipt_consume"
                    }
                    ManagedDeviceControl::OwnExactDeviceAuthorizationOrNativeBackupCurrentMaterialRead => {
                        "own_exact_device_authorization_or_native_backup_current_material_read"
                    }
                };
                assert_eq!(rule["control_rule"], expected);
            }
        }
    }
    assert!(
        applet_managed_device_scope_rule(ServiceOperationId::SelfAccountReadViewerV1).is_none()
    );
}

#[test]
fn managed_authorize_and_possession_bind_the_complete_paired_list() {
    let scope =
        json!({"kind":"realm","realm_id":"ak:realm:AUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB"});
    let mut value = json!({
        "device_id":"ak:device:01964137-0000-7000-8000-000000000001",
        "device_public_key_did":"did:key:z6Mkdevice",
        "hpke_key":"z6LShpke", "algorithms":["Ed25519"], "device_key_algorithm":"Ed25519",
        "authorized_by":"ak:did_core:webvh:z6mkcontroller",
        "authorization_binding_kind":"realm_managed_delegation", "authorized_device_generation":1,
        "expected_control_commit_id":arkret_wire::StreamCommitId::from_digest([42;32]),
        "expected_device_commit_id":null,
        "scopes":[{"effective_scope":scope,"actions":["ak.event.read"]}],
        "not_before":"2026-10-16T00:00:00.000Z", "expires_at":"2026-10-17T00:00:00.000Z",
        "device_signature":"AA", "applet_id":"ak:applet:01964137-0000-7000-8000-000000000002"
    });
    let payload: DeviceAuthorizePayload = serde_json::from_value(value.clone()).unwrap();
    for old in ["expected_control_revision", "expected_device_revision"] {
        let mut alias = value.clone();
        alias[old] = Value::Null;
        assert!(serde_json::from_value::<DeviceAuthorizePayload>(alias).is_err());
    }
    let actor = arkret_wire::ActorId::realm(
        arkret_wire::RealmActorId::new(
            arkret_wire::RealmId::new(scope["realm_id"].as_str().unwrap()).unwrap(),
            DidCoreId::new("ak:did_core:webvh:z6mkcontroller").unwrap(),
        )
        .unwrap(),
    );
    let input = payload
        .realm_device_possession_signature_input(&actor)
        .unwrap();
    let body: Value =
        serde_json::from_slice(input.splitn(2, |b| *b == b'\n').nth(1).unwrap()).unwrap();
    assert_eq!(body["scopes"], value["scopes"]);
    assert_eq!(body["actor_id"], json!(actor));
    assert_eq!(
        body["expected_control_commit_id"],
        value["expected_control_commit_id"]
    );
    assert!(body.get("account_id").is_none());
    value["scopes"][0]["actions"] = json!(["ak.event.read", "ak.message.create"]);
    let extended: DeviceAuthorizePayload = serde_json::from_value(value.clone()).unwrap();
    assert_ne!(
        input,
        extended
            .realm_device_possession_signature_input(&actor)
            .unwrap()
    );
    value["scopes"] = json!(["ak.event.read"]);
    assert!(serde_json::from_value::<DeviceAuthorizePayload>(value.clone()).is_err());
    value["scopes"] = Value::Null;
    assert!(serde_json::from_value::<DeviceAuthorizePayload>(value).is_err());
}
