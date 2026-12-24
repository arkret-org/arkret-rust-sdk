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
            ManagedDeviceScopeRule::SubmittedBusinessActions => {
                assert_eq!(rule["mode"], "submitted_business_actions")
            }
            ManagedDeviceScopeRule::DeviceControl(control) => {
                assert_eq!(rule["mode"], "device_control");
                let expected = match control {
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
                };
                assert_eq!(rule["control_rule"], expected);
            }
        }
    }
    assert!(
        applet_managed_device_scope_rule(ServiceOperationId::SelfAccountReadViewerV1).is_none()
    );
}

