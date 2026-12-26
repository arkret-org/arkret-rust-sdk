//! Current DID authority is selected by a registered operation, never by an Agent role.
use std::collections::BTreeSet;

use arkret_schema_conformance::spec_json_artifact;
use arkret_wire::{DidFreshnessProfileId, ServiceOperationId};
use serde_json::Value;

fn is_governance(row: &Value) -> bool {
    let class = row["evidence_class"] == "ongoing_governance";
    let profile = row["freshness_profile"] == DidFreshnessProfileId::OngoingGovernanceV1.as_str();
    assert_eq!(class, profile, "inconsistent DID authority: {row}");
    class
}

#[test]
fn no_public_operation_requires_ongoing_governance() {
    use ServiceOperationId as Op;
    // did-usage-and-verification.md defines the profile, with an empty
    // public operation set. Check both registries independently.
    let freshness = spec_json_artifact("registry/did-freshness-profile-registry.json").unwrap();
    let sites = freshness["call_sites"].as_array().unwrap();
    assert!(!sites.is_empty());
    let mut registered = BTreeSet::new();
    for site in sites.iter().filter(|site| is_governance(site)) {
        assert_eq!(site["site_kind"], "operation");
        assert!(registered.insert(site["site_id"].as_str().unwrap()));
    }
    assert!(
        registered.is_empty(),
        "unexpected DID call sites: {registered:?}"
    );

    let catalog = spec_json_artifact("registry/contract-registry.json").unwrap();
    let mut operations = BTreeSet::new();
    let entries = catalog["operation_registry"]["operations"]
        .as_array()
        .unwrap();
    assert!(!entries.is_empty());
    for operation in entries {
        if is_governance(&operation["did_authority"]) {
            let id = operation["operation"].as_str().unwrap();
            assert_eq!(Op::from_wire(id).unwrap().as_str(), id);
            assert!(operations.insert(id));
        }
    }
    assert_eq!(operations, registered);

    let historical = sites
        .iter()
        .find(|site| {
            site["site_kind"] == "verifier_action"
                && site["site_id"] == "ak.verifier.mls.roster_attestor_at_signed_times.v1"
        })
        .unwrap();
    assert_eq!(historical["evidence_class"], "accepted_at_history");
    assert!(
        historical
            .get("freshness_profile")
            .is_some_and(Value::is_null)
    );
}
