//! PCR public blob dependency extraction tests (PCR coverage pagination was retired by spec 1020).

use arkret_event_draft::pcr_public_blob_dependencies;
use arkret_wire::Event;

#[test]
fn genesis_event_has_no_public_blob_dependencies() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/published-did-registration-fixture.json",
    )
    .unwrap();
    let genesis: Event = serde_json::from_value(
        fixture["request"]["published_identity"]["pcr_genesis_unit"]["events"][0].clone(),
    )
    .unwrap();
    assert!(pcr_public_blob_dependencies(&genesis).unwrap().is_empty());
}
