//! The private ledger retains the complete original Service creation.
use arkret_models_integration::{ManagementReviewRequestBody, ManagementReviewTarget};

#[test]
fn map_ghost_keeps_the_bridge_original_and_business_scope() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/lightweight-ghost-admission-audit-fixture.json",
    )
    .unwrap();
    let original = &fixture["management_review"];
    let request: ManagementReviewRequestBody = serde_json::from_value(original.clone()).unwrap();
    request.validate().unwrap();
    let ManagementReviewTarget::Event { event } = &request.target;
    assert_eq!(
        event.scope_ref.realm_id(),
        request.effective_scope.realm_id()
    );
    assert_eq!(serde_json::to_value(&request).unwrap(), *original);
}
