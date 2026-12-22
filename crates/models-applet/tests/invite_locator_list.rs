use arkret_models_kernel::governance::invite_addressing::InviteLocatorListResponseBody;
use serde_json::Value;

#[test]
fn management_metadata_is_closed_and_paged() {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let fixture: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("fixtures/invite-locator-list-fixture.json")).unwrap(),
    )
    .unwrap();
    for case in fixture["schema_validation_cases"].as_array().unwrap() {
        let accepted =
            serde_json::from_value::<InviteLocatorListResponseBody>(case["instance"].clone())
                .is_ok_and(|page| page.validate(32).is_ok());
        assert_eq!(
            accepted,
            case["expect_valid"].as_bool().unwrap(),
            "{}",
            case["case_id"]
        );
    }
    let mut page: InviteLocatorListResponseBody =
        serde_json::from_value(fixture["schema_validation_cases"][0]["instance"].clone()).unwrap();
    page.locators.push(page.locators[0].clone());
    assert!(page.validate(32).is_err());
}
