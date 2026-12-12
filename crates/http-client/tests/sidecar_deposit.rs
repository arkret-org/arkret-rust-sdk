//! The original packet and its frozen signer record travel together.
use arkret_models_integration::KeysBackupsUnlockResponseBody;

#[test]
fn signed_chat_and_capture_deposits_preserve_the_exact_owner_and_original_signer() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    for case in std::iter::once(&fixture["sidecar_deposit"])
        .chain(fixture["sidecar_capture_deposits"].as_array().unwrap())
    {
        let expected = &case["response"];
        let response: KeysBackupsUnlockResponseBody =
            serde_json::from_value(expected.clone()).unwrap();
        let KeysBackupsUnlockResponseBody::Sidecar(deposit) = &response else {
            panic!("expected a signed deposit")
        };
        arkret_http_client::verify_sidecar_deposit(deposit).unwrap();
        assert_eq!(serde_json::to_value(response).unwrap(), *expected);
    }
}
