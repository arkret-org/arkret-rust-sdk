use super::*;

#[test]
fn revoke_approval_binds_exact_event_and_expiry() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/crypto-signature-fixture.json")
            .unwrap();
    let kat = &fixture["transcript_kats"]["ak.device_revoke_approval.v1"];
    let mut approval: DeviceRevokeApproval =
        serde_json::from_value(kat["carrier"].clone()).unwrap();
    approval.validate_structural().unwrap();
    let input = approval.signing_bytes().unwrap();
    assert!(input.starts_with(b"ak.device_revoke_approval.v1\n"));
    approval.expires_at = approval.issued_at;
    assert!(approval.validate_structural().is_err());
    assert_ne!(input, approval.signing_bytes().unwrap());
}
