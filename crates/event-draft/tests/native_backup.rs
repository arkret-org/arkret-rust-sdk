use arkret_event_draft::EventSpec;
use arkret_models_kernel::events_payloads::key_backup::KeyBackupActiveSeries;
use arkret_wire::event_spec;

#[test]
fn native_series_typed_spec_rejects_missing_device_authority_and_zero_version() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../arkret/spec/v1/artifacts/fixtures/key-backup-fixture.json"
    ))
    .unwrap();
    let record: KeyBackupActiveSeries = serde_json::from_value(
        fixture["schema_validation_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| {
                case["case_id"] == "key_backup_active_series_canonical_source_commit_ref_valid"
            })
            .unwrap()["instance"]
            .clone(),
    )
    .unwrap();
    <event_spec::KeyBackupActiveSeries as EventSpec>::validate_payload(&record).unwrap();
    let mut bad = record.clone();
    bad.series_pointer_revision = 0;
    assert!(<event_spec::KeyBackupActiveSeries as EventSpec>::validate_payload(&bad).is_err());
    let mut bad = record;
    bad.signature_proof.device_authorize_event_id = None;
    assert!(<event_spec::KeyBackupActiveSeries as EventSpec>::validate_payload(&bad).is_err());
}
