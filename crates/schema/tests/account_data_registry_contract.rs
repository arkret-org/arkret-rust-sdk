use arkret_schema::REGISTERED_ACCOUNT_DATA_PATTERNS;

#[test]
fn account_data_schema_metadata_preserves_the_storage_branch() {
    let patterns = REGISTERED_ACCOUNT_DATA_PATTERNS;
    for row in patterns {
        if row.encrypted_value_schema.is_some() {
            assert_eq!(row.storage, "encrypted_account_data");
            assert!(row.plaintext_schema.is_none());
        }
        if row.plaintext_schema.is_some() {
            assert_eq!(row.storage, "plaintext_account_data");
            assert!(row.encrypted_value_schema.is_none());
        }
    }
    for (key, expected) in [
        (
            "ak.agent.sidecar_view_state.v1:",
            "schemas/agent-sidecar-view-state.schema.json",
        ),
        ("ak.draft.v1:", "schemas/draft-sync.schema.json"),
        ("ak.file_transfer.v1:", "schemas/file-transfer.schema.json"),
    ] {
        let row = patterns
            .iter()
            .find(|row| row.key_pattern.starts_with(key))
            .unwrap();
        assert_eq!(row.encrypted_value_schema, Some(expected));
    }
    let quarantine = patterns
        .iter()
        .find(|row| row.key_pattern == "ak.account.holder_quarantine")
        .unwrap();
    assert_eq!(
        quarantine.plaintext_schema,
        Some("ak.schema.holder_quarantine.v1")
    );
}
