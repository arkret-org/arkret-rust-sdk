use arkret_schema::{REGISTERED_ACCOUNT_DATA_PATTERNS, SchemaError};
use arkret_schema_conformance::{
    schema_registry_from_configured_spec_artifacts, spec_json_artifact,
};
use serde_json::json;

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
            "ak.sidecar.view_state.v1:",
            "schemas/sidecar-view-state.schema.json",
        ),
        ("ak.draft.v1:", "schemas/draft-sync.schema.json"),
        ("ak.file_transfer.v1:", "schemas/file-transfer.schema.json"),
        (
            "ak.notifications.inbox.",
            "schemas/account-preferences.schema.json#/$defs/notification_inbox",
        ),
        (
            "ak.reminders.v1:",
            "schemas/personal-productivity.schema.json#/$defs/reminder",
        ),
        (
            "ak.saved.v1:",
            "schemas/personal-productivity.schema.json#/$defs/saved_item",
        ),
        (
            "ak.scheduled_send.v1:",
            "schemas/personal-productivity.schema.json#/$defs/scheduled_send",
        ),
        (
            "ak.snooze.v1:",
            "schemas/personal-productivity.schema.json#/$defs/snooze",
        ),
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

#[test]
fn encrypted_value_schema_defs_branches_resolve_and_reject_cross_key_payloads() {
    let mut registry = schema_registry_from_configured_spec_artifacts().unwrap();
    let mut def_branch_count = 0usize;
    for row in REGISTERED_ACCOUNT_DATA_PATTERNS {
        if let Some((file, pointer)) = row
            .encrypted_value_schema
            .and_then(|schema_ref| schema_ref.split_once('#'))
        {
            def_branch_count += 1;
            let doc = spec_json_artifact(file).unwrap();
            registry
                .register_fragment(row.key_pattern, doc, format!("#{pointer}"))
                .unwrap();
        }
    }
    assert!(
        def_branch_count >= 5,
        "expected notification_inbox and personal productivity #/$defs/ branches"
    );

    let inbox_schema = "ak.notifications.inbox.<notification_id>";
    let valid_inbox = json!({
        "notification_id": "ak:notification_projection:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "state": "archived",
        "updated_hlc": "017500000000-0001-01234567",
        "origin_device_id": "ak:device:01904100-0000-7000-8000-000000000002"
    });
    registry.validate_value(inbox_schema, &valid_inbox).unwrap();

    let mut wrong_extra = valid_inbox.clone();
    wrong_extra["unexpected_field"] = json!(true);
    assert!(matches!(
        registry.validate_value(inbox_schema, &wrong_extra),
        Err(SchemaError::Validation(issue)) if issue.keyword == "additionalProperties"
    ));

    let reminder_schema = "ak.reminders.v1:<id>";
    assert!(
        matches!(
            registry.validate_value(reminder_schema, &valid_inbox),
            Err(SchemaError::Validation(_))
        ),
        "the reminder schema must resolve and reject the inbox payload"
    );
}
