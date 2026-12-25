use serde_json::{Value, json};

use super::KeyBackup;

#[test]
fn core_index_requires_the_stable_sha256_commitment_and_distinct_identities() {
    let secret = std::array::from_fn(|index| index as u8);
    let reference = crate::core_item_key_ref_mls_account_secret(&secret);
    assert_eq!(
        reference.as_str(),
        "sha256:c059fc04add881b76d02238abd0352fe0b88fe50ceac2f34b198dfd299357ba2"
    );
    let first =
        json!({"item_kind":"mls_account_secret", "secret_key":"core.1", "key_ref":reference});
    let valid: super::SecretStorageContentIndex = serde_json::from_value(first.clone()).unwrap();
    super::validate_contents(std::slice::from_ref(&valid)).unwrap();
    let mut changed = first.clone();
    changed["secret_key"] = json!("core.2");
    let duplicate_ref = serde_json::from_value(changed).unwrap();
    assert!(super::validate_contents(&[valid.clone(), duplicate_ref]).is_err());
    let mut changed = first.clone();
    changed["key_ref"] = json!(crate::core_item_key_ref_mls_account_secret(&[42; 32]));
    let duplicate_id = serde_json::from_value(changed).unwrap();
    assert!(super::validate_contents(&[valid, duplicate_id]).is_err());
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../../arkret/spec/v1/artifacts/fixtures/key-backup-hardening-fixture.json"
    ))
    .unwrap();
    let packet: KeyBackup =
        serde_json::from_value(fixture["cases"][1]["envelope"].clone()).unwrap();
    let summary = json!({"backup_id":packet.backup_id, "actor_id":packet.actor_id, "backup_kind":packet.backup_kind,"backup_version":packet.backup_version,"series_id":packet.series_id,"series_sequence":packet.series_sequence,"created_at":fixture["cases"][1]["envelope"]["created_at"],"ciphertext_digest":packet.ciphertext_digest,"encryption":{"recipient_kind":packet.encryption.recipient_method},"contents":[first.clone()]});
    serde_json::from_value::<crate::KeyBackupSummary>(summary.clone())
        .expect("closed backup metadata fixture");
    for contents in [json!([]), json!([first.clone(), first.clone()])] {
        let mut invalid = summary.clone();
        invalid["contents"] = contents;
        assert!(serde_json::from_value::<crate::KeyBackupSummary>(invalid).is_err());
    }
    for invalid in [
        json!({"item_kind":"mls_account_secret", "secret_key":"core.1"}),
        json!({"item_kind":"account_data_namespace_key", "secret_key":"core.1", "key_ref":reference}),
        json!({"item_kind":"mls_account_secret", "secret_key":"core.1", "key_ref":format!("blake3:{}", "01".repeat(32))}),
        json!({"item_kind":"mls_account_secret", "secret_key":"core.1", "key_ref":"01".repeat(32)}),
    ] {
        assert!(serde_json::from_value::<super::SecretStorageContentIndex>(invalid).is_err());
    }
}

#[test]
fn envelope_accepts_only_registered_extension_keys() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../../arkret/spec/v1/artifacts/fixtures/key-backup-hardening-fixture.json"
    ))
    .unwrap();
    let mut envelope = fixture["cases"][1]["envelope"].clone();
    envelope["x_vendor_hint"] = json!({"display_only": true});
    let backup: KeyBackup = serde_json::from_value(envelope.clone()).unwrap();
    assert_eq!(serde_json::to_value(backup).unwrap(), envelope);

    for key in ["vendor_hint", "x_Vendor", "x_"] {
        let mut invalid = envelope.clone();
        invalid.as_object_mut().unwrap().remove("x_vendor_hint");
        invalid[key] = json!(true);
        assert!(
            serde_json::from_value::<KeyBackup>(invalid).is_err(),
            "{key}"
        );
    }
}
