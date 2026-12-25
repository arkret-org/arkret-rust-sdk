use arkret_models_collaboration::objects::blob::BlobUploadResponseBody;

#[test]
fn upload_response_rejects_retired_portable_receipt() {
    let mut value = serde_json::json!({
        "blob_ref": arkret_wire::BlobRef::from_sha256([0xab; 32]),
        "size_bytes": 42,
    });
    let parsed: BlobUploadResponseBody = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), value);
    value["upload_receipt"] =
        serde_json::json!({"signature": {"kid":"did:web:station.example#key"}});
    assert!(serde_json::from_value::<BlobUploadResponseBody>(value).is_err());
}
