use arkret_models_collaboration::objects::blob::SignatureValue;

#[test]
fn upload_receipt_signature_identifies_a_did_verification_method() {
    let value = serde_json::json!({
        "kid": "did:web:station.example#notary-key",
        "signature_algorithm": "Ed25519",
        "signature": "A".repeat(86),
    });
    let signature: SignatureValue = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(signature).unwrap(), value);

    for invalid in [
        "AQ".to_owned(),
        format!("{}=", "A".repeat(86)),
        format!("{}E", "A".repeat(85)),
    ] {
        let mut malformed = value.clone();
        malformed["signature"] = serde_json::json!(invalid);
        assert!(serde_json::from_value::<SignatureValue>(malformed).is_err());
    }
    let mut core_identity = value;
    core_identity["kid"] = serde_json::json!("ak:did_core:web:station.example");
    assert!(serde_json::from_value::<SignatureValue>(core_identity).is_err());
}
