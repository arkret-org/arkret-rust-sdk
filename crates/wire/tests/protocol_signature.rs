use arkret_wire::ProtocolSignature;

fn signature(sig: &str) -> serde_json::Value {
    serde_json::json!({
        "verification_method": "did:web:station.example#assertion-1",
        "created_at": "2026-09-22T00:00:00.000Z",
        "signature": sig,
    })
}

#[test]
fn protocol_signature_requires_bare_ed25519_signature() {
    let parsed: ProtocolSignature = serde_json::from_value(signature(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ))
    .unwrap();
    assert_eq!(parsed.signature.len(), 86);
    assert!(arkret_wire::is_raw_ed25519_signature(&parsed.signature));

    assert!(serde_json::from_value::<ProtocolSignature>(signature("c2lnbmF0dXJl")).is_err());
    assert!(
        serde_json::from_value::<ProtocolSignature>(signature(
            "eyJhbGciOiJFZDI1NTE5In0..AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ))
        .is_err()
    );
}
