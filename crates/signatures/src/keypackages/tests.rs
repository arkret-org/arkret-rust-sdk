use super::*;

#[test]
fn deterministic_signature_verifies_and_rejects_wrong_domain() {
    let seed = std::array::from_fn(|index| index as u8);
    let public_key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let input = concat!(
        "ak.self.keys.keypackages.command.revoke.v1\n",
        "{\"device_id\":\"ak:device:01964137-0000-7000-8000-00000000000d\",",
        "\"keypackage_refs\":[\"sha256:1111111111111111111111111111111111111111111111111111111111111111\"],",
        "\"reason\":\"authorization_superseded\"}"
    )
    .as_bytes();
    let signature = sign_keypackage_signing_input(
        &seed,
        "did:webvh:z6mkfixture:agent.example#runtime-1",
        input,
    )
    .unwrap();
    assert_eq!(
        signature.signature.as_str(),
        "MSNSXkOn8sYj6vDzAR5gLB_wYstyPNSCgHHKhnJO5qt-ZiYHIlL_ErLtBiv8n81Cn7asi4OCTzKK0wVej-pTAQ"
    );
    verify_keypackage_signing_input(
        &public_key,
        "did:webvh:z6mkfixture:agent.example#runtime-1",
        input,
        &signature,
    )
    .unwrap();
    assert!(
        verify_keypackage_signing_input(
            &public_key,
            "did:webvh:z6mkfixture:agent.example#runtime-1",
            b"ak.keypackage-revoke-v1\n{\"device_id\":\"fixture\"}",
            &signature,
        )
        .is_err()
    );
}

#[test]
fn consume_signer_rejects_invalid_digest_and_substituted_method_before_signing() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    let case = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "consume_receipt_single_source_coordinates")
        .unwrap();
    let mut receipt: RecipientMlsDurableReceipt =
        serde_json::from_value(case["signed_receipt"]["recipient_durable_receipt"].clone())
            .unwrap();
    let seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(fixture["test_key"]["private_key_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let method = receipt.signature.kid.as_str();
    let signed = sign_keypackages_consume_request(&receipt, method, &seed).unwrap();
    assert_eq!(signed.signature, receipt.signature.signature);
    assert!(matches!(
        sign_keypackages_consume_request(&receipt, "did:web:other.example#key", &seed),
        Err(KeyPackageSignatureError::VerificationMethodMismatch)
    ));
    receipt.keypackage_ref = NonEmptyString::new("sha256:truncated").unwrap();
    assert!(sign_keypackages_consume_request(&receipt, method, &seed).is_err());
}
