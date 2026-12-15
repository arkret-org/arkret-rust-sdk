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
