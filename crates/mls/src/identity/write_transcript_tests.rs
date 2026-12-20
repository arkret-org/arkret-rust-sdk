use super::*;

fn verify_batch(
    request: &serde_json::Value,
    key: &ed25519_dalek::VerifyingKey,
) -> std::result::Result<(), &'static str> {
    // Upload no longer carries a second batch signature. Each TLS
    // KeyPackage and its embedded LeafNode must verify independently.
    use openmls::key_packages::errors::KeyPackageVerifyError;
    let packages: Vec<KeyPackageUploadEntry> =
        serde_json::from_value(request["keypackages"].clone()).unwrap();
    for entry in packages {
        let bytes = base64url_decode(entry.keypackage.as_str()).unwrap();
        if entry.keypackage_ref != arkret_canonical::sha256_digest(&bytes) {
            return Err("reference");
        }
        let package = KeyPackageIn::tls_deserialize_exact(&bytes)
            .map_err(|_| "tls")?
            .validate_with_lifetime_policy(
                OpenMlsRustCrypto::default().crypto(),
                ProtocolVersion::Mls10,
                openmls::group::LeafNodeLifetimePolicy::VerifyAt(
                    entry.created_at.as_second().try_into().unwrap(),
                ),
            )
            .map_err(|error| match error {
                KeyPackageVerifyError::InvalidSignature
                | KeyPackageVerifyError::InvalidLeafNodeSignature => "signature",
                _ => "invalid package",
            })?;
        if package.ciphersuite() != ARKRET_MLS_CIPHERSUITE {
            return Err("suite");
        }
        if entry.cipher_suites.as_slice() != [ARKRET_MLS_CIPHERSUITE_CANONICAL_ID] {
            return Err("suite");
        }
        verify_package_capabilities(&package, &entry.capabilities).map_err(|_| "capability")?;
        let (actor, leaf_key, _) =
            verified_key_package_actor_and_signature_key(&bytes, Some(entry.created_at)).unwrap();
        assert_eq!(serde_json::to_value(actor).unwrap(), request["actor_id"]);
        if leaf_key != key.as_bytes() {
            return Err("signature");
        }
    }
    Ok(())
}

#[test]
fn write_transcript_mixed_batch_fails_at_declared_check() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    let role_key = |name: &str| {
        let bytes = base64url_decode(fixture[name]["public_key"].as_str().unwrap()).unwrap();
        ed25519_dalek::VerifyingKey::from_bytes(&bytes.try_into().unwrap()).unwrap()
    };
    let human = role_key("test_key");
    let agent = role_key("agent_upload_test_key");
    let station = role_key("station_test_key");
    assert!(human != agent && station != human && station != agent);
    let uploads = &fixture["cases"];
    for (index, key) in [(0, &human), (1, &agent)] {
        let case = &uploads[index];
        let input = &case["unsigned_request"];
        verify_batch(input, key).unwrap();
        assert_eq!(verify_batch(input, &station), Err("signature"));
    }
    let cases = fixture["batch_negatives"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for case in cases {
        assert_eq!(
            verify_batch(&case["unsigned_request"], &human).unwrap_err(),
            case["check"].as_str().unwrap()
        );
    }
}
