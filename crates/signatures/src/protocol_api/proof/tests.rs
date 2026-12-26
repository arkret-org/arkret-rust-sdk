use arkret_canonical::base64url_decode;
use serde_json::json;

use super::*;

#[test]
fn detached_jws_codec_owns_protected_header_and_rejects_invalid_inputs() {
    let payload = br#"{"a":1}"#;
    let input = ed25519_detached_jws_signing_input(payload, None).unwrap();
    let protected = input.split_once('.').unwrap().0;
    assert_eq!(
        base64url_decode(protected).unwrap(),
        br#"{"alg":"Ed25519"}"#
    );

    let with_kid =
        ed25519_detached_jws_signing_input(payload, Some("did:web:alice.example#device-1"))
            .unwrap();
    let protected = with_kid.split_once('.').unwrap().0;
    assert_eq!(
        base64url_decode(protected).unwrap(),
        br#"{"alg":"Ed25519","kid":"did:web:alice.example#device-1"}"#
    );

    assert!(ed25519_detached_jws_signing_input(payload, Some(" ")).is_err());
    assert!(ed25519_detached_jws_from_signature(&[0_u8; 63], None).is_err());
    assert_eq!(
        ed25519_detached_jws_from_signature(&[0_u8; 64], None)
            .unwrap()
            .split('.')
            .count(),
        3
    );

    let verifier = Ed25519DetachedJwsVerifier::new();
    let with_kid =
        ed25519_detached_jws_from_signature(&[0_u8; 64], Some("did:web:alice.example#device-1"))
            .unwrap();
    assert_eq!(
        verifier.detached_jws_key_id(&with_kid).unwrap().as_deref(),
        Some("did:web:alice.example#device-1")
    );
    assert!(
        verifier
            .detached_jws_key_id(&with_kid.replacen("..", ".YQ.", 1))
            .is_err()
    );
}

#[test]
fn canonical_bytes_are_stable_across_key_order() {
    let builder = EventProofBuilder::new();
    let a = builder.canonical_bytes(&json!({"b": 2, "a": 1})).unwrap();
    let b = builder.canonical_bytes(&json!({"a": 1, "b": 2})).unwrap();
    assert_eq!(a, b);
}

#[test]
fn canonical_bytes_reject_float_numbers() {
    let builder = EventProofBuilder::new();
    assert!(builder.canonical_bytes(&json!({"n": 1.5})).is_err());
}

#[test]
fn payload_digest_is_sha256_of_canonical_bytes() {
    let builder = EventProofBuilder::new();
    let hash = builder.payload_digest(&json!({"a": 1})).unwrap();
    assert!(hash.as_str().starts_with("sha256:"));
    // Stable digest for canonical `{"a":1}`.
    assert_eq!(
        hash.as_str(),
        "sha256:015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
    );
}

#[test]
fn public_key_material_jwk_decodes_to_raw_bytes() {
    let value = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    });
    let key = PublicKeyMaterial::Jwk { value };
    let raw = key.ed25519_bytes().unwrap();
    assert_eq!(raw.len(), 32);
}

#[test]
fn did_key_multibase_requires_the_ed25519_multicodec_even_for_a_valid_signature() {
    use ed25519_dalek::{Signer as _, SigningKey};

    let fixture: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../arkret/spec/v1/artifacts/fixtures/did-webvh-witness-fixture.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let witness = &fixture["cryptographic_vectors"][0]["public_fixture_keys"][0];
    let multibase = witness["public_key_multibase"].as_str().unwrap();
    let raw = arkret_canonical::decode_ed25519_multibase(multibase).unwrap();
    assert_eq!(
        PublicKeyMaterial::Ed25519Multibase {
            value: multibase.to_owned(),
        }
        .ed25519_bytes()
        .unwrap(),
        raw,
    );
    assert_eq!(
        format!("sha256:{}", arkret_canonical::sha256_hex(raw)),
        witness["fingerprint"].as_str().unwrap(),
    );

    let signer = SigningKey::from_bytes(&[7u8; 32]);
    let raw = signer.verifying_key().to_bytes();
    let message = b"formal did:key multicodec boundary";
    let signature = base64url_encode(signer.sign(message).to_bytes());
    let valid = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&raw);
    assert!(verify_detached_ed25519_signature(
        &PublicKeyMaterial::Ed25519Multibase { value: valid },
        message,
        &signature,
    ));

    for invalid in [
        arkret_canonical::encode_multibase_base58btc(raw),
        arkret_canonical::encode_multibase_base58btc([vec![0xec, 0x01], raw.to_vec()].concat()),
    ] {
        let material = PublicKeyMaterial::Ed25519Multibase { value: invalid };
        assert!(material.ed25519_bytes().is_err());
        assert!(!verify_detached_ed25519_signature(
            &material, message, &signature,
        ));
    }
}

#[cfg(feature = "signer")]
#[test]
fn ed25519_signer_round_trips_through_event_verifier() {
    use serde_json::json;
    let signer =
        Ed25519DetachedJwsSigner::from_seed([1u8; 32], "did:webvh:z6mkfixture:alice.example#key-1");
    let verifier = Ed25519DetachedJwsVerifier::new();
    let public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: signer.verifying_key().to_bytes().to_vec(),
    };
    let builder = EventProofBuilder::new();
    let signed = builder.sign(&json!({"hello": "world"}), &signer).unwrap();
    verifier
        .verify(&signed.canonical_bytes, &signed.signature, &public_key)
        .unwrap();
}

#[cfg(feature = "signer")]
#[test]
fn ed25519_generic_detached_jws_round_trips() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let signer =
        Ed25519DetachedJwsSigner::from_seed([2u8; 32], "did:webvh:z6mkfixture:bob.example#key-1");
    let bytes = canonical::canonical_json_bytes(&json!({"a": 1, "b": 2})).unwrap();
    let jws = signer.sign_detached_jws(&bytes);
    let verifier = Ed25519DetachedJwsVerifier::new();
    let public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: signer.verifying_key().to_bytes().to_vec(),
    };
    verifier
        .verify_detached_jws(&jws, &bytes, &public_key)
        .unwrap();
    // Tampering MUST fail.
    let mut tampered = bytes;
    tampered.push(b'!');
    assert!(
        verifier
            .verify_detached_jws(&jws, &tampered, &public_key)
            .is_err()
    );

    let signature = jws.rsplit('.').next().unwrap();
    let bad_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let header_tampered = format!("{bad_header}..{signature}");
    assert!(
        verifier
            .verify_detached_jws(
                &header_tampered,
                &tampered[..tampered.len() - 1],
                &public_key
            )
            .is_err()
    );

    let crit_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"Ed25519","typ":"JWT","crit":["b64"]}"#);
    let crit_tampered = format!("{crit_header}..{signature}");
    assert!(
        verifier
            .verify_detached_jws(&crit_tampered, &tampered[..tampered.len() - 1], &public_key)
            .is_err()
    );
}

#[cfg(feature = "signer")]
#[test]
fn event_proof_verifier_requires_the_explicit_realm_digest_suite() {
    let actor = arkret_wire::ActorId::service(
        arkret_wire::DidCoreId::new("ak:did_core:web:blake.example").unwrap(),
    );
    let verification_method = DidUrl::new("did:web:blake.example#key-1".to_owned()).unwrap();
    let canonical_bytes = canonical::canonical_json_bytes(&json!({"realm": "blake"})).unwrap();
    let digest = Hash::new(canonical::digest(
        arkret_canonical::DigestSuite::Blake3,
        &canonical_bytes,
    ))
    .unwrap();
    let signer = Ed25519DetachedJwsSigner::from_seed([23u8; 32], verification_method.as_str());
    let mut proof = build_proof_envelope(verification_method, digest.clone(), None, None, "");
    let binding = proof.canonical_binding_bytes(&digest, &actor).unwrap();
    proof.signature = Some(signer.sign_raw_base64url(&binding));
    let public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: signer.verifying_key().to_bytes().to_vec(),
    };

    verify_ed25519_event_proof_with_digest_suite(
        &proof,
        &canonical_bytes,
        &actor,
        &public_key,
        arkret_canonical::DigestSuite::Blake3,
    )
    .unwrap();
    let jws = signer.sign_detached_jws(&binding);
    let envelope = |carrier: &str| {
        build_proof_envelope(
            proof.verification_method.clone(),
            digest.clone(),
            None,
            None,
            carrier,
        )
    };
    let raw = proof.signature.as_deref().unwrap();
    assert_eq!(envelope(raw).ed25519_signature().unwrap(), raw);
    assert!(envelope(&jws).validate().is_err());
    assert!(
        envelope(&format!("eyJhbGciOiJFZDI1NTE5In0..{raw}"))
            .validate()
            .is_err()
    );
    let mut invalid = proof.clone();
    invalid.signature = Some(jws.rsplit('.').next().unwrap().to_owned());
    assert!(verify_ed25519_event_binding(&invalid, &digest, &actor, &public_key).is_err());
    invalid.signature = Some(jws);
    assert!(verify_ed25519_event_binding(&invalid, &digest, &actor, &public_key).is_err());
    invalid.signature = None;
    assert!(verify_ed25519_event_binding(&invalid, &digest, &actor, &public_key).is_err());
    assert!(verify_ed25519_event_proof(&proof, &canonical_bytes, &actor, &public_key).is_err());
}

#[test]
fn realm_signal_proof_binds_the_current_device_public_did() {
    use arkret_wire::{
        ActorId, BotId, DeviceId, RealmActorId, RealmId, ScopeRef, SignalClass, StreamCommitId,
    };
    use ed25519_dalek::{Signer as _, SigningKey};
    let realm = RealmId::new("ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI").unwrap();
    let device = DeviceId::new("ak:device:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap();
    let actor = ActorId::Realm {
        realm_actor_id: RealmActorId::new(
            realm.clone(),
            BotId::new("ak:bot:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB").unwrap(),
        )
        .unwrap(),
    };
    let signer = SigningKey::from_bytes(&[27; 32]);
    let public = signer.verifying_key().to_bytes();
    let method = |bytes: &[u8; 32]| {
        DidUrl::new(format!(
            "did:key:{}#{device}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(bytes)
        ))
        .unwrap()
    };
    let key = PublicKeyMaterial::Ed25519Raw {
        bytes: public.to_vec(),
    };
    let mut envelope = arkret_wire::test_support::structural_signal_envelope_at(
        ScopeRef::Realm { realm_id: realm },
        actor,
        device.clone(),
        method(&public),
        StreamCommitId::from_digest([18; 32]),
        SignalClass::Session,
        "2026-11-11T00:00:00Z".parse().unwrap(),
        "2026-11-11T00:00:20Z".parse().unwrap(),
    );
    let sign = |signal: &SignalEnvelope| {
        base64url_encode(
            signer
                .sign(&signal.proof_binding_bytes().unwrap())
                .to_bytes(),
        )
    };
    envelope.proof.signature = Some(sign(&envelope));
    verify_ed25519_signal_proof(&envelope, &key).unwrap();
    let mut invalid_ttl = envelope.clone();
    invalid_ttl.expires_at = invalid_ttl.sent_at;
    assert!(verify_ed25519_signal_signature(&invalid_ttl, &key).is_err());
    invalid_ttl.proof.signature = Some(sign(&invalid_ttl));
    verify_ed25519_signal_signature(&invalid_ttl, &key).unwrap();
    assert!(verify_ed25519_signal_proof(&invalid_ttl, &key).is_err());
    envelope.proof.verification_method =
        method(&SigningKey::from_bytes(&[28; 32]).verifying_key().to_bytes());
    envelope.proof.signature = Some(sign(&envelope));
    assert!(matches!(
        verify_ed25519_signal_proof(&envelope, &key),
        Err(VerifierError::Binding(_))
    ));
}
