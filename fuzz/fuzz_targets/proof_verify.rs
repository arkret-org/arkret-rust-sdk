#![no_main]

//! Fuzz the detached-JWS proof verifier
//! (`arkret_signatures::proof::verify_ed25519_detached_jws_proof`) and the
//! public-key material decoder. Both consume attacker-controlled bytes (a
//! wire `ProducerEventProof` plus resolver-supplied key material) and MUST fail closed
//! without panicking: a malformed proof or key is a rejection, never a crash
//! and never a spurious "valid".

use arkret_canonical::base64url_encode;
use arkret_signatures::proof::{PublicKeyMaterial, verify_ed25519_detached_jws_proof};
use arkret_wire::{ActorId, DidCoreId, ProducerEventProof};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Split the input: first 32 bytes seed the "public key", the rest is the
    // fuzzed proof JSON. This keeps the key well-formed-length so the verifier
    // exercises the signature path rather than bailing early on key length.
    let (key_part, rest) = if data.len() >= 32 {
        data.split_at(32)
    } else {
        (data, &[][..])
    };
    let mut key_bytes = [0u8; 32];
    let copy_len = key_part.len().min(32);
    key_bytes[..copy_len].copy_from_slice(&key_part[..copy_len]);
    let public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: key_bytes.to_vec(),
    };

    let actor_id = ActorId::service(
        DidCoreId::new("ak:did_core:web:fuzz.example").expect("static DID core ID"),
    );
    // Keep a structural path to the cryptographic verifier even when a random
    // input cannot deserialize as a proof or supply valid compact JWS syntax.
    let mut signature = [0u8; 64];
    let signature_len = rest.len().min(signature.len());
    signature[..signature_len].copy_from_slice(&rest[..signature_len]);
    let structured: ProducerEventProof = serde_json::from_value(serde_json::json!({
        "verification_method": "did:web:fuzz.example#signer",
        "created_at": "2026-01-01T00:00:00.000Z",
        "jws": format!("{}..{}",
            base64url_encode(br#"{"alg":"Ed25519"}"#),
            base64url_encode(signature))
    }))
    .expect("static proof shape with fuzzed signature");
    let _ = verify_ed25519_detached_jws_proof(
        &structured,
        b"fuzz-canonical-bytes",
        &actor_id,
        &public_key,
    );

    // Independently retain unrestricted JSON ingestion coverage.
    if let Ok(proof) = serde_json::from_slice::<ProducerEventProof>(rest) {
        let _ = verify_ed25519_detached_jws_proof(
            &proof,
            b"fuzz-canonical-bytes",
            &actor_id,
            &public_key,
        );
    }
});
