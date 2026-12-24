//! Canonical device-pairing challenge transcript generation and verification.

use arkret_canonical::Timestamp;
use arkret_models_kernel::device_pairing::{
    DeviceMetadata, DevicePairingBootstrap, DevicePairingCandidatePop, DevicePairingCode,
    DevicePairingCreateRequestBody, DevicePairingCreateResponseBody, DevicePairingNonce,
    DevicePairingRequestId, DevicePairingTargetProof, UnsignedDevicePairingTargetProof,
};
use arkret_models_kernel::governance::agent_artifacts::PublicKey;
#[cfg(test)]
use arkret_wire::DeviceId;
use arkret_wire::{AccountId, Base64UrlString, EndpointSubject, Hash, NonEmptyString};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signer as _;
use serde::Serialize;

const SERVER_TRANSCRIPT: &str = "ak.device-pairing.challenge.v1";

#[derive(Clone, Debug)]
pub struct ServerDevicePairingChallenge {
    pub client_nonce: DevicePairingNonce,
    pub device_pairing_request_id: DevicePairingRequestId,
    pub expires_at: Timestamp,
    pub gate_audience_uri: String,
    pub pairing_code: DevicePairingCode,
    pub server_nonce: DevicePairingNonce,
    pub display_name: Option<NonEmptyString>,
    pub device_metadata: Option<DeviceMetadata>,
}

impl ServerDevicePairingChallenge {
    pub fn from_create(
        request: &DevicePairingCreateRequestBody,
        outcome: &DevicePairingCreateResponseBody,
    ) -> Self {
        Self {
            client_nonce: request.target_proof.client_nonce.clone(),
            display_name: request.display_name.clone(),
            device_metadata: request.device_metadata.clone(),
            device_pairing_request_id: outcome.device_pairing_request_id.clone(),
            expires_at: outcome.expires_at,
            gate_audience_uri: outcome.gate_audience_uri.clone(),
            pairing_code: outcome.pairing_code.clone(),
            server_nonce: outcome.server_nonce.clone(),
        }
    }

    pub fn from_bootstrap(bootstrap: &DevicePairingBootstrap) -> Self {
        Self {
            client_nonce: bootstrap.client_nonce.clone(),
            display_name: bootstrap.display_name.clone(),
            device_metadata: bootstrap.device_metadata.clone(),
            device_pairing_request_id: bootstrap.device_pairing_request_id.clone(),
            expires_at: bootstrap.expires_at,
            gate_audience_uri: bootstrap.gate_audience_uri.clone(),
            pairing_code: bootstrap.pairing_code.clone(),
            server_nonce: bootstrap.server_nonce.clone(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DevicePairingProofError {
    #[error("device pairing public key is not a supported Ed25519 key")]
    UnsupportedKey,
    #[error("device pairing verification_method does not match new_device_public_key.device_id")]
    VerificationMethodMismatch,
    #[error(
        "device pairing proof signature_algorithm does not match new_device_public_key.algorithm"
    )]
    AlgorithmMismatch,
    #[error("device pairing proof uses the wrong transcript")]
    TranscriptMismatch,
    #[error("device pairing challenge has expired")]
    Expired,
    #[error("device pairing transcript digest mismatch")]
    DigestMismatch,
    #[error("device pairing signature is malformed")]
    MalformedSignature,
    #[error("device pairing signature verification failed")]
    SignatureInvalid,
    #[error("device pairing target attestation is bound to a different account")]
    AccountMismatch,
    #[error("device pairing transcript could not be canonicalized: {0}")]
    Canonical(#[from] arkret_canonical::CanonicalError),
    #[error("device pairing wire value is invalid: {0}")]
    Wire(#[from] arkret_wire::WireError),
}

/// Sign the target-owned accepted-device possession attestation that travels
/// out of band to the approving sibling.
pub fn sign_device_pairing_target_proof(
    unsigned: UnsignedDevicePairingTargetProof,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<DevicePairingTargetProof, DevicePairingProofError> {
    let input = unsigned.signing_input()?;
    let signature = arkret_wire::Ed25519Signature::new(
        URL_SAFE_NO_PAD.encode(signing_key.sign(&input).to_bytes()),
    )?;
    let attestation = unsigned.attach_signature(signature);
    verify_device_pairing_target_proof(&attestation)?;
    Ok(attestation)
}

/// Verify the target-device possession proof independently of the approving
/// device Event. The authority submit path binds this proof to the exact
/// Producer Event before admission.
pub fn verify_device_pairing_target_proof(
    attestation: &DevicePairingTargetProof,
) -> Result<(), DevicePairingProofError> {
    let multibase = attestation
        .device_public_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or(DevicePairingProofError::UnsupportedKey)?;
    let public_key = arkret_canonical::decode_ed25519_multibase(multibase)
        .map_err(|_| DevicePairingProofError::UnsupportedKey)?;
    let verifying_key = crate::native_ed25519_key(&public_key)
        .map_err(|_| DevicePairingProofError::UnsupportedKey)?;
    let signature = URL_SAFE_NO_PAD
        .decode(attestation.device_signature.as_str())
        .map_err(|_| DevicePairingProofError::MalformedSignature)?;
    let signature = ed25519_dalek::Signature::from_slice(&signature)
        .map_err(|_| DevicePairingProofError::MalformedSignature)?;
    verifying_key
        .verify_strict(&attestation.signing_input()?, &signature)
        .map_err(|_| DevicePairingProofError::SignatureInvalid)
}

#[derive(Serialize)]
struct ServerTranscriptBody<'a> {
    client_nonce: &'a str,
    device_pairing_request_id: &'a str,
    #[serde(serialize_with = "arkret_canonical::serde_helpers::serialize_canonical_timestamp")]
    expires_at: Timestamp,
    gate_audience_uri: &'a str,
    device_metadata_digest: &'a str,
    new_device_pubkey_digest: &'a str,
    pairing_code: &'a str,
    server_nonce: &'a str,
}

pub fn server_device_pairing_transcript(
    public_key: &PublicKey,
    challenge: &ServerDevicePairingChallenge,
) -> Result<(Vec<u8>, Hash), DevicePairingProofError> {
    arkret_models_kernel::device_pairing::validate_pairing_key(public_key)?;
    let public_key_digest = arkret_canonical::canonical_sha256(public_key)?;
    let metadata_digest = arkret_canonical::canonical_sha256(&serde_json::json!({
        "display_name": &challenge.display_name, "device_metadata": &challenge.device_metadata
    }))?;
    let body = ServerTranscriptBody {
        client_nonce: challenge.client_nonce.as_str(),
        device_pairing_request_id: challenge.device_pairing_request_id.as_str(),
        expires_at: challenge.expires_at,
        gate_audience_uri: &challenge.gate_audience_uri,
        device_metadata_digest: &metadata_digest,
        new_device_pubkey_digest: &public_key_digest,
        pairing_code: challenge.pairing_code.as_str(),
        server_nonce: challenge.server_nonce.as_str(),
    };
    let mut bytes = format!("{SERVER_TRANSCRIPT}\n").into_bytes();
    bytes.extend(arkret_canonical::canonical_json_bytes(&body)?);
    let digest = Hash::new(format!("sha256:{}", arkret_canonical::sha256_hex(&bytes)))
        .map_err(arkret_wire::WireError::from)?;
    Ok((bytes, digest))
}

/// Sign the candidate endpoint PoP (`ak.endpoint_auth.capability_candidate_pop.v1`)
/// for device pairing (`0810` §2.1). `endpoint_subject.algorithms` MUST already be
/// canonically sorted and deduplicated by the candidate device before signing.
pub fn sign_device_pairing_candidate_pop(
    account_id: AccountId,
    device_generation: u64,
    endpoint_subject: EndpointSubject,
    candidate_issued_at: Timestamp,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<DevicePairingCandidatePop, DevicePairingProofError> {
    let mut pop = DevicePairingCandidatePop {
        account_id,
        device_generation,
        endpoint_subject,
        candidate_issued_at,
        candidate_pop_signature: Base64UrlString::new("A".repeat(86))
            .map_err(|e| arkret_wire::WireError::Protocol(e.to_owned()))?,
    };
    let input = pop.signing_input()?;
    let sig = signing_key.sign(&input);
    pop.candidate_pop_signature = Base64UrlString::new(URL_SAFE_NO_PAD.encode(sig.to_bytes()))
        .map_err(|e| arkret_wire::WireError::Protocol(e.to_owned()))?;
    verify_device_pairing_candidate_pop(&pop)?;
    Ok(pop)
}

/// Verify the candidate endpoint PoP (`ak.endpoint_auth.capability_candidate_pop.v1`)
/// directly over the received wire fields without re-sorting `algorithms`.
pub fn verify_device_pairing_candidate_pop(
    pop: &DevicePairingCandidatePop,
) -> Result<(), DevicePairingProofError> {
    let EndpointSubject::HumanDevice { signing_key, .. } = &pop.endpoint_subject else {
        return Err(DevicePairingProofError::UnsupportedKey);
    };
    let raw_key = URL_SAFE_NO_PAD
        .decode(signing_key.as_str())
        .map_err(|_| DevicePairingProofError::UnsupportedKey)?;
    let key_bytes: [u8; 32] = raw_key
        .try_into()
        .map_err(|_| DevicePairingProofError::UnsupportedKey)?;
    let verifying_key = crate::native_ed25519_key(&key_bytes)
        .map_err(|_| DevicePairingProofError::UnsupportedKey)?;
    let raw_sig = URL_SAFE_NO_PAD
        .decode(pop.candidate_pop_signature.as_str())
        .map_err(|_| DevicePairingProofError::MalformedSignature)?;
    if URL_SAFE_NO_PAD.encode(&raw_sig) != pop.candidate_pop_signature.as_str() {
        return Err(DevicePairingProofError::MalformedSignature);
    }
    let sig = ed25519_dalek::Signature::from_slice(&raw_sig)
        .map_err(|_| DevicePairingProofError::MalformedSignature)?;
    let input = pop.signing_input()?;
    verifying_key
        .verify_strict(&input, &sig)
        .map_err(|_| DevicePairingProofError::SignatureInvalid)
}

/// Decode a multibase base58btc X25519 HPKE public key (`[0xec, 0x01, ...32B...]`)
/// into its canonical 32-byte raw unpadded base64url representation.
pub fn multibase_hpke_key_to_base64url(
    multibase_hpke_key: &str,
) -> Result<Base64UrlString, DevicePairingProofError> {
    let decoded = arkret_canonical::decode_multibase_base58btc(multibase_hpke_key)
        .map_err(|_| DevicePairingProofError::DigestMismatch)?;
    let Some(raw) = decoded.strip_prefix(&[0xec, 0x01]) else {
        return Err(DevicePairingProofError::DigestMismatch);
    };
    if raw.len() != 32 {
        return Err(DevicePairingProofError::DigestMismatch);
    }
    Base64UrlString::new(URL_SAFE_NO_PAD.encode(raw))
        .map_err(|e| arkret_wire::WireError::Protocol(e.to_owned()).into())
}

/// Verify first admission of a new pairing (`0810` §2.1). Independently verifies
/// both `target_proof` (no `device_generation`) and `candidate_pop` (without
/// rewriting `algorithms`), then cross-checks all shared fields. Exact retries
/// use the stored result and must not restart this freshness window.
pub fn verify_device_pairing_create(
    request: &DevicePairingCreateRequestBody,
    expected_account_id: &AccountId,
    expected_gate_audience_uri: &str,
    now: Timestamp,
) -> Result<PublicKey, DevicePairingProofError> {
    let proof = &request.target_proof;
    let pop = &request.candidate_pop;
    if !arkret_wire::ProtocolTimeToleranceScenario::TargetProof.accepts_at(proof.issued_at, now) {
        return Err(DevicePairingProofError::Expired);
    }
    if !arkret_wire::ProtocolTimeToleranceScenario::CandidateIssue
        .accepts_at(pop.candidate_issued_at, now)
    {
        return Err(DevicePairingProofError::Expired);
    }
    verify_device_pairing_originals(proof, pop, expected_account_id, expected_gate_audience_uri)
}

/// Verify both originals and derive the unique pairing key. Only exact retries
/// may reuse stored admission without a fresh time and generation check.
pub fn verify_device_pairing_originals(
    proof: &DevicePairingTargetProof,
    pop: &DevicePairingCandidatePop,
    expected_account_id: &AccountId,
    expected_gate_audience_uri: &str,
) -> Result<PublicKey, DevicePairingProofError> {
    if expected_gate_audience_uri != proof.gate_audience_uri {
        return Err(DevicePairingProofError::DigestMismatch);
    }
    verify_device_pairing_candidate_pop(pop)?;
    if &pop.account_id != expected_account_id {
        return Err(DevicePairingProofError::AccountMismatch);
    }
    let EndpointSubject::HumanDevice {
        device_id,
        signing_key,
        hpke_key,
        algorithms,
    } = &pop.endpoint_subject
    else {
        return Err(DevicePairingProofError::UnsupportedKey);
    };
    let expected_hpke_b64 = multibase_hpke_key_to_base64url(proof.hpke_key.as_str())?;
    let expected_algorithms: Vec<String> = proof
        .algorithms
        .iter()
        .map(|item| item.as_str().to_owned())
        .collect();
    if device_id != &proof.device_id
        || hpke_key != &expected_hpke_b64
        || algorithms != &expected_algorithms
    {
        return Err(DevicePairingProofError::DigestMismatch);
    }
    let key = PublicKey {
        kty: NonEmptyString::new("OKP").expect("constant"),
        algorithm: NonEmptyString::new("Ed25519").expect("constant"),
        device_id: device_id.clone(),
        key: signing_key.clone(),
        key_digest: None,
    };
    verify_bound_target_key(&key, expected_account_id, proof)?;
    Ok(key)
}

/// Verify a stored pairing against the server challenge and expected account.
pub fn verify_server_device_pairing_target_proof(
    public_key: &PublicKey,
    challenge: &ServerDevicePairingChallenge,
    expected_account_id: &AccountId,
    proof: &DevicePairingTargetProof,
    verification_time: Timestamp,
) -> Result<(), DevicePairingProofError> {
    if challenge.expires_at <= verification_time {
        return Err(DevicePairingProofError::Expired);
    }
    if proof.client_nonce != challenge.client_nonce
        || proof.gate_audience_uri != challenge.gate_audience_uri
    {
        return Err(DevicePairingProofError::DigestMismatch);
    }
    verify_bound_target_key(public_key, expected_account_id, proof)
}

fn verify_bound_target_key(
    public_key: &PublicKey,
    expected_account_id: &AccountId,
    proof: &DevicePairingTargetProof,
) -> Result<(), DevicePairingProofError> {
    if &proof.account_id != expected_account_id {
        return Err(DevicePairingProofError::AccountMismatch);
    }
    if proof.device_id.as_str() != public_key.device_id.as_str() {
        return Err(DevicePairingProofError::VerificationMethodMismatch);
    }
    let target_key = arkret_canonical::decode_ed25519_multibase(
        proof
            .device_public_key_did
            .as_str()
            .strip_prefix("did:key:")
            .ok_or(DevicePairingProofError::UnsupportedKey)?,
    )
    .map_err(|_| DevicePairingProofError::UnsupportedKey)?;
    validate_public_key(public_key, &target_key)?;
    verify_device_pairing_target_proof(proof)
}

fn validate_public_key(
    public_key: &PublicKey,
    expected_bytes: &[u8; 32],
) -> Result<(), DevicePairingProofError> {
    if public_key.key_digest.is_some()
        || public_key.kty.as_str() != "OKP"
        || public_key.algorithm.as_str() != "Ed25519"
    {
        return Err(DevicePairingProofError::UnsupportedKey);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(public_key.key.as_str())
        .map_err(|_| DevicePairingProofError::UnsupportedKey)?;
    if decoded.as_slice() != expected_bytes {
        return Err(DevicePairingProofError::UnsupportedKey);
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;

    fn account_fixture() -> AccountId {
        AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:webvh:z6mkfixture:station.example").unwrap(),
        )
    }

    fn fixture() -> (
        PublicKey,
        ServerDevicePairingChallenge,
        ed25519_dalek::SigningKey,
    ) {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
        let public_key = PublicKey {
            kty: NonEmptyString::new("OKP").unwrap(),
            device_id: DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").unwrap(),
            algorithm: NonEmptyString::new("Ed25519").unwrap(),
            key: Base64UrlString::new(
                URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes()),
            )
            .unwrap(),
            key_digest: None,
        };
        let challenge = ServerDevicePairingChallenge {
            client_nonce: DevicePairingNonce::new("AAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            device_pairing_request_id: DevicePairingRequestId::new(
                "device_pairing_request:01904100-0000-7000-8000-000000000002".to_owned(),
            )
            .unwrap(),
            expires_at: "2026-07-26T00:10:00.000Z".parse::<Timestamp>().unwrap(),
            gate_audience_uri: "https://account.example".to_owned(),
            pairing_code: DevicePairingCode::new("ABCDEFGH".to_owned()).unwrap(),
            server_nonce: DevicePairingNonce::new("BBBBBBBBBBBBBBBBBBBBBB").unwrap(),
            display_name: None,
            device_metadata: None,
        };
        (public_key, challenge, signing_key)
    }

    #[test]
    fn server_transcript_round_trip_and_tamper_rejection() {
        let (public_key, challenge, signing_key) = fixture();
        let (_, digest) = server_device_pairing_transcript(&public_key, &challenge).unwrap();
        let mut echoed = public_key.clone();
        echoed.key_digest = Some(digest.clone());
        assert!(server_device_pairing_transcript(&echoed, &challenge).is_err());
        let metadata = serde_json::json!({"display_name":"duplicate"});
        assert!(serde_json::from_value::<DeviceMetadata>(metadata).is_err());
        let mut empty_metadata = challenge.clone();
        empty_metadata.device_metadata = Some(DeviceMetadata::default());
        assert_ne!(
            digest,
            server_device_pairing_transcript(&public_key, &empty_metadata)
                .unwrap()
                .1
        );
        let outcome = DevicePairingCreateResponseBody {
            device_pairing_request_id: challenge.device_pairing_request_id.clone(),
            pairing_code: challenge.pairing_code.clone(),
            gate_audience_uri: challenge.gate_audience_uri.clone(),
            server_nonce: challenge.server_nonce.clone(),
            expires_at: challenge.expires_at,
        };
        let mut value = serde_json::to_value(&outcome).unwrap();
        assert!(value.get("state").is_none());
        value["state"] = serde_json::json!("ready_for_claim");
        assert!(serde_json::from_value::<DevicePairingCreateResponseBody>(value).is_err());
        let raw_hpke = [11_u8; 32];
        let mut multibase_hpke_bytes = vec![0xec, 0x01];
        multibase_hpke_bytes.extend_from_slice(&raw_hpke);
        let multibase_hpke = NonEmptyString::new(arkret_canonical::encode_multibase_base58btc(
            &multibase_hpke_bytes,
        ))
        .unwrap();
        let hpke_suite = arkret_wire::generated::HPKE_SUITES[2].canonical_id;
        let issued_at = challenge.expires_at - jiff::SignedDuration::from_mins(1);
        let unsigned = UnsignedDevicePairingTargetProof::new(
            account_fixture(),
            DeviceId::new(public_key.device_id.as_str()).unwrap(),
            arkret_wire::DidKey::new(format!(
                "did:key:{}",
                arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                    signing_key.verifying_key().as_bytes()
                )
            ))
            .unwrap(),
            multibase_hpke.clone(),
            vec![
                NonEmptyString::new("Ed25519").unwrap(),
                NonEmptyString::new(hpke_suite).unwrap(),
            ],
            arkret_models_kernel::device_pairing::PairingProofContext {
                gate_audience_uri: challenge.gate_audience_uri.clone(),
                client_nonce: challenge.client_nonce.clone(),
                issued_at,
            },
        )
        .unwrap();
        let proof = sign_device_pairing_target_proof(unsigned, &signing_key).unwrap();
        let candidate_pop = sign_device_pairing_candidate_pop(
            account_fixture(),
            1,
            EndpointSubject::HumanDevice {
                device_id: proof.device_id.clone(),
                signing_key: public_key.key.clone(),
                hpke_key: Base64UrlString::new(URL_SAFE_NO_PAD.encode(raw_hpke)).unwrap(),
                algorithms: vec!["Ed25519".to_owned(), hpke_suite.to_owned()],
            },
            issued_at,
            &signing_key,
        )
        .unwrap();
        let verification_time = issued_at;
        verify_server_device_pairing_target_proof(
            &public_key,
            &challenge,
            &account_fixture(),
            &proof,
            verification_time,
        )
        .unwrap();
        let mut tampered = challenge.clone();
        tampered.gate_audience_uri = "https://attacker.example".to_owned();
        assert!(
            verify_server_device_pairing_target_proof(
                &public_key,
                &tampered,
                &account_fixture(),
                &proof,
                verification_time
            )
            .is_err()
        );
        let mut tampered = challenge.clone();
        tampered.display_name = Some(NonEmptyString::new("attacker label").unwrap());
        assert_ne!(
            digest,
            server_device_pairing_transcript(&public_key, &tampered)
                .unwrap()
                .1
        );
        let request = DevicePairingCreateRequestBody {
            target_proof: proof.clone(),
            candidate_pop,
            display_name: None,
            device_metadata: None,
        };
        assert_eq!(
            verify_device_pairing_create(
                &request,
                &account_fixture(),
                &challenge.gate_audience_uri,
                proof.issued_at
            )
            .unwrap(),
            public_key
        );
        for field in [
            "device_id",
            "client_nonce",
            "new_device_public_key",
            "hpke_key",
            "algorithms",
        ] {
            let mut echo = serde_json::to_value(&request).unwrap();
            echo[field] = serde_json::Value::Null;
            assert!(serde_json::from_value::<DevicePairingCreateRequestBody>(echo).is_err());
        }
        for (elapsed_ms, ok) in [
            (-30001, false),
            (-30000, true),
            (-1, true),
            (0, true),
            (299999, true),
            (300000, false),
        ] {
            assert_eq!(
                verify_device_pairing_create(
                    &request,
                    &account_fixture(),
                    &challenge.gate_audience_uri,
                    proof.issued_at + jiff::SignedDuration::from_millis(elapsed_ms)
                )
                .is_ok(),
                ok
            );
        }
        tampered.client_nonce = challenge.server_nonce.clone();
        assert!(
            verify_server_device_pairing_target_proof(
                &public_key,
                &tampered,
                &account_fixture(),
                &proof,
                verification_time
            )
            .is_err()
        );
        assert!(
            verify_server_device_pairing_target_proof(
                &public_key,
                &challenge,
                &account_fixture(),
                &proof,
                challenge.expires_at
            )
            .is_err()
        );
        let other_account = AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:webvh:z6mkfixture:mallory.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:webvh:z6mkfixture:station.example").unwrap(),
        );
        assert!(matches!(
            verify_server_device_pairing_target_proof(
                &public_key,
                &challenge,
                &other_account,
                &proof,
                verification_time
            ),
            Err(DevicePairingProofError::AccountMismatch)
        ));
        let mut tampered = proof;
        tampered.hpke_key = NonEmptyString::new("wrong-hpke-key").unwrap();
        assert!(
            verify_server_device_pairing_target_proof(
                &public_key,
                &challenge,
                &account_fixture(),
                &tampered,
                verification_time
            )
            .is_err()
        );
    }

    fn target_proof_fixture(
        signing_key: &ed25519_dalek::SigningKey,
    ) -> UnsignedDevicePairingTargetProof {
        let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            signing_key.verifying_key().as_bytes(),
        );
        UnsignedDevicePairingTargetProof::new(
            account_fixture(),
            DeviceId::new("ak:device:01904100-0000-7000-8000-000000000009").unwrap(),
            arkret_wire::DidKey::new(format!("did:key:{multibase}")).unwrap(),
            NonEmptyString::new("hpke-public-key-fixture").unwrap(),
            vec![NonEmptyString::new("Ed25519").unwrap()],
            arkret_models_kernel::device_pairing::PairingProofContext {
                gate_audience_uri: "https://account.example".into(),
                client_nonce: DevicePairingNonce::new("AAAAAAAAAAAAAAAAAAAAAA").unwrap(),
                issued_at: "2026-11-01T00:00:00.000Z".parse().unwrap(),
            },
        )
        .unwrap()
    }

    #[test]
    fn target_proof_signing_input_and_wire_shape_are_fixed() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[9_u8; 32]);
        let unsigned = target_proof_fixture(&signing_key);
        let did_key = format!(
            "did:key:{}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                signing_key.verifying_key().as_bytes()
            )
        );
        assert_eq!(
            String::from_utf8(unsigned.signing_input().unwrap()).unwrap(),
            format!(
                "ak.device_authorize_accepted_device_possession_proof.v1\n\
                 {{\"account_id\":{{\
                 \"principal_id\":\"ak:did_core:webvh:z6mkfixture:alice.example\",\
                 \"station_id\":\"ak:did_core:webvh:z6mkfixture:station.example\"}},\
                 \"algorithms\":[\"Ed25519\"],\"client_nonce\":\"AAAAAAAAAAAAAAAAAAAAAA\",\
                 \"device_id\":\"ak:device:01904100-0000-7000-8000-000000000009\",\
                 \"device_public_key_did\":\"{did_key}\",\
                 \"gate_audience_uri\":\"https://account.example\",\
                 \"hpke_key\":\"hpke-public-key-fixture\",\
                 \"issued_at\":\"2026-11-01T00:00:00.000Z\"}}"
            )
        );

        let attestation = sign_device_pairing_target_proof(unsigned, &signing_key).unwrap();
        verify_device_pairing_target_proof(&attestation).unwrap();
        let value = serde_json::to_value(&attestation).unwrap();
        assert!(value.get("device_key_algorithm").is_none());
        assert!(value.get("authorization_binding_kind").is_none());
        assert!(value["device_signature"].is_string());
    }

    #[test]
    fn target_proof_rejects_tampering_polymorphic_signature_and_bad_algorithm_set() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[10_u8; 32]);
        let mut attestation =
            sign_device_pairing_target_proof(target_proof_fixture(&signing_key), &signing_key)
                .unwrap();
        attestation.hpke_key = NonEmptyString::new("tampered-hpke-key").unwrap();
        assert!(matches!(
            verify_device_pairing_target_proof(&attestation),
            Err(DevicePairingProofError::SignatureInvalid)
        ));

        let original =
            sign_device_pairing_target_proof(target_proof_fixture(&signing_key), &signing_key)
                .unwrap();
        let valid = original.device_signature.as_str();
        assert_eq!(valid.len(), 86);
        for bad in [
            serde_json::json!({"alg":"ed25519","signature":valid}),
            serde_json::json!(format!("{valid}=")),
            serde_json::json!(&valid[..85]),
            serde_json::json!(format!("{}B", &valid[..85])),
        ] {
            let mut wire = serde_json::to_value(&original).unwrap();
            wire["device_signature"] = bad;
            assert!(serde_json::from_value::<DevicePairingTargetProof>(wire).is_err());
        }
        let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[11_u8; 32]);
        assert!(
            sign_device_pairing_target_proof(target_proof_fixture(&wrong_key), &signing_key)
                .is_err()
        );

        let device_id = DeviceId::new("ak:device:01904100-0000-7000-8000-000000000009").unwrap();
        let did_key = arkret_wire::DidKey::new(format!(
            "did:key:{}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                signing_key.verifying_key().as_bytes()
            )
        ))
        .unwrap();
        let context = arkret_models_kernel::device_pairing::PairingProofContext {
            gate_audience_uri: "https://account.example".into(),
            client_nonce: DevicePairingNonce::new("AAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            issued_at: "2026-11-01T00:00:00.000Z".parse().unwrap(),
        };
        for algorithms in [
            Vec::new(),
            vec![
                NonEmptyString::new("MLS").unwrap(),
                NonEmptyString::new("Ed25519").unwrap(),
            ],
            vec![
                NonEmptyString::new("Ed25519").unwrap(),
                NonEmptyString::new("Ed25519").unwrap(),
            ],
        ] {
            assert!(
                UnsignedDevicePairingTargetProof::new(
                    account_fixture(),
                    device_id.clone(),
                    did_key.clone(),
                    NonEmptyString::new("hpke-public-key-fixture").unwrap(),
                    algorithms,
                    context.clone(),
                )
                .is_err()
            );
        }
    }
}
