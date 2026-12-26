//! Current Agent canonical authorization and claim helpers.

use arkret_canonical::{Timestamp, base64url_decode, canonical};
use arkret_models_collaboration::agent_scope::AgentRequestedScopeDisclosure;
/// The immutable provision ceiling commitment digest is defined with the
/// agent lifecycle models and surfaced by the signature owner.
pub use arkret_models_collaboration::agent_scope::agent_requested_scope_digest;
use arkret_models_identity::AgentRuntimePublicKey as PublicKey;
use arkret_wire::{
    AccountId, ActorId, AgentRuntimeClaimPublicKey, AgentRuntimeKeyClaim,
    AgentRuntimeKeyClaimProof, Base64UrlString, Did, DidCoreId, DidUrl, Event, EventKind, Hash,
    ProofContextId, RealmId, project_did_to_core_id,
};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::Serialize;

use crate::error::{Error, Result};

/// Verify H's original request evidence at G. The caller resolves the exact
/// method against the authorized home station, independently of the carrier.
/// Terminal decisions and deadline checks belong to the locked commit path.
pub fn verify_home_request_attestation(
    evidence: &arkret_wire::HomeRequestAttestation,
    controller: &AccountId,
    realm: &RealmId,
    authorized_method: &DidUrl,
    key: &crate::PublicKeyMaterial,
) -> std::result::Result<(), crate::VerifierError> {
    if &evidence.controller_account_id != controller
        || evidence.home_station_id != controller.station_id
        || &evidence.target_realm_id != realm
        || &evidence.verification_method != authorized_method
    {
        return Err(crate::VerifierError::Binding(
            "home request authority mismatch".into(),
        ));
    }
    let bytes = evidence
        .signing_bytes()
        .map_err(|e| crate::VerifierError::Binding(e.to_string()))?;
    crate::protocol_api::proof::verify_ed25519_raw_transcript_signature(
        &bytes,
        &evidence.signature,
        key,
    )
}

#[test]
fn home_request_signature_cannot_move_between_requests() {
    let key = SigningKey::from_bytes(&[31; 32]);
    let public = crate::PublicKeyMaterial::Ed25519Raw {
        bytes: key.verifying_key().to_bytes().to_vec(),
    };
    let realm = "ak:realm:AUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB";
    let mut evidence: arkret_wire::HomeRequestAttestation = serde_json::from_value(serde_json::json!({
        "home_station_id":"ak:did_core:web:home.example",
        "controller_account_id":{"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:home.example"},
        "agent_id":"ak:did_core:web:agent.example","target_realm_id":realm,
        "request_event_id":"ak:event:AU62qUQ83H-Du4C96vrpNb09ZTyqFclQyyJYLYbS5tU_",
        "descriptor_digest":format!("sha256:{}", "c".repeat(64)),
        "request_expires_at":"2026-01-01T00:00:00.000Z",
        "verification_method":"did:web:home.example#sign","signature":""
    })).unwrap();
    let mut descriptor: arkret_wire::HomeRequestDescriptor =
        serde_json::from_value(serde_json::json!({
            "request_id":"ak:request:01970000-0000-7000-8000-000000000001",
            "request_canonical_digest":format!("sha256:{}", "c".repeat(64)),
            "proposed_action":"publish","target_descriptor":{"kind":"realm","realm_id":realm},
        }))
        .unwrap();
    evidence.descriptor_digest = descriptor.digest().unwrap();
    evidence.verify_descriptor(&descriptor).unwrap();
    descriptor.request_id =
        arkret_wire::RequestId::new("ak:request:01970000-0000-7000-8000-000000000002").unwrap();
    assert!(evidence.verify_descriptor(&descriptor).is_err());
    let peer = serde_json::to_value(arkret_wire::PeerAgentActionRequestSettleRequestBody {
        attestation: evidence.clone(),
    })
    .unwrap();
    assert!(peer["attestation"].get("request_id").is_none());
    assert!(
        serde_json::from_value::<arkret_wire::SelfAgentActionRequestSettleRequestBody>(
            peer.clone()
        )
        .is_err()
    );
    let mut leaked = peer;
    leaked["descriptor"] = serde_json::to_value(descriptor).unwrap();
    assert!(
        serde_json::from_value::<arkret_wire::PeerAgentActionRequestSettleRequestBody>(leaked)
            .is_err()
    );
    let method = evidence.verification_method.clone();
    let controller = evidence.controller_account_id.clone();
    let target = evidence.target_realm_id.clone();
    evidence.signature =
        arkret_canonical::base64url_encode(key.sign(&evidence.signing_bytes().unwrap()).to_bytes());
    verify_home_request_attestation(&evidence, &controller, &target, &method, &public).unwrap();
    evidence.descriptor_digest =
        arkret_wire::Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
    assert!(
        verify_home_request_attestation(&evidence, &controller, &target, &method, &public).is_err()
    );
}

/// Verify the single Ed25519 signature using an independently authorized controller
/// key. Admission additionally requires the current challenge, window, birth
/// commitment and a single atomic consume by the verifier.
pub fn verify_requested_scope_disclosure_proof(
    disclosure: &AgentRequestedScopeDisclosure,
    key: &crate::PublicKeyMaterial,
) -> std::result::Result<(), crate::VerifierError> {
    disclosure
        .validate()
        .map_err(|e| crate::VerifierError::Binding(e.to_string()))?;
    let [proof] = &disclosure.proofs;
    let bytes = disclosure
        .canonical_proof_binding_bytes(proof)
        .map_err(|e| crate::VerifierError::Binding(e.to_string()))?;
    crate::protocol_api::proof::verify_ed25519_raw_transcript_signature(
        &bytes,
        &proof.signature,
        key,
    )
}

/// Verify that an exact Agent signing method belongs to the stable Agent id.
///
/// This is a projection check, not string prefix comparison: the DID URL
/// carries a resolvable complete DID while `agent_id` remains the stable
/// [`DidCoreId`] used by pairing, sessions, actors, and indexes.
pub fn validate_agent_verification_method(
    agent_id: &DidCoreId,
    verification_method: &DidUrl,
) -> Result<()> {
    let controller = verification_method
        .as_str()
        .split_once('#')
        .map(|(controller, _)| controller)
        .expect("DidUrl always contains a fragment");
    let controller =
        Did::new(controller.to_owned()).map_err(|reason| Error::Protocol(reason.to_string()))?;
    let projected = project_did_to_core_id(&controller)
        .map_err(|reason| Error::Protocol(reason.to_string()))?;
    if &projected != agent_id {
        return Err(Error::Protocol(
            "agent runtime verification_method must belong to agent_id".to_owned(),
        ));
    }
    Ok(())
}

pub fn agent_runtime_public_key_digest(public_key: &impl Serialize) -> Result<Hash> {
    parse_agent_runtime_public_key(public_key, None).map(|validated| validated.public_key_digest)
}

/// A closed canonical Agent runtime key.
///
/// `identity/key-management.md` §7.9 fixes one digest domain for this key: the
/// SHA-256 of the decoded 32-byte Ed25519 bytes, with no second DTO digest
/// retained. The pairing request and the authorization therefore name the same
/// value through this one field; two same-valued fields only invited
/// cross-domain comparisons that could never disagree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedAgentRuntimePublicKey {
    pub public_key: PublicKey,
    pub raw_public_key: [u8; 32],
    pub public_key_digest: Hash,
}

/// Parse and validate the sole v1 Agent runtime key profile.
///
/// The request DTO is closed to `OKP` + `Ed25519`, its `verification_method` must equal the
/// request verification method, and the key must use the canonical unpadded
/// base64url encoding of exactly 32 bytes.
pub fn validate_agent_runtime_public_key(
    public_key: &impl Serialize,
    expected_verification_method: &DidUrl,
) -> Result<ValidatedAgentRuntimePublicKey> {
    parse_agent_runtime_public_key(public_key, Some(expected_verification_method))
}

fn parse_agent_runtime_public_key(
    public_key: &impl Serialize,
    expected_verification_method: Option<&DidUrl>,
) -> Result<ValidatedAgentRuntimePublicKey> {
    let public_key = serde_json::to_value(public_key).map_err(|error| {
        Error::Protocol(format!(
            "agent runtime public_key must serialize to JSON: {error}"
        ))
    })?;
    let key: PublicKey = serde_json::from_value(public_key).map_err(|error| {
        Error::Protocol(format!(
            "agent runtime public_key must match public_key schema: {error}"
        ))
    })?;
    if key.kty.as_str() != "OKP" {
        return Err(Error::Protocol(
            "agent runtime public_key.kty must be OKP".to_owned(),
        ));
    }
    if key.algorithm.as_str() != "Ed25519" {
        return Err(Error::Protocol(
            "agent runtime public_key.algorithm must be Ed25519".to_owned(),
        ));
    }
    if expected_verification_method
        .is_some_and(|expected| key.verification_method.as_str() != expected.as_str())
    {
        return Err(Error::Protocol(
            "agent runtime public_key.verification_method must match verification_method"
                .to_owned(),
        ));
    }
    let raw_public_key = base64url_decode(key.key.as_bytes())?;
    let raw_public_key: [u8; 32] = raw_public_key.try_into().map_err(|_| {
        Error::Protocol("agent runtime public_key.key must be a 32-byte Ed25519 key".to_owned())
    })?;
    if arkret_canonical::base64url_encode(raw_public_key) != key.key.as_str() {
        return Err(Error::Protocol(
            "agent runtime public_key.key must use canonical unpadded base64url".to_owned(),
        ));
    }
    crate::native_ed25519_key(&raw_public_key).map_err(|_| {
        Error::Protocol("agent runtime public_key.key must be an Ed25519 curve point".to_owned())
    })?;
    let public_key_digest =
        Hash::new(canonical::sha256_digest(raw_public_key)).map_err(Error::from)?;
    Ok(ValidatedAgentRuntimePublicKey {
        public_key: key,
        raw_public_key,
        public_key_digest,
    })
}

#[derive(Serialize)]
struct AgentRuntimeKeyClaimTranscript<'a> {
    agent_account_id: &'a AccountId,
    context: &'static str,
    controller_account_id: &'a AccountId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    created_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    expires_at: Timestamp,
    principal_control_realm_id: &'a RealmId,
    #[serde(skip_serializing_if = "Option::is_none")]
    runtime_installation_id: Option<&'a arkret_wire::RuntimeInstallationId>,
    public_key_digest: &'a str,
    signature_algorithm: &'static str,
}

/// Build the canonical JCS transcript bytes for
/// `ak.agent_runtime_key_claim_proof.v1` (`0940`).
pub fn agent_runtime_key_claim_proof_transcript(
    agent_account_id: &AccountId,
    controller_account_id: &AccountId,
    principal_control_realm_id: &RealmId,
    runtime_installation_id: Option<&arkret_wire::RuntimeInstallationId>,
    public_key_digest: &Hash,
    created_at: Timestamp,
    expires_at: Timestamp,
) -> Result<Vec<u8>> {
    let transcript = AgentRuntimeKeyClaimTranscript {
        agent_account_id,
        context: ProofContextId::AGENT_RUNTIME_KEY_CLAIM_PROOF_V1,
        controller_account_id,
        created_at,
        expires_at,
        principal_control_realm_id,
        runtime_installation_id,
        public_key_digest: public_key_digest.as_str(),
        signature_algorithm: "Ed25519",
    };
    arkret_wire::native_signing_bytes(
        ProofContextId::AGENT_RUNTIME_KEY_CLAIM_PROOF_V1,
        &transcript,
    )
    .map_err(Error::from)
}

/// Build and sign a target-bound [`AgentRuntimeKeyClaim`] (`0940`).
pub fn build_agent_runtime_key_claim(
    signing_key: &SigningKey,
    agent_account_id: AccountId,
    controller_account_id: AccountId,
    principal_control_realm_id: RealmId,
    created_at: Timestamp,
    expires_at: Timestamp,
) -> Result<AgentRuntimeKeyClaim> {
    build_agent_runtime_key_claim_with_installation(
        signing_key,
        agent_account_id,
        controller_account_id,
        principal_control_realm_id,
        None,
        created_at,
        expires_at,
    )
}

/// Include the optional physical installation in the same signed claim as its target.
pub fn build_agent_runtime_key_claim_with_installation(
    signing_key: &SigningKey,
    agent_account_id: AccountId,
    controller_account_id: AccountId,
    principal_control_realm_id: RealmId,
    runtime_installation_id: Option<arkret_wire::RuntimeInstallationId>,
    created_at: Timestamp,
    expires_at: Timestamp,
) -> Result<AgentRuntimeKeyClaim> {
    let raw_pk = signing_key.verifying_key().to_bytes();
    let key_b64 = Base64UrlString::new(arkret_canonical::base64url_encode(raw_pk))
        .map_err(|e| Error::Protocol(e.to_owned()))?;
    let public_key = AgentRuntimeClaimPublicKey::ed25519(key_b64);
    let public_key_digest = Hash::new(canonical::sha256_digest(raw_pk)).map_err(Error::from)?;
    let transcript = agent_runtime_key_claim_proof_transcript(
        &agent_account_id,
        &controller_account_id,
        &principal_control_realm_id,
        runtime_installation_id.as_ref(),
        &public_key_digest,
        created_at,
        expires_at,
    )?;
    let signature_bytes = signing_key.sign(&transcript).to_bytes();
    let signature = Base64UrlString::new(arkret_canonical::base64url_encode(signature_bytes))
        .map_err(|e| Error::Protocol(e.to_owned()))?;
    let claim = AgentRuntimeKeyClaim {
        agent_account_id,
        controller_account_id,
        principal_control_realm_id,
        runtime_installation_id,
        public_key,
        proof_of_possession: AgentRuntimeKeyClaimProof {
            signature_algorithm: "Ed25519".to_owned(),
            expires_at,
            created_at,
            signature,
        },
    };
    claim.validate()?;
    Ok(claim)
}

/// Validate and cryptographically verify an [`AgentRuntimeKeyClaim`] against
/// `now` (`created_at <= now + 30s`, `0 < expires_at - created_at <= 300s`,
/// `now < expires_at`). Returns the decoded 32-byte raw Ed25519 public key
/// and its SHA-256 digest.
pub fn verify_agent_runtime_key_claim(
    claim: &AgentRuntimeKeyClaim,
    now: Timestamp,
) -> Result<([u8; 32], Hash)> {
    let raw_pk = claim.public_key.validate()?;
    let raw_sig = claim.proof_of_possession.validate()?;
    if !arkret_wire::ProtocolTimeToleranceScenario::AgentRuntimeClaim
        .accepts_at(claim.proof_of_possession.created_at, now)
    {
        return Err(Error::Protocol(
            "agent runtime key claim created_at exceeds future clock skew".to_owned(),
        ));
    }
    if now >= claim.proof_of_possession.expires_at {
        return Err(Error::Protocol(
            "agent runtime key claim has expired".to_owned(),
        ));
    }
    let verifying_key = crate::native_ed25519_key(&raw_pk).map_err(|_| {
        Error::Protocol("agent runtime claim public_key.key is not a valid Ed25519 key".to_owned())
    })?;
    let public_key_digest = Hash::new(canonical::sha256_digest(raw_pk)).map_err(Error::from)?;
    let transcript = agent_runtime_key_claim_proof_transcript(
        &claim.agent_account_id,
        &claim.controller_account_id,
        &claim.principal_control_realm_id,
        claim.runtime_installation_id.as_ref(),
        &public_key_digest,
        claim.proof_of_possession.created_at,
        claim.proof_of_possession.expires_at,
    )?;
    let signature = Signature::from_bytes(&raw_sig);
    verifying_key
        .verify_strict(&transcript, &signature)
        .map_err(|_| {
            Error::Protocol("agent runtime key claim PoP signature is invalid".to_owned())
        })?;
    Ok((raw_pk, public_key_digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_disclosure_verifies_original_controller_kat() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/agent-vectors-fixture.json")
                .unwrap();
        let case = fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["case_id"] == "agent_requested_scope_privacy")
            .unwrap();
        let disclosure: AgentRequestedScopeDisclosure =
            serde_json::from_value(case["disclosure"].clone()).unwrap();
        let key = crate::PublicKeyMaterial::Ed25519Raw {
            bytes: base64url_decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").unwrap(),
        };
        verify_requested_scope_disclosure_proof(&disclosure, &key).unwrap();
        disclosure.validate_at(disclosure.issued_at).unwrap();
        assert!(
            disclosure
                .validate_at(disclosure.issued_at - jiff::SignedDuration::from_millis(1))
                .is_err()
        );
        assert!(disclosure.validate_at(disclosure.expires_at).is_err());
        let mut future = disclosure.clone();
        future.proofs[0].created_at =
            disclosure.issued_at + jiff::SignedDuration::from_millis(30_000);
        future.validate_at(disclosure.issued_at).unwrap();
        future.proofs[0].created_at += jiff::SignedDuration::from_millis(1);
        assert!(future.validate_at(disclosure.issued_at).is_err());
        let mut expired = disclosure;
        expired.expires_at = expired.issued_at + jiff::SignedDuration::from_millis(300_001);
        assert!(expired.validate().is_err());
        for field in [
            "agent_id",
            "controller_principal_id",
            "verifier_id",
            "audience",
            "challenge",
            "request_id",
        ] {
            let mut altered = case["disclosure"].clone();
            altered[field] = match field {
                "agent_id" | "controller_principal_id" | "verifier_id" => {
                    serde_json::json!("ak:did_core:web:unrelated.example")
                }
                "request_id" => {
                    serde_json::json!("ak:request:01970000-0000-7000-8000-000000000021")
                }
                _ => serde_json::json!("other-target-000001"),
            };
            let wrong = serde_json::from_value(altered).unwrap();
            assert!(
                verify_requested_scope_disclosure_proof(&wrong, &key).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn target_bound_runtime_key_claim_matches_spec_vector() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/agent-vectors-fixture.json")
                .unwrap();
        let vector_case = fixture["schema_validation_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["case_id"] == "target_bound_runtime_key_claim")
            .expect("target_bound_runtime_key_claim case");
        let claim: AgentRuntimeKeyClaim =
            serde_json::from_value(vector_case["instance"].clone()).unwrap();
        let now = claim.proof_of_possession.created_at + jiff::SignedDuration::from_secs(30);
        let (_raw_pk, digest) = verify_agent_runtime_key_claim(&claim, now).unwrap();

        let installation = arkret_wire::RuntimeInstallationId::new(
            "ak:runtime_installation:01904100-0000-7000-8000-000000000001",
        )
        .unwrap();
        let mut signed = build_agent_runtime_key_claim_with_installation(
            &SigningKey::from_bytes(&[17; 32]),
            claim.agent_account_id.clone(),
            claim.controller_account_id.clone(),
            claim.principal_control_realm_id.clone(),
            Some(installation.clone()),
            claim.proof_of_possession.created_at,
            claim.proof_of_possession.expires_at,
        )
        .unwrap();
        verify_agent_runtime_key_claim(&signed, now).unwrap();
        let mut json = serde_json::to_value(&signed).unwrap();
        assert_eq!(json["runtime_installation_id"], installation.as_str());
        json["runtime_installation_id"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<AgentRuntimeKeyClaim>(json).is_err());
        signed.runtime_installation_id = Some(
            arkret_wire::RuntimeInstallationId::new(
                "ak:runtime_installation:01904100-0000-7000-8000-000000000002",
            )
            .unwrap(),
        );
        assert!(verify_agent_runtime_key_claim(&signed, now).is_err());
        signed.runtime_installation_id = None;
        assert!(verify_agent_runtime_key_claim(&signed, now).is_err());
        assert!(
            serde_json::to_value(&signed)
                .unwrap()
                .get("runtime_installation_id")
                .is_none()
        );

        let acceptance_case = fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["vector"] == "ak.vector.agent.runtime_key_authorization.v1")
            .expect("canonical_transcript_json case");
        assert_eq!(
            digest.as_str(),
            acceptance_case["public_key_digest"].as_str().unwrap()
        );
        let transcript = agent_runtime_key_claim_proof_transcript(
            &claim.agent_account_id,
            &claim.controller_account_id,
            &claim.principal_control_realm_id,
            claim.runtime_installation_id.as_ref(),
            &digest,
            claim.proof_of_possession.created_at,
            claim.proof_of_possession.expires_at,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(transcript)
                .unwrap()
                .strip_prefix("ak.agent_runtime_key_claim_proof.v1\n")
                .unwrap(),
            acceptance_case["canonical_transcript_json"]
                .as_str()
                .unwrap()
        );
    }
}

/// Bind the owned Agent's Ed25519 birth key to its controller and frozen PCR inputs.
pub fn sign_agent_birth_anchor(
    key: &SigningKey,
    agent_id: &DidCoreId,
    controller: &AccountId,
    salt: &arkret_wire::GenesisSalt,
    scope: &Hash,
) -> Result<arkret_models_kernel::events_payloads::realm::BirthAnchorAssertion> {
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
    if agent_id.as_str() != format!("ak:did_core:key:{multibase}") {
        return Err(Error::Protocol(
            "birth signing key differs from Agent id".into(),
        ));
    }
    let message = agent_birth_transcript(agent_id, controller, salt, scope)?;
    let signature = arkret_canonical::base64url_encode(key.sign(&message).to_bytes());
    Ok(
        arkret_models_kernel::events_payloads::realm::BirthAnchorAssertion {
            signature_algorithm: "Ed25519".into(),
            requested_scope_digest: scope.clone(),
            signature: Base64UrlString::new(signature)
                .map_err(|e| Error::Protocol(e.to_owned()))?,
        },
    )
}

fn agent_birth_transcript(
    agent_id: &DidCoreId,
    controller: &AccountId,
    salt: &arkret_wire::GenesisSalt,
    scope: &Hash,
) -> Result<Vec<u8>> {
    if scope.digest_suite()? != arkret_canonical::DigestSuite::Sha256 {
        return Err(Error::Protocol("Agent birth scope requires SHA-256".into()));
    }
    let transcript = serde_json::json!({
        "signature_algorithm": "Ed25519",
        "agent_id": agent_id,
        "controller_account_id": controller,
        "station_id": controller.station_id,
        "genesis_salt": salt,
        "requested_scope_digest": scope,
    });
    let mut message = arkret_wire::DomainSeparationId::AGENT_BIRTH_ANCHOR_BINDING_V1
        .as_bytes()
        .to_vec();
    message.push(b'\n');
    message.extend(canonical::canonical_json_bytes(&transcript)?);
    Ok(message)
}

/// Verify the detached assertion against the birth DID's embedded public key.
/// The caller supplies the initial scope commitment from the controller's declaration.
pub fn verify_agent_birth_anchor(
    proof: &arkret_models_kernel::events_payloads::realm::BirthAnchorAssertion,
    agent_id: &DidCoreId,
    controller: &AccountId,
    salt: &arkret_wire::GenesisSalt,
    scope: &Hash,
) -> Result<()> {
    let invalid = || Error::Protocol("invalid Agent birth anchor assertion".into());
    let multibase = agent_id
        .as_str()
        .strip_prefix("ak:did_core:key:")
        .ok_or_else(invalid)?;
    let bytes = arkret_canonical::decode_ed25519_multibase(multibase).map_err(|_| invalid())?;
    let key = crate::native_ed25519_key(&bytes).map_err(|_| invalid())?;
    let raw = base64url_decode(proof.signature.as_str()).map_err(|_| invalid())?;
    if proof.signature_algorithm != "Ed25519"
        || &proof.requested_scope_digest != scope
        || arkret_canonical::base64url_encode(&raw) != proof.signature.as_str()
    {
        return Err(invalid());
    }
    let signature = Signature::from_slice(&raw).map_err(|_| invalid())?;
    key.verify_strict(
        &agent_birth_transcript(agent_id, controller, salt, scope)?,
        &signature,
    )
    .map_err(|_| invalid())
}

/// Verify the immutable birth commitment from the original Agent PCR genesis
/// alone. This does not authenticate the separate controller producer proof.
pub fn verify_agent_genesis_birth(genesis: &Event) -> Result<()> {
    use arkret_models_kernel::events_payloads::realm::{RealmCreatePayload, RealmPurpose};
    let invalid = || Error::Protocol("invalid portable Agent genesis birth anchor".into());
    let agent = genesis.actor_id.as_account_id().ok_or_else(invalid)?;
    let controller = genesis
        .executed_by
        .as_ref()
        .and_then(ActorId::as_account_id)
        .ok_or_else(invalid)?;
    if genesis.kind != EventKind::RealmCreate
        || genesis.scope_ref != arkret_wire::ScopeRef::RealmGenesis
        || genesis.applet_id.is_some()
        || agent.station_id != controller.station_id
        || agent.principal_id == controller.principal_id
        || genesis.authorization_ref.as_deref()
            != Some(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
    {
        return Err(invalid());
    }
    let payload: RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&genesis.payload)?)?;
    payload.object.validate()?;
    let resolution = payload
        .object
        .initial_resolution
        .as_ref()
        .ok_or_else(invalid)?;
    let head = arkret_canonical::sha256_digest(resolution.did.as_str().as_bytes());
    if payload.object.purpose != RealmPurpose::AgentControl
        || payload.object.governance_station_id != agent.station_id
        || project_did_to_core_id(&resolution.did)? != agent.principal_id
        || resolution.method_history_head != head
        || resolution.version_id != format!("synthetic-did-{head}")
    {
        return Err(invalid());
    }
    let proof = payload
        .birth_anchor_assertion
        .as_ref()
        .ok_or_else(invalid)?;
    verify_agent_birth_anchor(
        proof,
        &agent.principal_id,
        controller,
        &payload.object.genesis_salt,
        &proof.requested_scope_digest,
    )?;
    genesis.verify_event_id_matches_content_with_digest_suite(
        genesis.event_id.digest_suite_code().digest_suite(),
    )?;
    Ok(())
}

/// Verify the birth assertion and all references joining the two originals.
/// Producer signatures and the Station's controller policy are checked separately.
pub fn verify_agent_provision(
    request: &arkret_models_collaboration::agent_operations::AgentProvisionRequestBody,
) -> Result<()> {
    request
        .validate()
        .map_err(|e| Error::Protocol(e.to_string()))?;
    let controller = request
        .provision_event
        .event
        .actor_id
        .as_account_id()
        .ok_or_else(|| Error::Protocol("Agent controller Account missing".into()))?;
    let payload: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&request.genesis_event.event.payload)?)?;
    let agent_id = request
        .agent_id()
        .map_err(|e| Error::Protocol(e.to_string()))?;
    let scope =
        agent_requested_scope_digest(agent_id, &controller.principal_id, &request.requested_scope)
            .map_err(|e| Error::Protocol(e.to_string()))?;
    let proof = payload
        .birth_anchor_assertion
        .as_ref()
        .ok_or_else(|| Error::Protocol("Agent birth proof missing".into()))?;
    verify_agent_birth_anchor(
        proof,
        agent_id,
        controller,
        &payload.object.genesis_salt,
        &scope,
    )
}

#[test]
fn birth_proof_is_bound_to_key_and_scope() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let public =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
    let agent = DidCoreId::new(format!("ak:did_core:key:{public}")).unwrap();
    let owner = AccountId::new(
        DidCoreId::new("ak:did_core:web:owner.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let salt =
        arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let scope = Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    let proof = sign_agent_birth_anchor(&key, &agent, &owner, &salt, &scope).unwrap();
    verify_agent_birth_anchor(&proof, &agent, &owner, &salt, &scope).unwrap();
    assert!(verify_agent_birth_anchor(&proof, &owner.principal_id, &owner, &salt, &scope).is_err());
    let signature =
        Signature::from_slice(&base64url_decode(proof.signature.as_str()).unwrap()).unwrap();
    let transcript = |digest: &Hash| {
        let mut message = b"ak.agent.birth_anchor_binding.v1\n".to_vec();
        message.extend(canonical::canonical_json_bytes(&serde_json::json!({
            "agent_id": agent, "controller_account_id": owner, "station_id": owner.station_id,
            "genesis_salt": salt, "requested_scope_digest": digest, "signature_algorithm": "Ed25519",
        })).unwrap());
        message
    };
    key.verifying_key()
        .verify_strict(&transcript(&scope), &signature)
        .unwrap();
    let changed = Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
    assert!(
        key.verifying_key()
            .verify_strict(&transcript(&changed), &signature)
            .is_err()
    );
    assert!(sign_agent_birth_anchor(&key, &owner.principal_id, &owner, &salt, &scope).is_err());
}
