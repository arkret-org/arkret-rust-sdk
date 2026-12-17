//! Agent key-pairing canonical binding helpers.

use arkret_canonical::{base64url_decode, canonical};
use arkret_models_collaboration::agent_operations::AgentPairingBootstrap;
/// The immutable provision ceiling commitment digest is defined with the
/// agent lifecycle models and surfaced by the signature owner.
pub use arkret_models_collaboration::agent_scope::agent_requested_scope_digest;
use arkret_models_collaboration::agent_scope::{
    AgentKeyPairRequestBody, AgentRequestedScopeDisclosure, AgentRuntimeApprovalRequestBody,
    AgentRuntimeKeyAlgorithm, AgentRuntimeKeyPossessionProof, AgentRuntimeKeyPossessionProofKind,
    AgentRuntimePublicKey as PublicKey,
    agent_runtime_key_binding_digest as model_agent_runtime_key_binding_digest,
};
use arkret_models_collaboration::events_payloads::agent::{
    AgentKeyAuthorizePayload, AgentKeyAuthorizePayloadRuntimeAttestation,
};
use arkret_wire::{
    AGENT_RUNTIME_KEY_CLAIM_MAX_CLOCK_SKEW, AccountId, ActorId, AgentRuntimeAttestation,
    AgentRuntimeClaimPublicKey, AgentRuntimeKeyClaim, AgentRuntimeKeyClaimProof, Base64UrlString,
    DeviceId, Did, DidCoreId, DidUrl, Event, EventKind, Hash, NonEmptyString, ProofContextId,
    RealmId, project_did_to_core_id,
};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::Serialize;
use serde_json::Value;

use crate::error::{Error, Result};

/// Verify the single detached JWS using an independently authorized controller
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
    crate::protocol_api::proof::verify_detached_jws_over(&proof.jws, &bytes, key)
}

/// A runtime-key request body together with the digest of the runtime key it
/// carries. v1 has one Agent runtime key digest domain, the SHA-256 of the
/// decoded 32-byte Ed25519 key, so this is the same value the controller-side
/// authorize event commits.
#[derive(Clone, Debug)]
pub struct RuntimeKeyRequest<T> {
    pub body: T,
    pub runtime_request_public_key_digest: Hash,
}

/// Build and sign the two runtime-key pairing request shapes from one
/// bootstrap and Ed25519 signing key.
pub struct RuntimeKeyRequestBuilder<'a> {
    signing_key: &'a SigningKey,
    bootstrap: AgentPairingBootstrap,
    verification_method: String,
    proof_created_at: DateTime<Utc>,
    proof_expires_at: DateTime<Utc>,
    runtime_attestation: Option<AgentKeyAuthorizePayloadRuntimeAttestation>,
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

impl<'a> RuntimeKeyRequestBuilder<'a> {
    /// Build a runtime-key request for an already selected Agent verification
    /// method.
    ///
    /// Agent identity references use the stable [`DidCoreId`] carried by the
    /// bootstrap, while the authorized signing key is named by this complete
    /// DID URL. Validation projects the method controller back to the stable
    /// id; callers must not manufacture a DID by treating the core id as one.
    pub fn new_with_verification_method(
        signing_key: &'a SigningKey,
        bootstrap: AgentPairingBootstrap,
        verification_method: &DidUrl,
    ) -> Self {
        let proof_created_at = Utc::now();
        let proof_expires_at = std::cmp::min(
            bootstrap.pairing_expires_at,
            proof_created_at + chrono::Duration::seconds(300),
        );
        Self {
            signing_key,
            bootstrap,
            verification_method: verification_method.to_string(),
            proof_created_at,
            proof_expires_at,
            runtime_attestation: None,
        }
    }

    /// Convenience constructor for device-shaped method fragments.
    ///
    /// Agent runtimes whose accepted key uses another fragment shape should
    /// call [`Self::new_with_verification_method`] with the exact method.
    pub fn new(
        signing_key: &'a SigningKey,
        bootstrap: AgentPairingBootstrap,
        agent_did: &Did,
        endpoint_device_id: DeviceId,
    ) -> Self {
        let verification_method = DidUrl::new(format!("{agent_did}#{endpoint_device_id}"))
            .expect("validated DID and DeviceId form a valid verification method");
        Self::new_with_verification_method(signing_key, bootstrap, &verification_method)
    }

    #[must_use]
    pub fn proof_expires_at(mut self, proof_expires_at: DateTime<Utc>) -> Self {
        self.proof_expires_at = proof_expires_at;
        self
    }

    /// Override the verifier-visible proof creation time, primarily for
    /// deterministic protocol vectors.
    #[must_use]
    pub fn proof_created_at(mut self, proof_created_at: DateTime<Utc>) -> Self {
        self.proof_created_at = proof_created_at;
        self
    }

    #[must_use]
    pub fn runtime_attestation(
        mut self,
        runtime_attestation: AgentKeyAuthorizePayloadRuntimeAttestation,
    ) -> Self {
        self.runtime_attestation = Some(runtime_attestation);
        self
    }

    pub fn public_key(&self) -> Result<Value> {
        self.validate()?;
        Ok(serde_json::json!({
            "kty": "OKP",
            "verification_method": self.verification_method,
            "algorithm": "Ed25519",
            "key": arkret_canonical::base64url_encode(self.signing_key.verifying_key().to_bytes()),
        }))
    }

    pub fn runtime_request_public_key_digest(&self) -> Result<Hash> {
        agent_runtime_public_key_digest(&self.public_key()?)
    }

    pub fn build_approval_request(
        &self,
    ) -> Result<RuntimeKeyRequest<AgentRuntimeApprovalRequestBody>> {
        let (public_key, public_key_digest, proof_of_possession) = self.request_material()?;
        Ok(RuntimeKeyRequest {
            body: AgentRuntimeApprovalRequestBody {
                pairing_code: NonEmptyString::new(self.bootstrap.pairing_code.clone())
                    .map_err(|reason| Error::Protocol(reason.to_owned()))?,
                pairing_request_id: self.bootstrap.pairing_request_id.clone(),
                agent_id: self.bootstrap.agent_id.clone(),
                verification_method: DidUrl::new(self.verification_method.clone())
                    .map_err(|reason| Error::Protocol(reason.to_owned()))?,
                public_key,
                proof_of_possession,
                runtime_attestation: self.runtime_attestation.clone(),
            },
            runtime_request_public_key_digest: public_key_digest,
        })
    }

    pub fn build_key_pair_request(
        &self,
        approval_request_id: arkret_wire::OpaqueLocalId,
        requested_scope_disclosure: AgentRequestedScopeDisclosure,
        authorize_event: Event,
    ) -> Result<RuntimeKeyRequest<AgentKeyPairRequestBody>> {
        requested_scope_disclosure
            .validate()
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let pairing_id = self.bootstrap.pairing_request_id.as_str();
        let request_uuid = pairing_id
            .strip_prefix("agent_pairing_request:")
            .ok_or_else(|| Error::Protocol("invalid pairing challenge identifier".to_owned()))?;
        if requested_scope_disclosure.agent_id != self.bootstrap.agent_id
            || requested_scope_disclosure.verifier_id != self.bootstrap.service_id
            || requested_scope_disclosure.request_id.as_str()
                != format!("ak:request:{request_uuid}")
            || requested_scope_disclosure.challenge.as_str() != pairing_id
            || requested_scope_disclosure.audience.as_str()
                != "ak.gate.account.command.pair_agent_key.v1"
        {
            return Err(Error::Protocol(
                "scope disclosure is not bound to this pairing".to_owned(),
            ));
        }
        validate_pairing_authorize_event(
            &authorize_event,
            &self.bootstrap.agent_id,
            &self.bootstrap.service_id,
        )?;
        let payload = AgentKeyAuthorizePayload::try_from(&authorize_event)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        if payload.accountable_principal_id != requested_scope_disclosure.controller_principal_id
            || payload.agent_id != requested_scope_disclosure.agent_id
        {
            return Err(Error::Protocol(
                "scope presentation and key authorization principals differ".into(),
            ));
        }
        let own = self.public_key()?;
        if serde_json::to_value(&payload.public_key)? != own {
            return Err(Error::Protocol(
                "authorize Event does not carry this runtime key".to_owned(),
            ));
        }
        Ok(RuntimeKeyRequest {
            runtime_request_public_key_digest: agent_runtime_public_key_digest(&own)?,
            body: AgentKeyPairRequestBody {
                pairing_request_id: self.bootstrap.pairing_request_id.clone(),
                approval_request_id,
                requested_scope_disclosure,
                authorize_event: arkret_wire::EventAdmissionSubmission::new(authorize_event),
            },
        })
    }

    fn request_material(&self) -> Result<(PublicKey, Hash, AgentRuntimeKeyPossessionProof)> {
        let public_key_value = self.public_key()?;
        let public_key: PublicKey = serde_json::from_value(public_key_value.clone())?;
        let public_key_digest = agent_runtime_public_key_digest(&public_key_value)?;
        let proof_created_at =
            DateTime::<Utc>::from_timestamp_millis(self.proof_created_at.timestamp_millis())
                .ok_or_else(|| {
                    Error::Protocol(
                        "agent key proof created_at is outside the wire timestamp range".into(),
                    )
                })?;
        let proof_expires_at =
            DateTime::<Utc>::from_timestamp_millis(self.proof_expires_at.timestamp_millis())
                .ok_or_else(|| {
                    Error::Protocol(
                        "agent key proof expires_at is outside the wire timestamp range".into(),
                    )
                })?;
        if proof_created_at >= proof_expires_at
            || proof_expires_at > proof_created_at + chrono::Duration::seconds(300)
            || proof_expires_at > self.bootstrap.pairing_expires_at
        {
            return Err(Error::Protocol(
                "agent key proof lifetime must be within the live pairing window and at most 300 seconds"
                    .to_owned(),
            ));
        }
        let verification_method = DidUrl::new(self.verification_method.clone())
            .map_err(|reason| Error::Protocol(reason.to_owned()))?;
        let runtime_key_binding_digest = model_agent_runtime_key_binding_digest(
            &self.bootstrap.agent_id,
            &self.bootstrap.pairing_request_id,
            &verification_method,
            &public_key,
            self.runtime_attestation.as_ref(),
        );
        let runtime_key_binding_digest =
            runtime_key_binding_digest.map_err(|error| Error::Protocol(error.to_string()))?;
        let mut proof_of_possession = AgentRuntimeKeyPossessionProof {
            kind: AgentRuntimeKeyPossessionProofKind::AgentRuntimeKeyPossession,
            verification_method,
            signature_algorithm: AgentRuntimeKeyAlgorithm::Ed25519,
            challenge: self.bootstrap.pairing_request_id.clone(),
            audience_id: self.bootstrap.service_id.clone(),
            expires_at: proof_expires_at,
            created_at: proof_created_at,
            runtime_key_binding_digest,
            transcript_digest: Hash::new(format!("sha256:{}", "0".repeat(64)))
                .map_err(|reason| Error::Protocol(reason.to_string()))?,
            signature: Base64UrlString::new("AA")
                .map_err(|reason| Error::Protocol(reason.to_owned()))?,
        };
        let transcript = proof_of_possession
            .canonical_transcript_bytes(&self.bootstrap.pairing_code)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        proof_of_possession.transcript_digest = Hash::new(canonical::sha256_digest(&transcript))
            .map_err(|reason| Error::Protocol(reason.to_string()))?;
        let signature = self.signing_key.sign(&transcript);
        proof_of_possession.signature =
            Base64UrlString::new(arkret_canonical::base64url_encode(signature.to_bytes()))
                .map_err(|reason| Error::Protocol(reason.to_owned()))?;
        Ok((public_key, public_key_digest, proof_of_possession))
    }

    fn validate(&self) -> Result<()> {
        if self.bootstrap.pairing_request_id.trim().is_empty()
            || self.bootstrap.pairing_code.trim().is_empty()
        {
            return Err(Error::Protocol(
                "agent pairing bootstrap request id and code must not be empty".to_owned(),
            ));
        }
        let verification_method = DidUrl::new(self.verification_method.clone())
            .map_err(|reason| Error::Protocol(reason.to_owned()))?;
        validate_agent_verification_method(&self.bootstrap.agent_id, &verification_method)
    }
}

fn validate_pairing_authorize_event(
    authorize_event: &Event,
    agent_id: &DidCoreId,
    station_id: &DidCoreId,
) -> Result<()> {
    if authorize_event.kind != EventKind::AgentKeyAuthorize {
        return Err(Error::Protocol(
            "agent authorize_event.kind must be ak.agent.key.authorize".to_owned(),
        ));
    }
    if authorize_event.actor_id
        != ActorId::account(AccountId::new(agent_id.clone(), station_id.clone()))
    {
        return Err(Error::Protocol(
            "agent authorize_event.actor_id must match agent_id".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Serialize)]
struct AgentRuntimeKeyBinding<'a> {
    agent_id: &'a str,
    attestation_digest: &'a str,
    kind: &'static str,
    pairing_request_id: &'a str,
    public_key_digest: &'a str,
    verification_method: &'a str,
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
    VerifyingKey::from_bytes(&raw_public_key).map_err(|_| {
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

/// Digest the runtime attestation value used by the stable approval binding.
/// An absent attestation is represented by canonical JSON `null`.
pub fn agent_runtime_attestation_digest(runtime_attestation: Option<&Value>) -> Result<Hash> {
    Hash::new(canonical::canonical_sha256(
        runtime_attestation.unwrap_or(&Value::Null),
    )?)
    .map_err(Error::from)
}

/// Compute the stable runtime-key approval binding from source key material.
pub fn agent_runtime_key_binding_digest(
    agent_id: &DidCoreId,
    pairing_request_id: &str,
    verification_method: &str,
    public_key: &impl Serialize,
    runtime_attestation: Option<&Value>,
) -> Result<Hash> {
    let public_key_digest = agent_runtime_public_key_digest(public_key)?;
    let attestation_digest = agent_runtime_attestation_digest(runtime_attestation)?;
    agent_runtime_key_binding_digest_from_digests(
        agent_id,
        pairing_request_id,
        verification_method,
        &public_key_digest,
        &attestation_digest,
    )
}

/// Compute the stable runtime-key approval binding from persisted digests.
pub fn agent_runtime_key_binding_digest_from_digests(
    agent_id: &DidCoreId,
    pairing_request_id: &str,
    verification_method: &str,
    public_key_digest: &Hash,
    attestation_digest: &Hash,
) -> Result<Hash> {
    Hash::new(canonical::canonical_sha256(&AgentRuntimeKeyBinding {
        agent_id: agent_id.as_str(),
        attestation_digest: attestation_digest.as_str(),
        kind: "ak.agent.runtime_key_binding.v1",
        pairing_request_id,
        public_key_digest: public_key_digest.as_str(),
        verification_method,
    })?)
    .map_err(Error::from)
}

#[derive(Serialize)]
struct AgentRuntimeKeyClaimTranscript<'a> {
    agent_account_id: &'a AccountId,
    #[serde(skip_serializing_if = "Option::is_none")]
    attestation_digest: Option<&'a str>,
    context: &'static str,
    controller_account_id: &'a AccountId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    created_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    expires_at: DateTime<Utc>,
    principal_control_realm_id: &'a RealmId,
    public_key_digest: &'a str,
    signature_algorithm: &'static str,
}

/// Build the canonical JCS transcript bytes for
/// `ak.agent_runtime_key_claim_proof.v1` (`0940`).
pub fn agent_runtime_key_claim_proof_transcript(
    agent_account_id: &AccountId,
    controller_account_id: &AccountId,
    principal_control_realm_id: &RealmId,
    public_key_digest: &Hash,
    runtime_attestation: Option<&AgentRuntimeAttestation>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> Result<Vec<u8>> {
    let attestation_digest = match runtime_attestation {
        Some(att) => Some(Hash::new(canonical::canonical_sha256(att)?).map_err(Error::from)?),
        None => None,
    };
    let transcript = AgentRuntimeKeyClaimTranscript {
        agent_account_id,
        attestation_digest: attestation_digest.as_ref().map(Hash::as_str),
        context: ProofContextId::AGENT_RUNTIME_KEY_CLAIM_PROOF_V1,
        controller_account_id,
        created_at,
        expires_at,
        principal_control_realm_id,
        public_key_digest: public_key_digest.as_str(),
        signature_algorithm: "Ed25519",
    };
    canonical::canonical_json_bytes(&transcript).map_err(Error::from)
}

/// Build and sign a target-bound [`AgentRuntimeKeyClaim`] (`0940`).
pub fn build_agent_runtime_key_claim(
    signing_key: &SigningKey,
    agent_account_id: AccountId,
    controller_account_id: AccountId,
    principal_control_realm_id: RealmId,
    runtime_attestation: Option<AgentRuntimeAttestation>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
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
        &public_key_digest,
        runtime_attestation.as_ref(),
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
        public_key,
        runtime_attestation,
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
/// `now` (`created_at <= now + 60s`, `0 < expires_at - created_at <= 900s`,
/// `now < expires_at`). Returns the decoded 32-byte raw Ed25519 public key
/// and its SHA-256 digest.
pub fn verify_agent_runtime_key_claim(
    claim: &AgentRuntimeKeyClaim,
    now: DateTime<Utc>,
) -> Result<([u8; 32], Hash)> {
    let raw_pk = claim.public_key.validate()?;
    let raw_sig = claim.proof_of_possession.validate()?;
    if claim.proof_of_possession.created_at > now + AGENT_RUNTIME_KEY_CLAIM_MAX_CLOCK_SKEW {
        return Err(Error::Protocol(
            "agent runtime key claim created_at exceeds future clock skew".to_owned(),
        ));
    }
    if now >= claim.proof_of_possession.expires_at {
        return Err(Error::Protocol(
            "agent runtime key claim has expired".to_owned(),
        ));
    }
    let verifying_key = VerifyingKey::from_bytes(&raw_pk).map_err(|_| {
        Error::Protocol("agent runtime claim public_key.key is not a valid Ed25519 key".to_owned())
    })?;
    let public_key_digest = Hash::new(canonical::sha256_digest(raw_pk)).map_err(Error::from)?;
    let transcript = agent_runtime_key_claim_proof_transcript(
        &claim.agent_account_id,
        &claim.controller_account_id,
        &claim.principal_control_realm_id,
        &public_key_digest,
        claim.runtime_attestation.as_ref(),
        claim.proof_of_possession.created_at,
        claim.proof_of_possession.expires_at,
    )?;
    let signature = Signature::from_bytes(&raw_sig);
    verifying_key.verify(&transcript, &signature).map_err(|_| {
        Error::Protocol("agent runtime key claim PoP signature is invalid".to_owned())
    })?;
    Ok((raw_pk, public_key_digest))
}

#[cfg(test)]
mod tests {
    use arkret_models_collaboration::events_payloads::agent::AgentKeyScope;
    use arkret_wire::{DeviceId, Did, DidCoreId, EventId, RealmId, RequestId, SchemaId};
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

    // Historical pairing regression only. Arkret 0c83e4fcb was the last
    // revision with ak.vector.agent.runtime_key_binding.v1. The current
    // target-bound claim is verified separately against the live fixture.
    fn runtime_key_binding_vector() -> Value {
        json!({
            "source_public_key": {
                "key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "verification_method": "did:webvh:QmTnpRaadxso9gmuqCaoT54ib4kWKNt1F5UuqXN6i5hwey:agent.example#runtime-1",
                "kty": "OKP",
                "algorithm": "Ed25519"
            },
            "source_runtime_attestation": null,
            "expected_public_key_digest": "sha256:66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925",
            "expected_attestation_digest": "sha256:74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b",
            "expected_binding_digest": "sha256:decd9c3f255fc94de28715c7c3b1bbc1f3dc5b3be5ffaa8ef1f5d362222b45f3",
            "pairing_request_binding_input": {
                "agent_id": "ak:did_core:webvh:QmTnpRaadxso9gmuqCaoT54ib4kWKNt1F5UuqXN6i5hwey",
                "verification_method": "did:webvh:QmTnpRaadxso9gmuqCaoT54ib4kWKNt1F5UuqXN6i5hwey:agent.example#runtime-1",
                "pairing_request_id": "pairing_request:01964137-0000-7000-8000-000000000000"
            }
        })
    }

    #[test]
    fn legacy_runtime_key_binding_matches_historical_vector() {
        let vector = runtime_key_binding_vector();
        let input = &vector["pairing_request_binding_input"];
        let agent_id = DidCoreId::new(input["agent_id"].as_str().unwrap()).unwrap();
        let public_key = vector["source_public_key"].clone();
        assert!(vector["source_runtime_attestation"].is_null());

        let public_key_digest = agent_runtime_public_key_digest(&public_key).unwrap();
        let attestation_digest = agent_runtime_attestation_digest(None).unwrap();
        let binding_digest = agent_runtime_key_binding_digest(
            &agent_id,
            input["pairing_request_id"].as_str().unwrap(),
            input["verification_method"].as_str().unwrap(),
            &public_key,
            None,
        )
        .unwrap();

        assert_eq!(
            public_key_digest.as_str(),
            vector["expected_public_key_digest"].as_str().unwrap()
        );
        assert_eq!(
            attestation_digest.as_str(),
            vector["expected_attestation_digest"].as_str().unwrap()
        );
        assert_eq!(
            binding_digest.as_str(),
            vector["expected_binding_digest"].as_str().unwrap()
        );
    }

    #[test]
    fn runtime_key_binding_covers_the_recovery_recipient_key() {
        let vector = runtime_key_binding_vector();
        let input = &vector["pairing_request_binding_input"];
        let agent_id = DidCoreId::new(input["agent_id"].as_str().unwrap()).unwrap();
        let pairing =
            arkret_wire::OpaqueLocalId::new(input["pairing_request_id"].as_str().unwrap()).unwrap();
        let method = DidUrl::new(input["verification_method"].as_str().unwrap()).unwrap();
        let public: PublicKey =
            serde_json::from_value(vector["source_public_key"].clone()).unwrap();
        let mut attestation: AgentKeyAuthorizePayloadRuntimeAttestation =
            serde_json::from_value(json!({
                "kind": "self_asserted",
                "recipient_hpke_key_base64url": arkret_canonical::base64url_encode([1; 32]),
            }))
            .unwrap();
        let before = model_agent_runtime_key_binding_digest(
            &agent_id,
            &pairing,
            &method,
            &public,
            Some(&attestation),
        )
        .unwrap();
        attestation.recipient_hpke_key_base64url =
            Some(Base64UrlString::new(arkret_canonical::base64url_encode([2; 32])).unwrap());
        let after = model_agent_runtime_key_binding_digest(
            &agent_id,
            &pairing,
            &method,
            &public,
            Some(&attestation),
        )
        .unwrap();
        assert_ne!(before, after);
        assert!(
            serde_json::from_value::<AgentKeyAuthorizePayloadRuntimeAttestation>(json!({
                "kind": "self_asserted", "recipient_hpke_key_base64url": null,
            }))
            .is_err()
        );
    }

    #[test]
    fn runtime_key_binding_changes_when_key_material_changes() {
        let agent_id = DidCoreId::new("ak:did_core:webvh:z6mkagent").unwrap();
        let first = json!({
            "algorithm": "Ed25519",
            "key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "verification_method": "did:webvh:z6mkagent:agent.example#runtime-1",
            "kty": "OKP"
        });
        let second = json!({
            "algorithm": "Ed25519",
            "key": "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "verification_method": "did:webvh:z6mkagent:agent.example#runtime-1",
            "kty": "OKP"
        });
        let digest = |public_key: &Value, attestation: Option<&Value>| {
            agent_runtime_key_binding_digest(
                &agent_id,
                "pairing_request:01964137-0000-7000-8000-000000000000",
                "did:webvh:z6mkagent:agent.example#runtime-1",
                public_key,
                attestation,
            )
            .unwrap()
        };
        assert_ne!(digest(&first, None), digest(&second, None));
        let recipient = |bytes: [u8; 32]| {
            json!({
                "kind": "self_asserted",
                "recipient_hpke_key_base64url": arkret_canonical::base64url_encode(bytes)
            })
        };
        assert_ne!(
            digest(&first, Some(&recipient([1; 32]))),
            digest(&first, Some(&recipient([2; 32])))
        );
    }

    #[test]
    fn runtime_key_request_builder_signs_the_wire_timestamp_precision() {
        use ed25519_dalek::Verifier as _;

        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let agent_did = Did::new("did:webvh:z6mkfixture:runtime-builder.agent.example").unwrap();
        let agent_id = DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap();
        let bootstrap = AgentPairingBootstrap {
            runtime_identity: None,
            arkret_base_url: "https://arkret.example".to_owned(),
            service_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            agent_id,
            pairing_request_id: arkret_wire::OpaqueLocalId::new(
                "01970000-0000-7000-8000-000000000022",
            )
            .unwrap(),
            pairing_code: "01234567".to_owned(),
            pairing_expires_at: "2026-07-14T14:43:48.784473Z"
                .parse::<DateTime<Utc>>()
                .unwrap(),
        };
        let proof_created_at = "2026-07-14T14:40:00.123456Z"
            .parse::<DateTime<Utc>>()
            .unwrap();
        let request = RuntimeKeyRequestBuilder::new(
            &signing_key,
            bootstrap,
            &agent_did,
            DeviceId::new("ak:device:01970000-0000-7000-8000-000000000022").unwrap(),
        )
        .proof_created_at(proof_created_at)
        .build_approval_request()
        .unwrap();
        let proof = &request.body.proof_of_possession;
        // The transcript binds the pairing code, so it has to be the one the builder used.
        let transcript = proof.canonical_transcript_bytes("01234567").unwrap();
        let signature = base64url_decode(proof.signature.as_str()).unwrap();
        let signature = Signature::from_slice(&signature).unwrap();

        assert_eq!(
            arkret_canonical::format_timestamp_canonical(proof.expires_at),
            "2026-07-14T14:43:48.784Z"
        );
        assert_eq!(
            arkret_canonical::format_timestamp_canonical(proof.created_at),
            "2026-07-14T14:40:00.123Z"
        );
        signing_key
            .verifying_key()
            .verify(&transcript, &signature)
            .expect("signature must bind the timestamp sent on the wire");
    }

    #[test]
    fn runtime_key_request_builder_caps_default_proof_lifetime() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let agent_did = Did::new("did:webvh:z6mkfixture:runtime-builder.agent.example").unwrap();
        let agent_id = DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap();
        let pairing_expires_at = Utc::now() + chrono::Duration::minutes(10);
        let bootstrap = AgentPairingBootstrap {
            runtime_identity: None,
            arkret_base_url: "https://arkret.example".to_owned(),
            service_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            agent_id,
            pairing_request_id: arkret_wire::OpaqueLocalId::new(
                "01970000-0000-7000-8000-000000000022",
            )
            .unwrap(),
            pairing_code: "01234567".to_owned(),
            pairing_expires_at,
        };

        let request = RuntimeKeyRequestBuilder::new(
            &signing_key,
            bootstrap,
            &agent_did,
            DeviceId::new("ak:device:01970000-0000-7000-8000-000000000022").unwrap(),
        )
        .build_approval_request()
        .unwrap();
        let proof = request.body.proof_of_possession;

        assert_eq!(
            proof.expires_at,
            proof.created_at + chrono::Duration::seconds(300)
        );
        assert!(proof.expires_at <= pairing_expires_at);
    }

    #[test]
    fn runtime_key_request_builder_preserves_exact_agent_verification_method() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let agent_id = DidCoreId::new("ak:did_core:web:agent.example").unwrap();
        let bootstrap = AgentPairingBootstrap {
            runtime_identity: None,
            arkret_base_url: "https://arkret.example".to_owned(),
            service_id: DidCoreId::new("ak:did_core:web:arkret.example").unwrap(),
            agent_id,
            pairing_request_id: arkret_wire::OpaqueLocalId::new(
                "01970000-0000-7000-8000-000000000022",
            )
            .unwrap(),
            pairing_code: "01234567".to_owned(),
            pairing_expires_at: Utc::now() + chrono::Duration::minutes(5),
        };
        for literal in [
            "did:web:agent.example#runtime-1".to_owned(),
            format!("did:web:agent.example#{}", "runtime".repeat(50)),
        ] {
            let verification_method = DidUrl::new(literal).unwrap();
            let request = RuntimeKeyRequestBuilder::new_with_verification_method(
                &signing_key,
                bootstrap.clone(),
                &verification_method,
            )
            .build_approval_request()
            .unwrap();
            assert_eq!(request.body.verification_method, verification_method);
            assert_eq!(
                request.body.public_key.verification_method.as_str(),
                verification_method.as_str()
            );
            assert_eq!(
                request.body.proof_of_possession.verification_method,
                verification_method
            );
        }
    }

    #[test]
    fn runtime_key_request_builder_rejects_method_for_another_agent() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let bootstrap = AgentPairingBootstrap {
            runtime_identity: None,
            arkret_base_url: "https://arkret.example".to_owned(),
            service_id: DidCoreId::new("ak:did_core:web:arkret.example").unwrap(),
            agent_id: DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
            pairing_request_id: arkret_wire::OpaqueLocalId::new(
                "01970000-0000-7000-8000-000000000022",
            )
            .unwrap(),
            pairing_code: "01234567".to_owned(),
            pairing_expires_at: Utc::now() + chrono::Duration::minutes(5),
        };
        let wrong_method = DidUrl::new("did:web:other.example#runtime-1").unwrap();

        let error = RuntimeKeyRequestBuilder::new_with_verification_method(
            &signing_key,
            bootstrap,
            &wrong_method,
        )
        .build_approval_request()
        .unwrap_err();

        assert!(error.to_string().contains("must belong to agent_id"));
    }

    #[test]
    fn runtime_key_request_builder_assembles_both_pairing_shapes() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let agent_did = Did::new("did:webvh:z6mkfixture:runtime-builder.agent.example").unwrap();
        let agent_actor_id = DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap();
        let controller_did = Did::new("did:webvh:z6mkfixture:controller.example").unwrap();
        let controller_principal_id = DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap();
        let service_id = DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap();
        let pairing_request_id = "agent_pairing_request:01970000-0000-7000-8000-000000000021";
        let issued_at = Utc.with_ymd_and_hms(2026, 7, 17, 0, 0, 0).unwrap();
        let requested_scope = AgentKeyScope {
            actions: vec!["ak.message.create".to_owned()],
            resources: vec![],
            constraints: vec![],
        };
        let mut disclosure = AgentRequestedScopeDisclosure {
            schema: SchemaId::AgentRequestedScopeDisclosureV1,
            request_id: RequestId::new("ak:request:01970000-0000-7000-8000-000000000021").unwrap(),
            agent_id: agent_actor_id.clone(),
            controller_principal_id: controller_principal_id.clone(),
            requested_scope: requested_scope.clone(),
            verifier_id: service_id.clone(),
            audience: NonEmptyString::new("ak.gate.account.command.pair_agent_key.v1").unwrap(),
            challenge: NonEmptyString::new(pairing_request_id).unwrap(),
            issued_at,
            expires_at: issued_at + chrono::Duration::minutes(5),
            proofs: [
                arkret_models_collaboration::agent_scope::AgentRequestedScopeDisclosureProof {
                    verification_method: DidUrl::new(format!("{controller_did}#key-1")).unwrap(),
                    created_at: issued_at,
                    jws: String::new(),
                },
            ],
        };
        let controller = SigningKey::from_bytes(&[43; 32]);
        let controller_key = crate::PublicKeyMaterial::Ed25519Raw {
            bytes: controller.verifying_key().to_bytes().to_vec(),
        };
        disclosure.proofs[0].jws = crate::sign_ed25519_detached_jws(
            &controller,
            &disclosure
                .canonical_proof_binding_bytes(&disclosure.proofs[0])
                .unwrap(),
        )
        .unwrap();
        verify_requested_scope_disclosure_proof(&disclosure, &controller_key).unwrap();
        let mut tampered_disclosure = disclosure.clone();
        tampered_disclosure.requested_scope.actions.clear();
        assert!(
            verify_requested_scope_disclosure_proof(&tampered_disclosure, &controller_key).is_err()
        );
        let bootstrap = AgentPairingBootstrap {
            runtime_identity: None,
            arkret_base_url: "https://arkret.example".to_owned(),
            service_id: service_id.clone(),
            agent_id: agent_actor_id.clone(),
            pairing_request_id: arkret_wire::OpaqueLocalId::new(pairing_request_id).unwrap(),
            pairing_code: "01234567".to_owned(),
            pairing_expires_at: issued_at + chrono::Duration::minutes(5),
        };
        let endpoint_device_id =
            DeviceId::new("ak:device:01970000-0000-7000-8000-000000000023").unwrap();
        let verification_method = DidUrl::new(format!("{agent_did}#{endpoint_device_id}")).unwrap();
        let builder =
            RuntimeKeyRequestBuilder::new(&signing_key, bootstrap, &agent_did, endpoint_device_id)
                .proof_created_at(issued_at)
                .proof_expires_at(issued_at + chrono::Duration::minutes(5));
        let runtime_public_key: PublicKey =
            serde_json::from_value(builder.public_key().unwrap()).unwrap();
        let agent_key_id = NonEmptyString::new(verification_method.to_string()).unwrap();
        let authorize_payload = AgentKeyAuthorizePayload {
            endpoint_capability_cert: None,
            agent_id: agent_actor_id.clone(),
            key_id: agent_key_id,
            verification_method: verification_method.clone(),
            public_key: runtime_public_key,
            accountable_principal_id: controller_principal_id,
            agent_key_scope: requested_scope,
            audience: vec!["https://arkret.example".to_owned()],
            issued_at,
            expires_at: None,
            supersedes: Vec::new(),
            revocation_check_ref: None,
            runtime_attestation: None,
            expected_control_commit_id: arkret_wire::StreamCommitId::from_digest([0x42; 32]),
        };
        let authorize_event = arkret_wire::test_support::raw_event_for_actor_at(
            EventKind::AgentKeyAuthorize.to_string(),
            arkret_wire::ScopeRef::Realm {
                realm_id: RealmId::from_event_id(&EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [0x41; 32],
                )),
            },
            ActorId::account(AccountId::new(agent_actor_id.clone(), service_id)),
            serde_json::to_value(authorize_payload).unwrap(),
            issued_at,
        )
        .unwrap();

        let approval = builder.build_approval_request().unwrap();
        for field in [
            "challenge",
            "audience",
            "request_id",
            "controller_principal_id",
        ] {
            let mut wrong = serde_json::to_value(&disclosure).unwrap();
            wrong[field] = match field {
                "controller_principal_id" => "ak:did_core:web:other.example",
                "request_id" => "ak:request:01970000-0000-7000-8000-000000000023",
                _ => "unrelated-pairing-endpoint",
            }
            .into();
            let mut altered: AgentRequestedScopeDisclosure = serde_json::from_value(wrong).unwrap();
            altered.proofs[0].jws = crate::sign_ed25519_detached_jws(
                &controller,
                &altered
                    .canonical_proof_binding_bytes(&altered.proofs[0])
                    .unwrap(),
            )
            .unwrap();
            verify_requested_scope_disclosure_proof(&altered, &controller_key).unwrap();
            assert!(
                builder
                    .build_key_pair_request(
                        arkret_wire::OpaqueLocalId::new("approval-request-1").unwrap(),
                        altered,
                        authorize_event.clone()
                    )
                    .is_err(),
                "{field}"
            );
        }
        let pairing = builder
            .build_key_pair_request(
                arkret_wire::OpaqueLocalId::new("approval-request-1").unwrap(),
                disclosure,
                authorize_event,
            )
            .unwrap();

        assert_eq!(
            approval.runtime_request_public_key_digest,
            pairing.runtime_request_public_key_digest
        );
        assert_eq!(
            serde_json::to_value(approval.body.public_key).unwrap(),
            pairing.body.authorize_event.event.payload["public_key"]
        );
        assert_eq!(
            pairing.body.authorize_event.event.payload["agent_id"],
            serde_json::to_value(agent_actor_id).unwrap()
        );
        assert_eq!(approval.body.verification_method, verification_method);
        assert_eq!(
            pairing.body.authorize_event.event.payload["verification_method"],
            serde_json::to_value(verification_method).unwrap()
        );
    }

    #[test]
    fn compact_disclosure_verifies_original_controller_kat() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/agent-vectors-fixture.json")
                .unwrap();
        let case = fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "agent_requested_scope_privacy")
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
                .validate_at(disclosure.issued_at - chrono::Duration::milliseconds(1))
                .is_err()
        );
        assert!(disclosure.validate_at(disclosure.expires_at).is_err());
        let mut future = disclosure.clone();
        future.proofs[0].created_at += chrono::Duration::milliseconds(1);
        assert!(future.validate_at(disclosure.issued_at).is_err());
        let mut expired = disclosure;
        expired.expires_at = expired.issued_at + chrono::Duration::milliseconds(300_001);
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
            .find(|case| case["name"] == "target_bound_runtime_key_claim")
            .expect("target_bound_runtime_key_claim case");
        let claim: AgentRuntimeKeyClaim =
            serde_json::from_value(vector_case["instance"].clone()).unwrap();
        let now = claim.proof_of_possession.created_at + chrono::Duration::seconds(30);
        let (_raw_pk, digest) = verify_agent_runtime_key_claim(&claim, now).unwrap();

        let acceptance_case = fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["vector_id"] == "ak.vector.agent.runtime_key_authorization.v1")
            .expect("canonical_transcript_json case");
        assert_eq!(
            digest.as_str(),
            acceptance_case["public_key_digest"].as_str().unwrap()
        );
        let transcript = agent_runtime_key_claim_proof_transcript(
            &claim.agent_account_id,
            &claim.controller_account_id,
            &claim.principal_control_realm_id,
            &digest,
            claim.runtime_attestation.as_ref(),
            claim.proof_of_possession.created_at,
            claim.proof_of_possession.expires_at,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(transcript).unwrap(),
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
) -> Result<arkret_models_collaboration::events_payloads::BirthAnchorAssertion> {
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
        arkret_models_collaboration::events_payloads::BirthAnchorAssertion {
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
    proof: &arkret_models_collaboration::events_payloads::BirthAnchorAssertion,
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
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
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
    use arkret_models_collaboration::events_payloads::{RealmCreatePayload, RealmPurpose};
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
    let payload: arkret_models_collaboration::events_payloads::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&request.genesis_event.event.payload)?)?;
    let scope = agent_requested_scope_digest(
        &request.agent_id,
        &controller.principal_id,
        &request.requested_scope,
    )
    .map_err(|e| Error::Protocol(e.to_string()))?;
    let proof = payload
        .birth_anchor_assertion
        .as_ref()
        .ok_or_else(|| Error::Protocol("Agent birth proof missing".into()))?;
    verify_agent_birth_anchor(
        proof,
        &request.agent_id,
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
