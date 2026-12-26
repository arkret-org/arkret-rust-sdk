//! SessionGrant issuance and rotation branches that carry no accepted-device
//! possession proof (`service-operation-dtos.schema.json`).
//!
//! `ak.gate.account.command.issue_session_grant` admits a closed
//! `HumanSessionGrantRequestBody | RecoverySessionGrantRequestBody |
//! AgentSessionGrantRequestBody` union, and its rotation admits a closed
//! `HumanSessionGrantRefreshRequestBody | AgentSessionGrantRefreshRequestBody` union.
//! The human branches live in [`crate::session_grants`]; this module owns the
//! fresh-device recovery issuance branch and the Agent runtime-key rotation
//! branch, which revalidates current runtime-key authorization through its own
//! validator instead of a device possession proof.

use arkret_canonical::Timestamp;
use arkret_models_identity::SessionGrantCredentialClass;
use arkret_wire::{
    Base64UrlString, DeviceId, DidCoreId, DidUrl, EventId, Hash, RequestId, Result,
    SessionGrantRef, SessionGrantSecret, WireError, canonical,
};
use serde::{Deserialize, Serialize};

/// Longest validity window an Agent runtime-key refresh proof may claim.
pub const AGENT_SESSION_REFRESH_PROOF_MAX_LIFETIME_SECONDS: i64 =
    crate::session_grants::AGENT_SESSION_PROOF_MAX_LIFETIME_SECONDS;

// Fresh-device existing-principal recovery issuance.
//
// Authorization is the Bound AccountHandoff plus a matching per-request DPoP
// proof. The Account Authority binds this request to its account/principal
// mapping and does not consume the handoff on success, so the candidate
// device is deliberately not required to hold an accepted-device
// authorization yet.
// Field declaration order is byte-for-byte the properties order of
// service-operation-dtos.schema.json#/$defs/RecoverySessionGrantRequestBody.

impl RecoverySessionGrantRequestBody {
    pub fn validate(&self) -> Result<()> {
        if self.credential_class != SessionGrantCredentialClass::RecoverySession {
            return Err(WireError::Protocol(
                "recovery session grant request requires credential_class=recovery_session"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

// DPoP-bound Agent SessionGrant rotation.
//
// The predecessor is presented as `Authorization: DPoP` plus a matching DPoP
// proof; this body carries no client-generated challenge and no polymorphic
// proof kind.
// Field declaration order is byte-for-byte the properties order of
// service-operation-dtos.schema.json#/$defs/AgentSessionGrantRefreshRequestBody.

impl AgentSessionGrantRefreshRequestBody {
    pub fn validate(&self, predecessor_session_grant: &SessionGrantSecret) -> Result<()> {
        self.agent_session_refresh_proof.validate()?;
        crate::session_grants::validate_agent_account(
            &self.agent_account_id,
            &self.agent_session_refresh_proof.audience_id,
            &self.agent_session_refresh_proof.verification_method,
        )?;
        let expected = agent_session_refresh_request_digest(
            predecessor_session_grant,
            &self.agent_account_id,
            &self.agent_key_authorization_ref,
            &self.agent_session_refresh_proof.audience_id,
            &self.agent_session_refresh_proof.verification_method,
        )?;
        if self.agent_session_refresh_proof.request_canonical_digest != expected {
            return Err(WireError::Protocol(
                "Agent refresh proof does not bind the exact credential request".into(),
            ));
        }
        Ok(())
    }
}

/// Const-valued context of [`AgentSessionRefreshProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentSessionRefreshProofContext {
    #[serde(rename = "ak.agent_session_refresh_proof.v1")]
    V1,
}

// Current Agent runtime-key proof for SessionGrant rotation.
// Field declaration order is byte-for-byte the properties order of
// service-operation-dtos.schema.json#/$defs/AgentSessionRefreshProof.

impl AgentSessionRefreshProof {
    pub fn validate_at(&self, now: Timestamp) -> Result<()> {
        self.validate()?;
        if !arkret_wire::ProtocolTimeToleranceScenario::AgentSessionProof.accepts_window(
            self.issued_at,
            self.expires_at,
            now,
        ) {
            return Err(WireError::Protocol(
                "Agent refresh proof is outside its validity window".into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        validate_agent_session_refresh_window(self.issued_at, self.expires_at)?;
        let signature_bytes = arkret_wire::base64url::base64url_decode(self.signature.as_str())
            .map_err(|_| {
                WireError::Protocol("agent refresh proof signature is invalid".to_owned())
            })?;
        if signature_bytes.len() != 64 {
            return Err(WireError::Protocol(
                "agent refresh proof signature must encode 64 Ed25519 bytes".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let value = canonical::unsigned_value(self, &["signature"])?;
        arkret_wire::native_signing_bytes(
            arkret_wire::ProofContextId::AGENT_SESSION_REFRESH_PROOF_V1,
            &value,
        )
    }
}

/// The same proof before its Ed25519 signature is attached.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct UnsignedAgentSessionRefreshProof {
    pub context: AgentSessionRefreshProofContext,
    pub request_canonical_digest: Hash,
    pub audience_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub verification_method: DidUrl,
}

impl UnsignedAgentSessionRefreshProof {
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        validate_agent_session_refresh_window(self.issued_at, self.expires_at)?;
        arkret_wire::native_signing_bytes(
            arkret_wire::ProofContextId::AGENT_SESSION_REFRESH_PROOF_V1,
            self,
        )
    }

    pub fn attach_signature(self, signature: Base64UrlString) -> Result<AgentSessionRefreshProof> {
        self.canonical_signing_bytes()?;
        let proof = AgentSessionRefreshProof {
            context: self.context,
            request_canonical_digest: self.request_canonical_digest,
            audience_id: self.audience_id,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            verification_method: self.verification_method,
            signature,
        };
        proof.validate()?;
        Ok(proof)
    }
}

fn validate_agent_session_refresh_window(
    issued_at: Timestamp,
    expires_at: Timestamp,
) -> Result<()> {
    if expires_at <= issued_at
        || expires_at - issued_at
            > jiff::SignedDuration::from_secs(AGENT_SESSION_REFRESH_PROOF_MAX_LIFETIME_SECONDS)
    {
        return Err(WireError::Protocol(format!(
            "agent refresh proof validity window must be positive and at most {AGENT_SESSION_REFRESH_PROOF_MAX_LIFETIME_SECONDS} seconds"
        )));
    }
    Ok(())
}

#[derive(Serialize)]
struct AgentSessionRefreshIntent<'a> {
    agent_account_id: &'a arkret_wire::AccountId,
    #[serde(rename = "agent_key_authorization_event_id")]
    agent_key_authorization_ref: &'a EventId,
    audience_id: &'a DidCoreId,
    session_grant_digest: String,
    verification_method: &'a DidUrl,
}

/// Stable canonical intent an Agent runtime key signs when it rotates a grant.
///
/// The exact opaque predecessor is hashed rather than carried, so the digest never
/// re-exposes the credential it replaces.
pub fn agent_session_refresh_request_digest(
    session_grant: &SessionGrantSecret,
    agent_account_id: &arkret_wire::AccountId,
    agent_key_authorization_ref: &EventId,
    audience_id: &DidCoreId,
    verification_method: &DidUrl,
) -> Result<Hash> {
    Ok(Hash::new(canonical::domain_prefixed_canonical_sha256(
        arkret_wire::DomainSeparationId::AGENT_SESSION_REFRESH_INTENT_V1,
        &AgentSessionRefreshIntent {
            agent_account_id,
            agent_key_authorization_ref,
            audience_id,
            session_grant_digest: canonical::sha256_digest(session_grant.as_str().as_bytes()),
            verification_method,
        },
    )?)?)
}

#[derive(Serialize)]
struct SessionGrantRefreshRequestDigestInput<'a> {
    operation: &'static str,
    session_grant_digest: String,
    predecessor_session_grant_ref: &'a SessionGrantRef,
    principal_id: &'a DidCoreId,
    device_id: &'a DeviceId,
    audience_id: &'a str,
    holder_jkt: &'a str,
}

/// Stable canonical rotation intent a human device signs.
///
/// The exact opaque predecessor is hashed rather than carried, so the digest never
/// re-exposes the credential it replaces, while the predecessor's complete issuer-scoped
/// record reference is carried separately to prevent cross-chain replay. Together
/// with `predecessor_session_grant_ref` it forms the request identity that makes an
/// exact replay return the recorded successor.
#[allow(clippy::too_many_arguments)]
pub fn session_grant_refresh_request_digest(
    session_grant: &SessionGrantSecret,
    predecessor_session_grant_ref: &SessionGrantRef,
    principal_id: &DidCoreId,
    device_id: &DeviceId,
    audience_id: &DidCoreId,
    holder_jkt: &str,
) -> Result<Hash> {
    let input = SessionGrantRefreshRequestDigestInput {
        operation: "refresh_session_grant",
        session_grant_digest: canonical::sha256_digest(session_grant.as_str().as_bytes()),
        predecessor_session_grant_ref,
        principal_id,
        device_id,
        audience_id: audience_id.as_str(),
        holder_jkt,
    };
    Ok(Hash::new(canonical::canonical_sha256(&input)?)?)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const REQUEST: &str = "ak:request:01970000-0000-7000-8000-000000000021";
    const DEVICE: &str = "ak:device:01964137-0000-7000-8000-000000000001";
    const PRINCIPAL: &str = "ak:did_core:web:alice.example";
    const AUDIENCE: &str = "ak:did_core:web:station.example";
    const VERIFICATION_METHOD: &str = "did:web:alice.example#key-1";
    const AUTHORIZATION: &str = "ak:event:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g";

    fn signature() -> String {
        "A".repeat(86)
    }

    fn refresh_proof_value() -> Value {
        json!({
            "context": "ak.agent_session_refresh_proof.v1",
            "request_canonical_digest": format!("sha256:{}", "1".repeat(64)),
            "audience_id": AUDIENCE,
            "issued_at": "2026-08-15T00:00:00.000Z",
            "expires_at": "2026-08-15T00:04:00.000Z",
            "verification_method": VERIFICATION_METHOD,
            "signature": signature()
        })
    }

    fn agent_refresh_value() -> Value {
        let mut value = json!({
            "agent_account_id": {"principal_id": PRINCIPAL, "station_id": AUDIENCE},
            "agent_key_authorization_event_id": AUTHORIZATION,
            "agent_session_refresh_proof": refresh_proof_value()
        });
        value["agent_session_refresh_proof"]["request_canonical_digest"] = serde_json::to_value(
            agent_session_refresh_request_digest(
                &SessionGrantSecret::from_bytes([42; 32]),
                &arkret_wire::AccountId::new(PRINCIPAL.parse().unwrap(), AUDIENCE.parse().unwrap()),
                &AUTHORIZATION.parse().unwrap(),
                &AUDIENCE.parse().unwrap(),
                &DidUrl::new(VERIFICATION_METHOD).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        value
    }

    fn recovery_value() -> Value {
        json!({
            "credential_class": "recovery_session",
            "request_id": REQUEST,
            "principal_id": PRINCIPAL,
            "device_id": DEVICE,
            "audience_id": AUDIENCE
        })
    }

    fn assert_rejects_each_omitted_required_member<T>(value: Value, required: &[&str])
    where
        T: for<'de> Deserialize<'de>,
    {
        for member in required {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(*member);
            assert!(
                serde_json::from_value::<T>(missing).is_err(),
                "{member} must be required"
            );
        }
    }

    fn assert_rejects_unknown_member<T>(value: Value)
    where
        T: for<'de> Deserialize<'de>,
    {
        let mut unknown = value;
        unknown
            .as_object_mut()
            .unwrap()
            .insert("unregistered_member".to_owned(), json!(1));
        assert!(serde_json::from_value::<T>(unknown).is_err());
    }

    #[test]
    fn recovery_request_round_trips_and_is_closed() {
        let decoded: RecoverySessionGrantRequestBody =
            serde_json::from_value(recovery_value()).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), recovery_value());
        decoded.validate().unwrap();

        assert_rejects_unknown_member::<RecoverySessionGrantRequestBody>(recovery_value());
        assert_rejects_each_omitted_required_member::<RecoverySessionGrantRequestBody>(
            recovery_value(),
            &[
                "credential_class",
                "request_id",
                "principal_id",
                "device_id",
                "audience_id",
            ],
        );
    }

    #[test]
    fn recovery_request_pins_its_credential_class() {
        let mut standard = recovery_value();
        standard
            .as_object_mut()
            .unwrap()
            .insert("credential_class".to_owned(), json!("standard"));
        assert!(serde_json::from_value::<RecoverySessionGrantRequestBody>(standard).is_err());
    }

    #[test]
    fn agent_refresh_request_round_trips_and_is_closed() {
        let decoded: AgentSessionGrantRefreshRequestBody =
            serde_json::from_value(agent_refresh_value()).unwrap();
        assert_eq!(
            serde_json::to_value(&decoded).unwrap(),
            agent_refresh_value()
        );
        decoded
            .validate(&SessionGrantSecret::from_bytes([42; 32]))
            .unwrap();

        assert_rejects_unknown_member::<AgentSessionGrantRefreshRequestBody>(agent_refresh_value());
        assert_rejects_each_omitted_required_member::<AgentSessionGrantRefreshRequestBody>(
            agent_refresh_value(),
            &[
                "agent_account_id",
                "agent_key_authorization_event_id",
                "agent_session_refresh_proof",
            ],
        );
        let mut with_device = agent_refresh_value();
        with_device["device_id"] = json!(DEVICE);
        assert!(
            serde_json::from_value::<AgentSessionGrantRefreshRequestBody>(with_device).is_err()
        );
    }

    #[test]
    fn agent_refresh_request_binds_the_audience_to_its_proof() {
        let mut mismatched = agent_refresh_value();
        mismatched["agent_session_refresh_proof"]["audience_id"] = json!(PRINCIPAL);
        let decoded: AgentSessionGrantRefreshRequestBody =
            serde_json::from_value(mismatched).unwrap();
        assert!(
            decoded
                .validate(&SessionGrantSecret::from_bytes([42; 32]))
                .is_err()
        );
    }

    #[test]
    fn refresh_proof_round_trips_and_is_closed() {
        let decoded: AgentSessionRefreshProof =
            serde_json::from_value(refresh_proof_value()).unwrap();
        assert_eq!(
            serde_json::to_value(&decoded).unwrap(),
            refresh_proof_value()
        );
        decoded.validate().unwrap();
        decoded
            .validate_at(decoded.issued_at - jiff::SignedDuration::from_millis(30_000))
            .unwrap();
        assert!(
            decoded
                .validate_at(decoded.issued_at - jiff::SignedDuration::from_millis(30_001))
                .is_err()
        );
        assert!(decoded.validate_at(decoded.expires_at).is_err());

        assert_rejects_unknown_member::<AgentSessionRefreshProof>(refresh_proof_value());
        assert_rejects_each_omitted_required_member::<AgentSessionRefreshProof>(
            refresh_proof_value(),
            &[
                "context",
                "request_canonical_digest",
                "audience_id",
                "issued_at",
                "expires_at",
                "verification_method",
                "signature",
            ],
        );
    }

    #[test]
    fn refresh_proof_bounds_its_validity_window() {
        let mut too_long = refresh_proof_value();
        too_long
            .as_object_mut()
            .unwrap()
            .insert("expires_at".to_owned(), json!("2026-08-15T00:06:00.000Z"));
        let decoded: AgentSessionRefreshProof = serde_json::from_value(too_long).unwrap();
        assert!(decoded.validate().is_err());

        let mut inverted = refresh_proof_value();
        inverted
            .as_object_mut()
            .unwrap()
            .insert("expires_at".to_owned(), json!("2026-08-14T23:59:00.000Z"));
        let decoded: AgentSessionRefreshProof = serde_json::from_value(inverted).unwrap();
        assert!(decoded.validate().is_err());
    }

    #[test]
    fn refresh_proof_context_is_closed() {
        let mut other_context = refresh_proof_value();
        other_context
            .as_object_mut()
            .unwrap()
            .insert("context".to_owned(), json!("ak.agent_session_proof.v1"));
        assert!(serde_json::from_value::<AgentSessionRefreshProof>(other_context).is_err());
    }

    #[test]
    fn unsigned_proof_signs_over_every_member_but_the_signature() {
        let unsigned = UnsignedAgentSessionRefreshProof {
            context: AgentSessionRefreshProofContext::V1,
            request_canonical_digest: Hash::new(format!("sha256:{}", "1".repeat(64))).unwrap(),
            audience_id: DidCoreId::new(AUDIENCE).unwrap(),
            issued_at: "2026-08-15T00:00:00Z".parse().unwrap(),
            expires_at: "2026-08-15T00:04:00Z".parse().unwrap(),
            verification_method: DidUrl::new(VERIFICATION_METHOD).unwrap(),
        };
        let signing_bytes = unsigned.canonical_signing_bytes().unwrap();
        assert!(signing_bytes.starts_with(b"ak.agent_session_refresh_proof.v1\n{"));
        let proof = unsigned
            .attach_signature(Base64UrlString::new(signature()).unwrap())
            .unwrap();
        assert_eq!(proof.canonical_signing_bytes().unwrap(), signing_bytes);
        assert_eq!(serde_json::to_value(&proof).unwrap(), refresh_proof_value());
    }

    #[test]
    fn agent_refresh_matches_registered_intent_and_signed_replay_vectors() {
        use crate::session_grants::SessionGrantRefreshRequestBody;

        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/session-grant-issuance-fixture.json",
        )
        .unwrap();
        let case = &fixture["agent_refresh"];
        let predecessor = fixture["accepted_vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["case_id"] == case["predecessor"])
            .unwrap();
        let secret: SessionGrantSecret =
            serde_json::from_value(predecessor["session_grant"].clone()).unwrap();
        let body: SessionGrantRefreshRequestBody =
            serde_json::from_value(case["body"].clone()).unwrap();
        body.validate(&secret).unwrap();
        let original = body.refresh_request_digest().unwrap();
        assert_eq!(
            original.as_str(),
            case["refresh_request_digest"].as_str().unwrap()
        );
        let SessionGrantRefreshRequestBody::Agent(mut agent) = body else {
            panic!("Agent branch expected")
        };
        agent.agent_session_refresh_proof.signature = Base64UrlString::new(signature()).unwrap();
        agent.validate(&secret).unwrap();
        assert_ne!(
            SessionGrantRefreshRequestBody::Agent(agent)
                .refresh_request_digest()
                .unwrap(),
            original
        );
    }

    #[test]
    fn refresh_request_digest_hashes_the_predecessor_grant() {
        let principal_id =
            arkret_wire::AccountId::new(PRINCIPAL.parse().unwrap(), AUDIENCE.parse().unwrap());
        let authorization_ref = EventId::new(AUTHORIZATION).unwrap();
        let audience_id = DidCoreId::new(AUDIENCE).unwrap();
        let verification_method = DidUrl::new(VERIFICATION_METHOD).unwrap();
        let first = agent_session_refresh_request_digest(
            &SessionGrantSecret::from_bytes([42; 32]),
            &principal_id,
            &authorization_ref,
            &audience_id,
            &verification_method,
        )
        .unwrap();
        let second = agent_session_refresh_request_digest(
            &SessionGrantSecret::from_bytes([43; 32]),
            &principal_id,
            &authorization_ref,
            &audience_id,
            &verification_method,
        )
        .unwrap();
        assert_ne!(first, second);
        let other_ref = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x55; 32]);
        assert_ne!(
            first,
            agent_session_refresh_request_digest(
                &SessionGrantSecret::from_bytes([42; 32]),
                &principal_id,
                &other_ref,
                &audience_id,
                &verification_method,
            )
            .unwrap()
        );
        assert_eq!(
            first,
            agent_session_refresh_request_digest(
                &SessionGrantSecret::from_bytes([42; 32]),
                &principal_id,
                &authorization_ref,
                &audience_id,
                &verification_method,
            )
            .unwrap()
        );
    }

    #[test]
    fn refresh_intent_binds_the_complete_issuer_reference() {
        let secret = SessionGrantSecret::from_bytes([42; 32]);
        let mut reference = SessionGrantRef::new(
            "ak:did_core:web:first.example".parse().unwrap(),
            "ak:session_grant:0190c6aa-1234-7000-8000-000000000001"
                .parse()
                .unwrap(),
        );
        let digest = |reference: &SessionGrantRef| {
            session_grant_refresh_request_digest(
                &secret,
                reference,
                &PRINCIPAL.parse().unwrap(),
                &DEVICE.parse().unwrap(),
                &AUDIENCE.parse().unwrap(),
                &"A".repeat(43),
            )
            .unwrap()
        };
        let first = digest(&reference);
        reference.issuer_id = "ak:did_core:web:second.example".parse().unwrap();
        assert_ne!(first, digest(&reference));
    }

    #[test]
    fn agent_refresh_rejects_a_proof_for_another_exact_secret() {
        let body: AgentSessionGrantRefreshRequestBody =
            serde_json::from_value(agent_refresh_value()).unwrap();
        assert!(
            body.validate(&SessionGrantSecret::from_bytes([43; 32]))
                .is_err()
        );
        let mut with_body_secret = agent_refresh_value();
        with_body_secret["session_grant"] =
            serde_json::to_value(SessionGrantSecret::from_bytes([42; 32])).unwrap();
        assert!(
            serde_json::from_value::<AgentSessionGrantRefreshRequestBody>(with_body_secret)
                .is_err()
        );
    }
}

include!("generated/session_grant_bodies_contracts.rs");

arkret_wire::wire_enum_subset!(
    recovery_credential,
    super::SessionGrantCredentialClass,
    RecoverySession
);
