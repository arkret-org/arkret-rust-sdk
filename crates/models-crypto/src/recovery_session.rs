//! Device recovery session state machine and its canonical proof transcripts.
//!
//! A session freezes the exact account, the replacement device identity key,
//! the accepted PCR recovery policy and the server-evaluated publication
//! authority before any factor is verified. Completion is not owned here: the
//! bound RecoveryTransaction is terminal only when the re-anchor Event and the
//! replacement device authorization Event take two consecutive
//! [`arkret_wire::CommittedEventRef`] values in the same PCR Realm stream, as
//! carried by [`arkret_wire::RecoveryCompletionAttestation`].

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, Base64UrlString, CommitStreamHead, DeviceId, DidCoreId, DidKey, DidUrl, Hash,
    PolicyId, RecoverySessionId, RequestId, Result, SchemaId, ScopeRef, SessionGrantRef,
    StreamCommitId, TransactionId, TrustDomainId, WireError,
};
use serde::{Deserialize, Serialize};

use crate::authority_set_policy::AuthoritySetPolicy;
use crate::recovery_policy::{RecoveryPolicyRef, RecoverySignatureAlgorithm};
use crate::security_transaction::{RecoveryIdentityModel, RecoveryProofKind};

/// Default recovery session TTL. Deployments MAY shorten it and MUST NOT
/// lengthen it.
pub const RECOVERY_SESSION_DEFAULT_TTL_SECONDS: i64 = 900;

/// The single action a recovery publication authority context may allow.
pub const RECOVERY_PUBLICATION_ALLOWED_ACTION: &str = arkret_wire::event_kind_str::DEVICE_REANCHOR;

/// Signature domain of the create-time replacement identity-key possession
/// transcript.
pub const RECOVERY_DEVICE_POSSESSION_DOMAIN: &str =
    arkret_wire::DomainSeparationId::IDENTITY_RECOVERY_DEVICE_POSSESSION_V1;

/// Schema constant of every canonical recovery proof transcript.
pub const RECOVERY_PROOF_TRANSCRIPT_SCHEMA: &str =
    arkret_wire::DomainSeparationId::IDENTITY_RECOVERY_PROOF_V1;

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/session_state.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoverySessionState {
    Pending,
    Verified,
    Completed,
    Rejected,
    Expired,
}

/// Closed rejection reasons a recovery session may terminate with.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoverySessionRejectionReasonCode {
    ProofFailed,
    OperatorRejected,
    RiskPolicy,
    Superseded,
}

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/proof_summary.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/publication_authority_context.

impl PublicationAuthorityContext {
    pub fn validate_shape(&self) -> Result<()> {
        self.authority_set_policy.validate_shape()?;
        if self.allowed_actions.len() != 1
            || self.allowed_actions[0] != RECOVERY_PUBLICATION_ALLOWED_ACTION
        {
            return Err(WireError::Protocol(
                "recovery publication authority allows exactly ak.device.reanchor".to_owned(),
            ));
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/recovery_session_state.

impl RecoverySession {
    pub fn validate_shape(&self) -> Result<()> {
        if self.schema != SchemaId::RECOVERY_SESSION_V1 {
            return Err(WireError::Protocol(
                "recovery session schema is invalid".to_owned(),
            ));
        }
        let bundle = &self.current_endpoint_auth_bundle;
        bundle.validate_shape()?;
        if bundle.account_id != self.account_id
            || !bundle.capability_certificates.is_empty()
            || bundle.generation_entries.last().is_none_or(|entry| {
                entry.certificate.device_generation != self.current_device_generation
                    || entry
                        .policy_updates
                        .last()
                        .map_or(&entry.certificate.initial_recovery_policy, |cert| {
                            &cert.policy
                        })
                        .policy_revision
                        != self.policy_revision
            })
        {
            return Err(WireError::Protocol(
                "Recovery session does not bind the complete frozen authorization prefix".into(),
            ));
        }
        if self.policy_revision == 0 || self.current_device_generation == 0 {
            return Err(WireError::Protocol(
                "recovery session policy version and device generation start at 1".to_owned(),
            ));
        }
        if self.expires_at <= self.created_at
            || self.expires_at - self.created_at
                > jiff::SignedDuration::from_secs(RECOVERY_SESSION_DEFAULT_TTL_SECONDS)
            || self.updated_at < self.created_at
            || (self.state == RecoverySessionState::Completed) != self.transaction_id.is_some()
        {
            return Err(WireError::Protocol(
                "RecoverySession lifetime or success-only transaction binding is invalid".into(),
            ));
        }
        self.publication_authority_context.validate_shape()?;
        if matches!(
            self.state,
            RecoverySessionState::Verified | RecoverySessionState::Completed
        ) && self.proof_summary.is_none()
        {
            return Err(WireError::Protocol(
                "a verified or completed recovery session carries its proof summary".to_owned(),
            ));
        }
        if self.state == RecoverySessionState::Rejected && self.rejection_reason_code.is_none() {
            return Err(WireError::Protocol(
                "a rejected recovery session carries its rejection reason code".to_owned(),
            ));
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/recovery_session_create_request_body.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/recovery_device_possession_transcript.

impl RecoveryDevicePossessionTranscript {
    /// Canonical signing bytes: the domain line, then RFC 8785 JCS of the
    /// closed transcript.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        if self.schema != RECOVERY_DEVICE_POSSESSION_DOMAIN {
            return Err(WireError::Protocol(
                "recovery device possession transcript schema is invalid".to_owned(),
            ));
        }
        let mut bytes = Vec::new();
        bytes.extend_from_slice(RECOVERY_DEVICE_POSSESSION_DOMAIN.as_bytes());
        bytes.push(b'\n');
        bytes.extend_from_slice(&arkret_canonical::canonical::canonical_json_bytes(self)?);
        Ok(bytes)
    }
}

/// Closed `kind` discriminator of the `did_root` recovery proof branch.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DidRootProofKind {
    #[serde(rename = "did_root")]
    DidRoot,
}

/// Closed `kind` discriminator of the `recovery_unlock` recovery proof branch.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecoveryUnlockProofKind {
    #[serde(rename = "recovery_unlock")]
    RecoveryUnlock,
}

/// Closed `kind` discriminator of the `device_quorum` recovery proof branch.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviceQuorumProofKind {
    #[serde(rename = "device_quorum")]
    DeviceQuorum,
}

/// Closed `kind` discriminator of the `trusted_recovery_service` recovery proof
/// branch.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrustedRecoveryServiceProofKind {
    #[serde(rename = "trusted_recovery_service")]
    TrustedRecoveryService,
}

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/did_root_proof.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/recovery_unlock_proof.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/device_quorum_proof/properties/
// signatures/items.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/device_quorum_proof.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/trusted_recovery_service_proof.

/// Kind-specific recovery proof submitted against a pending session. Receivers
/// rebuild the canonical transcript from stored session state plus this body,
/// then require the frozen policy to allow this kind and the proof to satisfy
/// that entry exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RecoverySessionProof {
    DidRoot(DidRootProofBody),
    RecoveryUnlock(RecoveryUnlockProofBodyWithSignature),
    DeviceQuorum(DeviceQuorumProofBodyWithSignatures),
    TrustedRecoveryService(TrustedRecoveryServiceProofBodyWithSignature),
}

impl RecoverySessionProof {
    pub fn proof_kind(&self) -> RecoveryProofKind {
        match self {
            Self::DidRoot(_) => RecoveryProofKind::DidRoot,
            Self::RecoveryUnlock(_) => RecoveryProofKind::RecoveryUnlock,
            Self::DeviceQuorum(_) => RecoveryProofKind::DeviceQuorum,
            Self::TrustedRecoveryService(_) => RecoveryProofKind::TrustedRecoveryService,
        }
    }

    pub fn challenge(&self) -> &Base64UrlString {
        match self {
            Self::DidRoot(body) => &body.challenge,
            Self::RecoveryUnlock(body) => &body.challenge,
            Self::DeviceQuorum(body) => &body.challenge,
            Self::TrustedRecoveryService(body) => &body.challenge,
        }
    }

    pub fn validate_shape(&self) -> Result<()> {
        if let Self::DeviceQuorum(body) = self
            && (body.min_device_count < 2 || body.signatures.len() < 2)
        {
            return Err(WireError::Protocol(
                "device quorum recovery proof carries at least two signatures".to_owned(),
            ));
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/recovery_session_proof_submit_request_body.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/recovery_session_proof_submit_response_body.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/did_root_transcript.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/recovery_unlock_proof_body.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/device_quorum_proof_body/properties/
// signatures/items.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/device_quorum_proof_body.

// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/trusted_recovery_service_proof_body.

/// Closed signature-independent projection selected by `kind`. Carrier
/// signatures are deleted, never replaced by null, before transcript
/// canonicalization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RecoveryTranscriptProofBody {
    RecoveryUnlock(RecoveryUnlockProofBody),
    DeviceQuorum(DeviceQuorumProofBody),
    TrustedRecoveryService(TrustedRecoveryServiceProofBody),
}

impl RecoveryTranscriptProofBody {
    pub fn proof_kind(&self) -> RecoveryProofKind {
        match self {
            Self::RecoveryUnlock(_) => RecoveryProofKind::RecoveryUnlock,
            Self::DeviceQuorum(_) => RecoveryProofKind::DeviceQuorum,
            Self::TrustedRecoveryService(_) => RecoveryProofKind::TrustedRecoveryService,
        }
    }
}

// Canonical transcript shared by `recovery_unlock`, `device_quorum` and
// `trusted_recovery_service` proofs. Producers and receivers bind exactly this
// session tuple.
// Field declaration order is byte-for-byte the properties order of
// recovery-session.schema.json#/$defs/generic_recovery_transcript.

impl GenericRecoveryTranscript {
    pub fn validate_shape(&self) -> Result<()> {
        if self.schema != RECOVERY_PROOF_TRANSCRIPT_SCHEMA {
            return Err(WireError::Protocol(
                "recovery proof transcript schema is invalid".to_owned(),
            ));
        }
        if self.kind == RecoveryProofKind::DidRoot {
            return Err(WireError::Protocol(
                "did_root recovery proofs use the did_root transcript".to_owned(),
            ));
        }
        if self.kind != self.proof_body.proof_kind() {
            return Err(WireError::Protocol(
                "recovery transcript kind must select its proof body branch".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::recovery_policy::fixtures;

    const CHALLENGE: &str = "Q2hhbGxlbmdlRml4dHVyZVZhbHVlMDAwMDAwMDAwMDAwMDAwMDA";
    const CNF_JKT: &str = "Q25mSmt0Rml4dHVyZVZhbHVlMDAwMDAwMDAwMDAwMDAwMDAwMA";
    const DEVICE_ID: &str = "ak:device:0198ff00-0000-7000-8000-00000000000a";
    const REQUEST_ID: &str = "ak:request:0198ff00-0000-7000-8000-00000000000b";
    const SESSION_ID: &str = "ak:recovery_session:0198ff00-0000-7000-8000-00000000000c";
    const DEVICE_KEY: &str = "did:key:z6MkfixtureDeviceKeyAbc";

    fn digest(byte: u8) -> String {
        format!("sha256:{}", format!("{byte:02x}").repeat(32))
    }

    fn session_grant_ref() -> SessionGrantRef {
        serde_json::from_value(serde_json::json!({"issuer_id":"ak:did_core:web:station.example", "id":"ak:session_grant:0198ff00-0000-7000-8000-00000000000d"})).unwrap()
    }

    fn realm_id() -> arkret_wire::RealmId {
        arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [7; 32],
        ))
    }

    fn publication_authority_context_value() -> serde_json::Value {
        json!({
            "authority_commit_id": StreamCommitId::from_digest([9; 32]),
            "scope_ref": {"kind": "realm", "realm_id": realm_id()},
            "authority_set_policy": {
                "schema": "ak.schema.authority_set_policy.v1",
                "authority_set_id": "ak.authority_set.principal_control.v1",
                "policy_kind": "principal_control",
                "scope_ref": {"kind": "realm", "realm_id": realm_id()},
                "source_commit_id": StreamCommitId::from_digest([9; 32]),
                "authorization_rules": [{
                    "rule_id": "identity_recovery",
                    "issuer_role": "identity_recovery",
                    "allowed_actions": ["ak.device.reanchor"],
                    "issuers": [{
                        "verification_method": fixtures::RECOVERY_METHOD_URL
                    }],
                    "min_signature_count": 1
                }]
            },
            "allowed_actions": ["ak.device.reanchor"]
        })
    }

    fn session_value() -> serde_json::Value {
        // These separate KAT carriers exercise session shape only. They are
        // not an authenticated chain and must never authorize a recovery.
        use arkret_schema_conformance::spec_json_artifact;
        let certificates = spec_json_artifact("fixtures/crypto-signature-fixture.json").unwrap();
        let cert = &certificates["transcript_kats"]["ak.endpoint_auth.generation_anchor_pop.v1"]["carrier"];
        let histories =
            spec_json_artifact("fixtures/agent-authority-evidence-fixture.json").unwrap();
        let history = &histories["cases"][0]["evidence"]["state"]["authority_bundle"]["signer_histories"]
            [0]["method_history_evidence"];
        json!({
            "schema": "ak.schema.recovery_session.v1",
            "request_id": REQUEST_ID,
            "recovery_session_id": SESSION_ID,
            "session_grant_ref": session_grant_ref(),
            "session_grant_cnf_jkt": CNF_JKT,
            "account_id": cert["account_id"],
            "requesting_device_id": DEVICE_ID,
            "requesting_device_public_key_did": DEVICE_KEY,
            "trust_domain": fixtures::TRUST_DOMAIN,
            "policy_id": fixtures::POLICY_ID,
            "policy_revision": 1,
            "identity_model": "pcr_policy",
            "current_device_generation": cert["device_generation"],
            "current_endpoint_auth_bundle":{
                "account_id":cert["account_id"],
                "did_webvh_control_proof":history,
                "generation_entries":[{"certificate":cert,"policy_updates":[]}],
                "capability_certificates":[]
            },
            "realm_stream_head": {
                "stream_ref": {"kind": "realm", "realm_id": realm_id()},
                "stream_position": 12,
                "commit_id": StreamCommitId::from_digest([9; 32])
            },
            "publication_authority_context": publication_authority_context_value(),
            "publication_authority_context_digest": digest(0xab),
            "challenge": CHALLENGE,
            "state": "pending",
            "expires_at": "2026-08-01T00:15:00.000Z",
            "created_at": "2026-08-01T00:00:00.000Z",
            "updated_at": "2026-08-01T00:00:00.000Z"
        })
    }

    #[test]
    fn recovery_session_round_trips_and_is_closed() {
        let value = session_value();
        let parsed: RecoverySession =
            serde_json::from_value(value.clone()).expect("closed session");
        parsed.validate_shape().expect("valid session");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

        for member in ["policy_revision", "current_device_generation"] {
            let mut mismatch = value.clone();
            mismatch[member] = json!(2);
            let parsed: RecoverySession = serde_json::from_value(mismatch).unwrap();
            assert!(parsed.validate_shape().is_err());
        }
        let mut missing_bundle = value.clone();
        missing_bundle
            .as_object_mut()
            .unwrap()
            .remove("current_endpoint_auth_bundle");
        assert!(serde_json::from_value::<RecoverySession>(missing_bundle).is_err());

        let mut unknown = value.clone();
        unknown
            .as_object_mut()
            .unwrap()
            .insert("cas_revision".to_owned(), json!(1));
        assert!(serde_json::from_value::<RecoverySession>(unknown).is_err());

        let mut missing = value;
        missing
            .as_object_mut()
            .unwrap()
            .remove("publication_authority_context_digest");
        assert!(serde_json::from_value::<RecoverySession>(missing).is_err());
    }

    #[test]
    fn verified_session_requires_a_proof_summary() {
        let mut value = session_value();
        value["state"] = json!("verified");
        let parsed: RecoverySession = serde_json::from_value(value.clone()).expect("shape parses");
        assert!(parsed.validate_shape().is_err());

        value["proof_summary"] = json!({
            "kind": "recovery_unlock",
            "proof_digest": digest(0xcd)
        });
        for member in ["verification_method", "quorum_participant_count"] {
            let mut invalid = value.clone();
            invalid["proof_summary"][member] = json!(null);
            assert!(serde_json::from_value::<RecoverySession>(invalid).is_err());
        }
        let mut reply = json!({"recovery_session_id": value["recovery_session_id"]});
        assert!(
            serde_json::from_value::<RecoverySessionProofSubmitResponseBody>(reply.clone())
                .is_err()
        );
        reply["proof_summary"] = value["proof_summary"].clone();
        serde_json::from_value::<RecoverySessionProofSubmitResponseBody>(reply).unwrap();
        let parsed: RecoverySession = serde_json::from_value(value).expect("shape parses");
        parsed.validate_shape().expect("verified session is valid");
    }

    #[test]
    fn rejected_session_requires_a_reason_code() {
        let mut value = session_value();
        value["state"] = json!("rejected");
        let parsed: RecoverySession = serde_json::from_value(value.clone()).expect("shape parses");
        assert!(parsed.validate_shape().is_err());

        value["rejection_reason_code"] = json!("proof_failed");
        let parsed: RecoverySession = serde_json::from_value(value).expect("shape parses");
        parsed.validate_shape().expect("rejected session is valid");
    }

    #[test]
    fn publication_authority_context_allows_only_reanchor() {
        let mut value = publication_authority_context_value();
        value["allowed_actions"] = json!(["ak.device.reanchor", "ak.device.revoke"]);
        let parsed: PublicationAuthorityContext =
            serde_json::from_value(value).expect("shape parses");
        assert!(parsed.validate_shape().is_err());
    }

    fn create_request_value() -> serde_json::Value {
        json!({
            "request_id": REQUEST_ID,
            "account_id": fixtures::account_id(),
            "requesting_device_id": DEVICE_ID,
            "requesting_device_public_key_did": DEVICE_KEY,
            "requesting_device_signature": "c2lnbmF0dXJlLWZpeHR1cmU",
            "trust_domain": fixtures::TRUST_DOMAIN
        })
    }

    #[test]
    fn create_request_round_trips_and_is_closed() {
        let value = create_request_value();
        let parsed: RecoverySessionCreateRequestBody =
            serde_json::from_value(value.clone()).expect("closed body");
        assert!(parsed.expected_recovery_policy_ref.is_none());
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

        let mut unknown = value.clone();
        unknown
            .as_object_mut()
            .unwrap()
            .insert("head_eq".to_owned(), json!(1));
        assert!(serde_json::from_value::<RecoverySessionCreateRequestBody>(unknown).is_err());

        let mut missing = value;
        missing
            .as_object_mut()
            .unwrap()
            .remove("requesting_device_signature");
        assert!(serde_json::from_value::<RecoverySessionCreateRequestBody>(missing).is_err());
    }

    #[test]
    fn inline_recovery_keeps_domains_distinct_and_requires_unique_current_authority() {
        let possession = json!({
            "schema": "ak.identity.recovery_device_possession.v1", "request_id": REQUEST_ID,
            "session_grant_ref": session_grant_ref(), "session_grant_cnf_jkt": "A".repeat(43),
            "account_id": fixtures::account_id(), "requesting_device_id": DEVICE_ID,
            "requesting_device_public_key_did": DEVICE_KEY, "trust_domain": fixtures::TRUST_DOMAIN,
            "expected_recovery_policy_ref":{"policy_id":fixtures::POLICY_ID,"policy_revision":1}
        });
        let service = json!({"service_id":"ak:did_core:web:service.example",
            "authorization_verification_method":"did:web:service.example#key",
            "audience":"ak:did_core:web:station.example"});
        for (kind, method, vm) in [
            (
                "did_root",
                json!({"kind":"did_root"}),
                "did:webvh:z6mkfixture:alice.example#root",
            ),
            (
                "recovery_unlock",
                fixtures::recovery_unlock_method(),
                fixtures::RECOVERY_METHOD_URL,
            ),
            (
                "trusted_recovery_service",
                json!({"kind":"trusted_recovery_service","services":[service]}),
                "did:web:service.example#key",
            ),
        ] {
            let mut value = fixtures::policy();
            value["methods"] = json!([method]);
            let mut policy: crate::RecoveryPolicy = serde_json::from_value(value.clone()).unwrap();
            let wire = json!({"possession":possession,"kind":kind,"client_nonce":"A".repeat(43),
                "audience_id":"ak:did_core:web:station.example","device_generation":2,
                "publication_authority_context_digest":digest(23),"verification_method":vm,
                "created_at":"2026-11-01T00:00:00.000Z","expires_at":"2026-11-01T00:00:30.000Z"});
            let tx: InlineRecoveryTranscript = serde_json::from_value(wire.clone()).unwrap();
            assert!(tx.authorized_at_creation(&policy, tx.created_at));
            let bytes = tx.signing_bytes().unwrap();
            assert_eq!(
                bytes
                    .strip_prefix(b"ak.identity.inline_recovery_proof.v1\n")
                    .unwrap(),
                arkret_canonical::canonical_json_bytes(&wire).unwrap()
            );
            assert_eq!(
                tx.proof_summary().unwrap().proof_digest.as_str(),
                arkret_canonical::canonical_sha256(&wire).unwrap()
            );
            policy.cooldown_ms = Some(1);
            assert!(!tx.authorized_at_creation(&policy, tx.created_at));
            if kind == "trusted_recovery_service" {
                let mut mismatch = service.clone();
                mismatch["audience"] = json!("ak:did_core:web:other.example");
                let mut wrong_id = service.clone();
                wrong_id["service_id"] = json!("ak:did_core:web:other.example");
                for entries in [
                    json!([]),
                    json!([service, service]),
                    json!([mismatch]),
                    json!([wrong_id]),
                ] {
                    value["methods"][0]["services"] = entries;
                    let policy = serde_json::from_value(value.clone()).unwrap();
                    assert!(!tx.authorized_at_creation(&policy, tx.created_at));
                }
            }
        }
    }

    #[test]
    fn possession_transcript_signs_under_its_own_domain() {
        let value = json!({
            "schema": "ak.identity.recovery_device_possession.v1",
            "request_id": REQUEST_ID,
            "session_grant_ref": session_grant_ref(),
            "session_grant_cnf_jkt": CNF_JKT,
            "account_id": fixtures::account_id(),
            "requesting_device_id": DEVICE_ID,
            "requesting_device_public_key_did": DEVICE_KEY,
            "trust_domain": fixtures::TRUST_DOMAIN
        });
        let parsed: RecoveryDevicePossessionTranscript =
            serde_json::from_value(value.clone()).expect("closed transcript");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
        let bytes = parsed.signing_bytes().expect("signing bytes");
        assert!(bytes.starts_with(b"ak.identity.recovery_device_possession.v1\n"));

        let mut unknown = value.clone();
        unknown
            .as_object_mut()
            .unwrap()
            .insert("challenge".to_owned(), json!(CHALLENGE));
        assert!(serde_json::from_value::<RecoveryDevicePossessionTranscript>(unknown).is_err());

        let mut missing = value;
        missing.as_object_mut().unwrap().remove("account_id");
        assert!(serde_json::from_value::<RecoveryDevicePossessionTranscript>(missing).is_err());
    }

    #[test]
    fn proof_submit_body_selects_one_closed_branch() {
        let value = json!({
            "proof": {
                "kind": "recovery_unlock",
                "challenge": CHALLENGE,
                "verification_method": fixtures::RECOVERY_METHOD_URL,
                "signature_algorithm": "Ed25519",
                "signature": "cHJvb2Ytc2lnbmF0dXJl"
            }
        });
        let parsed: RecoverySessionProofSubmitRequestBody =
            serde_json::from_value(value.clone()).expect("closed submit body");
        assert_eq!(parsed.proof.proof_kind(), RecoveryProofKind::RecoveryUnlock);
        parsed.proof.validate_shape().expect("valid proof");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

        for (field, legacy_value) in [
            ("recovery_secret_ref", json!("recovery-key-fixture")),
            ("unlock_commitment", json!(digest(0xef))),
        ] {
            let mut legacy = value.clone();
            legacy["proof"]
                .as_object_mut()
                .unwrap()
                .insert(field.to_owned(), legacy_value);
            assert!(
                serde_json::from_value::<RecoverySessionProofSubmitRequestBody>(legacy).is_err()
            );
        }
    }

    #[test]
    fn did_root_submission_requires_declared_ed25519() {
        let mut request = json!({"proof": {
            "kind": "did_root",
            "challenge": CHALLENGE,
            "verification_method": fixtures::RECOVERY_METHOD_URL,
            "signature_algorithm": "Ed25519",
            "signature": "cHJvb2Ytc2lnbmF0dXJl"
        }});
        let parsed: RecoverySessionProofSubmitRequestBody =
            serde_json::from_value(request.clone()).unwrap();
        assert_eq!(parsed.proof.proof_kind(), RecoveryProofKind::DidRoot);
        request["proof"]["signature_algorithm"] = json!("ML-DSA-65");
        assert!(serde_json::from_value::<RecoverySessionProofSubmitRequestBody>(request).is_err());
    }

    #[test]
    fn device_quorum_proof_requires_two_signatures() {
        let proof: RecoverySessionProof = serde_json::from_value(json!({
            "kind": "device_quorum",
            "challenge": CHALLENGE,
            "min_device_count": 2,
            "signatures": [
                {
                    "device_id": DEVICE_ID,
                    "verification_method": fixtures::RECOVERY_METHOD_URL,
                    "signature_algorithm": "Ed25519",
                    "signature": "cXVvcnVtLW9uZQ"
                },
                {
                    "device_id": "ak:device:0198ff00-0000-7000-8000-00000000000d",
                    "verification_method": fixtures::RECOVERY_METHOD_URL,
                    "signature_algorithm": "Ed25519",
                    "signature": "cXVvcnVtLXR3bw"
                }
            ]
        }))
        .expect("quorum proof");
        proof.validate_shape().expect("two signatures satisfy");

        let single: RecoverySessionProof = serde_json::from_value(json!({
            "kind": "device_quorum",
            "challenge": CHALLENGE,
            "min_device_count": 2,
            "signatures": [{
                "device_id": DEVICE_ID,
                "verification_method": fixtures::RECOVERY_METHOD_URL,
                "signature_algorithm": "Ed25519",
                "signature": "cXVvcnVtLW9uZQ"
            }]
        }))
        .expect("shape parses");
        assert!(single.validate_shape().is_err());
    }

    fn generic_transcript_value() -> serde_json::Value {
        json!({
            "schema": "ak.identity.recovery_proof.v1",
            "kind": "recovery_unlock",
            "request_id": REQUEST_ID,
            "session_grant_ref": session_grant_ref(),
            "session_grant_cnf_jkt": CNF_JKT,
            "account_id": fixtures::account_id(),
            "requesting_device_id": DEVICE_ID,
            "requesting_device_public_key_did": DEVICE_KEY,
            "trust_domain": fixtures::TRUST_DOMAIN,
            "policy_id": fixtures::POLICY_ID,
            "policy_revision": 1,
            "recovery_session_id": SESSION_ID,
            "identity_model": "pcr_policy",
            "device_generation": 4,
            "publication_authority_context_digest": digest(0xab),
            "challenge": CHALLENGE,
            "expires_at": "2026-08-01T00:15:00.000Z",
            "created_at": "2026-08-01T00:00:00.000Z",
            "proof_body": {
                "kind": "recovery_unlock",
                "challenge": CHALLENGE,
                "verification_method": fixtures::RECOVERY_METHOD_URL,
                "signature_algorithm": "Ed25519"
            }
        })
    }

    #[test]
    fn generic_transcript_round_trips_and_binds_its_branch() {
        let value = generic_transcript_value();
        let parsed: GenericRecoveryTranscript =
            serde_json::from_value(value.clone()).expect("closed transcript");
        parsed.validate_shape().expect("valid transcript");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

        let mut mismatched = value.clone();
        mismatched["kind"] = json!("trusted_recovery_service");
        let parsed: GenericRecoveryTranscript =
            serde_json::from_value(mismatched).expect("shape parses");
        assert!(parsed.validate_shape().is_err());

        let mut unknown = value.clone();
        unknown["proof_body"]
            .as_object_mut()
            .unwrap()
            .insert("signature".to_owned(), json!("x"));
        assert!(serde_json::from_value::<GenericRecoveryTranscript>(unknown).is_err());

        let mut missing = value;
        missing.as_object_mut().unwrap().remove("proof_body");
        assert!(serde_json::from_value::<GenericRecoveryTranscript>(missing).is_err());
    }

    #[test]
    fn did_root_transcript_round_trips_and_is_closed() {
        let mut value = generic_transcript_value();
        value.as_object_mut().unwrap().remove("proof_body");
        value["kind"] = json!("did_root");
        let parsed: DidRootRecoveryTranscript =
            serde_json::from_value(value.clone()).expect("closed transcript");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

        let mut unknown = value.clone();
        unknown
            .as_object_mut()
            .unwrap()
            .insert("proof_body".to_owned(), json!({}));
        assert!(serde_json::from_value::<DidRootRecoveryTranscript>(unknown).is_err());

        let mut missing = value;
        missing.as_object_mut().unwrap().remove("device_generation");
        assert!(serde_json::from_value::<DidRootRecoveryTranscript>(missing).is_err());
    }

    #[test]
    fn proof_submit_outcome_round_trips_and_is_closed() {
        let value = json!({
            "recovery_session_id": SESSION_ID,
            "proof_summary": {"kind": "did_root", "proof_digest": digest(0xcd)}
        });
        let parsed: RecoverySessionProofSubmitResponseBody =
            serde_json::from_value(value.clone()).expect("closed outcome");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

        assert!(
            serde_json::from_value::<RecoverySessionProofSubmitResponseBody>(
                json!({"state": "verified"})
            )
            .is_err()
        );
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineRecoveryProof {
    #[serde(with = "inline_recovery_kind")]
    pub kind: RecoveryProofKind,
    pub client_nonce: Base64UrlString,
    pub audience_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub device_generation: u64,
    pub publication_authority_context_digest: Hash,
    pub verification_method: DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub signature: Base64UrlString,
}

/// The create-time transcript deliberately contains no server-issued challenge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineRecoveryTranscript {
    pub possession: RecoveryDevicePossessionTranscript,
    #[serde(with = "inline_recovery_kind")]
    pub kind: RecoveryProofKind,
    pub client_nonce: Base64UrlString,
    pub audience_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub device_generation: u64,
    pub publication_authority_context_digest: Hash,
    pub verification_method: DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
}

impl InlineRecoveryProof {
    pub fn transcript(
        &self,
        possession: RecoveryDevicePossessionTranscript,
    ) -> InlineRecoveryTranscript {
        InlineRecoveryTranscript {
            possession,
            kind: self.kind,
            client_nonce: self.client_nonce.clone(),
            audience_id: self.audience_id.clone(),
            device_generation: self.device_generation,
            publication_authority_context_digest: self.publication_authority_context_digest.clone(),
            verification_method: self.verification_method.clone(),
            expires_at: self.expires_at,
            created_at: self.created_at,
        }
    }
}

impl InlineRecoveryTranscript {
    fn validate(&self) -> Result<()> {
        if self.possession.schema != RECOVERY_DEVICE_POSSESSION_DOMAIN
            || self.possession.expected_recovery_policy_ref.is_none()
            || self.audience_id != self.possession.account_id.station_id
            || self.device_generation < 2
            || self.kind == RecoveryProofKind::DeviceQuorum
            || self.created_at >= self.expires_at
            || !arkret_canonical::base64url_decode(self.client_nonce.as_str())
                .is_ok_and(|nonce| nonce.len() == 32)
        {
            return Err(WireError::Protocol(
                "invalid inline recovery transcript".into(),
            ));
        }
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = b"ak.identity.inline_recovery_proof.v1\n".to_vec();
        bytes.extend_from_slice(&arkret_canonical::canonical_json_bytes(self)?);
        Ok(bytes)
    }

    pub fn proof_summary(&self) -> Result<RecoverySessionProofSummary> {
        self.validate()?;
        Ok(RecoverySessionProofSummary {
            kind: self.kind,
            proof_digest: Hash::new(arkret_canonical::canonical_sha256(self)?)
                .map_err(|error| WireError::Protocol(error.to_string()))?,
        })
    }

    pub fn authorized_at_creation(&self, policy: &crate::RecoveryPolicy, now: Timestamp) -> bool {
        policy.cooldown_ms.unwrap_or_default() == 0
            && self.validate().is_ok()
            && self
                .possession
                .expected_recovery_policy_ref
                .as_ref()
                .is_some_and(|expected| {
                    expected.policy_id == policy.policy_id
                        && expected.policy_revision == policy.policy_revision
                })
            && self.possession.trust_domain == policy.trust_domain
            && self.method_active(policy, now)
    }

    /// Check this method at the frozen cut and each later policy revision.
    pub fn method_active(&self, policy: &crate::RecoveryPolicy, now: Timestamp) -> bool {
        use crate::RecoveryMethod;
        if self.possession.account_id != policy.account_id
            || self.audience_id != policy.account_id.station_id
        {
            return false;
        }
        let mut eligible = policy.methods.iter().filter(|method| {
            matches!(
                (method, self.kind),
                (RecoveryMethod::DidRoot, RecoveryProofKind::DidRoot)
                    | (
                        RecoveryMethod::RecoveryUnlock { .. },
                        RecoveryProofKind::RecoveryUnlock
                    )
                    | (
                        RecoveryMethod::TrustedRecoveryService { .. },
                        RecoveryProofKind::TrustedRecoveryService
                    )
            )
        });
        let (Some(method), None) = (eligible.next(), eligible.next()) else {
            return false;
        };
        match method {
            RecoveryMethod::DidRoot => true,
            RecoveryMethod::RecoveryUnlock { keys } => {
                let mut hits = keys
                    .iter()
                    .filter(|key| key.verification_method == self.verification_method);
                matches!((hits.next(),hits.next()), (Some(key), None)
                    if key.not_before <= now && now < key.expires_at && key.revoked_at.is_none_or(|at| at > now))
            }
            RecoveryMethod::TrustedRecoveryService { services } => {
                let mut hits = services.iter().filter(|entry| {
                    entry.authorization_verification_method == self.verification_method
                });
                let (Some(entry), None) = (hits.next(), hits.next()) else {
                    return false;
                };
                let Some((controller, fragment)) =
                    self.verification_method.as_str().split_once('#')
                else {
                    return false;
                };
                !fragment.is_empty()
                    && entry.audience == self.audience_id.as_str()
                    && arkret_wire::Did::new(controller.to_owned()).is_ok_and(|did| {
                        arkret_wire::project_did_to_core_id(&did)
                            .is_ok_and(|id| id == entry.service_id)
                    })
            }
            RecoveryMethod::DeviceQuorum { .. } => false,
        }
    }
}

include!("generated/recovery_session_contracts.rs");

arkret_wire::wire_enum_subset!(
    generic_recovery_kind,
    super::RecoveryProofKind,
    RecoveryUnlock | DeviceQuorum | TrustedRecoveryService
);

arkret_wire::wire_enum_subset!(root_recovery_kind, super::RecoveryProofKind, DidRoot);

arkret_wire::wire_enum_subset!(
    inline_recovery_kind,
    super::RecoveryProofKind,
    DidRoot | RecoveryUnlock | TrustedRecoveryService
);
