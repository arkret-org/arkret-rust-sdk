//! Read the Station's current runtime authorization for a private issuer decision.
//! A snapshot is source material, never a grant or proof of possession.
use arkret_canonical::Timestamp;
use arkret_models_collaboration::agent_operations::{
    AgentLifecycleState, KeyStateCurrentSignerEvidence,
};
use arkret_wire::{
    AccountId, DidCoreId, DidUrl, EventId, Hash, RealmId, Result, StreamCommitId, WireError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const AGENT_RUNTIME_KEY_PATH: &str = "/_coland/account-authority/agent-runtime-key/read";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeKeyRequest {
    pub agent_account_id: AccountId,
    pub account_authority_id: DidCoreId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub authorization_event_id: Option<EventId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentBirthAnchors {
    #[serde(rename = "provision_event_id")]
    pub provision_event_ref: EventId,
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: EventId,
    pub requested_scope_digest: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKeyStatus {
    Unknown,
    Revoked,
    GenerationFenced,
    Superseded,
    Expired,
    Current,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct RuntimeKeyEvaluation {
    pub authorization_event_id: EventId,
    pub status: RuntimeKeyStatus,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub verification_method: Option<DidUrl>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub public_key: Option<arkret_models_collaboration::agent_scope::AgentRuntimePublicKey>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub accepted_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub effective_expires_at: Option<Timestamp>,
}

impl RuntimeKeyEvaluation {
    pub fn validate(&self) -> Result<()> {
        let valid = match (
            &self.verification_method,
            &self.public_key,
            self.accepted_at,
            self.effective_expires_at,
        ) {
            (None, None, None, None) => self.status == RuntimeKeyStatus::Unknown,
            (Some(method), Some(key), Some(_), Some(_)) => {
                self.status != RuntimeKeyStatus::Unknown
                    && method == &key.verification_method
                    && key.kty.as_str() == "OKP"
                    && key.algorithm.as_str() == "Ed25519"
                    && arkret_identifiers::is_canonical_base64url_32(key.key.as_str())
            }
            _ => false,
        };
        if !valid {
            return Err(WireError::Protocol(
                "inconsistent issuer authorization evidence".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for RuntimeKeyEvaluation {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for RuntimeKeyEvaluation {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct AgentRuntimeKeySnapshot {
    pub agent_account_id: AccountId,
    pub controller_account_id: AccountId,
    pub principal_control_realm_id: RealmId,
    pub control_commit_id: StreamCommitId,
    pub lifecycle: AgentLifecycleState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_key_authorization: Option<Box<arkret_wire::CommittedEventView>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_signer_evidence: Option<KeyStateCurrentSignerEvidence>,
    pub verified_birth: AgentBirthAnchors,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub current_effective_expires_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub evaluated_authorization: Option<RuntimeKeyEvaluation>,
}

impl AgentRuntimeKeySnapshot {
    /// Check the delivered projection. Current authority and possession still
    /// require independent verification by the Account Authority.
    pub fn validate(&self) -> Result<()> {
        if let Some(row) = &self.evaluated_authorization {
            row.validate()?;
        }
        let status = self.evaluated_authorization.as_ref().map(|row| row.status);
        let (source, evidence, expiry) = match (
            self.current_key_authorization.as_deref(),
            self.current_signer_evidence.as_ref(),
            self.current_effective_expires_at,
        ) {
            (None, None, None) if status != Some(RuntimeKeyStatus::Current) => {
                return Ok(());
            }
            (Some(source), Some(evidence), Some(expiry))
                if status != Some(RuntimeKeyStatus::Expired) =>
            {
                (source, &evidence.authenticated_signer_evidence, expiry)
            }
            _ => {
                return Err(WireError::Protocol(
                    "incomplete or unexpected current Agent authorization".into(),
                ));
            }
        };
        let arkret_wire::CommittedEventView::Full(original) = source else {
            return Err(WireError::Protocol(
                "issuer requires a full Agent authorization".into(),
            ));
        };
        if let Some(row) = &self.evaluated_authorization {
            if row.status == RuntimeKeyStatus::Current {
                let payload = arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
                    &original.event,
                )
                .map_err(|error| WireError::Protocol(error.to_string()))?;
                if row.authorization_event_id != original.event.event_id
                    || row.authorization_event_id != original.commit.event_ref
                    || row.accepted_at != Some(original.commit.committed_at)
                    || row.effective_expires_at != Some(expiry)
                    || original.commit.committed_at >= expiry
                    || row.public_key.as_ref() != Some(&payload.public_key)
                    || evidence.verification_method != payload.public_key.verification_method
                    || evidence.authority_commit_id != original.commit.commit_id
                    || evidence
                        .public_key_jwk
                        .as_map()
                        .get("x")
                        .and_then(Value::as_str)
                        != Some(payload.public_key.key.as_str())
                {
                    return Err(WireError::Protocol(
                        "issuer evaluation differs from current authorization".into(),
                    ));
                }
            } else if row.authorization_event_id == original.event.event_id {
                return Err(WireError::Protocol(
                    "historical issuer evidence cannot name the current instance".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn validate_for_request(&self, requested: Option<&EventId>) -> Result<()> {
        self.validate()?;
        if self
            .evaluated_authorization
            .as_ref()
            .map(|row| &row.authorization_event_id)
            != requested
        {
            return Err(WireError::Protocol(
                "issuer evaluation differs from the requested authorization".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for AgentRuntimeKeySnapshot {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AgentRuntimeKeySnapshot {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn issuer() -> Value {
        let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
        json!({
            "agent_account_id": {"principal_id":"ak:did_core:web:agent.example","station_id":"ak:did_core:web:station.example"},
            "controller_account_id": {"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:station.example"},
            "principal_control_realm_id": RealmId::from_event_id(&id),
            "control_commit_id": StreamCommitId::from_digest([1;32]),
            "lifecycle": "paused",
            "verified_birth": {
                "provision_event_id": EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [8;32]),
                "genesis_event_id": id,
                "requested_scope_digest": format!("sha256:{}", "a".repeat(64))
            }
        })
    }

    #[test]
    fn issuer_can_report_absent_or_unknown_without_disclosing_current_evidence() {
        let mut body = issuer();
        let bare = serde_json::from_value::<AgentRuntimeKeySnapshot>(body.clone()).unwrap();
        bare.validate_for_request(None).unwrap();
        let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]);
        assert!(bare.validate_for_request(Some(&id)).is_err());
        body["evaluated_authorization"] = json!({"authorization_event_id":id,"status":"unknown"});
        let projected = serde_json::from_value::<AgentRuntimeKeySnapshot>(body.clone()).unwrap();
        projected.validate_for_request(Some(&id)).unwrap();
        assert!(projected.validate_for_request(None).is_err());
        assert_eq!(serde_json::to_value(projected).unwrap(), body);
        for field in [
            "current_key_authorization",
            "current_signer_evidence",
            "current_effective_expires_at",
            "evaluated_authorization",
        ] {
            let mut bad = body.clone();
            bad[field] = Value::Null;
            assert!(serde_json::from_value::<AgentRuntimeKeySnapshot>(bad).is_err());
        }
        body["current_effective_expires_at"] =
            json!(Timestamp::from_parts(1_800_000_001, 0).unwrap());
        assert!(serde_json::from_value::<AgentRuntimeKeySnapshot>(body).is_err());
    }

    #[test]
    fn historical_possession_requires_the_complete_original_key_and_cannot_claim_current_authority()
    {
        let mut body = issuer();
        let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]);
        body["evaluated_authorization"] = json!({
            "authorization_event_id":id,
            "status":"expired",
            "verification_method":"did:web:agent.example#key",
            "public_key": {"kty":"OKP","algorithm":"Ed25519","verification_method":"did:web:agent.example#key","key":"A".repeat(43)},
            "accepted_at":Timestamp::from_parts(1_800_000_000,0).unwrap(),
            "effective_expires_at":Timestamp::from_parts(1_800_000_001,0).unwrap()
        });
        for status in ["expired", "superseded", "generation_fenced", "revoked"] {
            body["evaluated_authorization"]["status"] = json!(status);
            let view = serde_json::from_value::<AgentRuntimeKeySnapshot>(body.clone()).unwrap();
            view.validate_for_request(Some(&id)).unwrap();
            let wrong = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [3; 32]);
            assert!(view.validate_for_request(Some(&wrong)).is_err());
        }
        for status in ["unknown", "current", "unavailable"] {
            let mut invalid = body.clone();
            invalid["evaluated_authorization"]["status"] = json!(status);
            assert!(serde_json::from_value::<AgentRuntimeKeySnapshot>(invalid).is_err());
        }
        body["evaluated_authorization"]["verification_method"] =
            json!("did:web:agent.example#replacement");
        assert!(serde_json::from_value::<AgentRuntimeKeySnapshot>(body).is_err());
    }
    #[test]
    fn evaluation_rejects_partial_substituted_or_unknown_key_material_on_both_paths() {
        let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]);
        let original = json!({
            "authorization_event_id":id,
            "status":"revoked",
            "verification_method":"did:web:agent.example#original",
            "public_key":{"kty":"OKP","algorithm":"Ed25519","verification_method":"did:web:agent.example#original","key":"A".repeat(43)},
            "accepted_at":Timestamp::from_parts(1_800_000_000,0).unwrap(),
            "effective_expires_at":Timestamp::from_parts(1_800_000_001,0).unwrap()
        });
        for key in [
            "verification_method",
            "public_key",
            "accepted_at",
            "effective_expires_at",
        ] {
            let mut missing = original.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<RuntimeKeyEvaluation>(missing).is_err());
            let mut extra = json!({"authorization_event_id":id,"status":"unknown"});
            extra[key] = original[key].clone();
            assert!(serde_json::from_value::<RuntimeKeyEvaluation>(extra).is_err());
        }
        for (key, replacement) in [
            ("verification_method", "did:web:agent.example#replacement"),
            ("kty", "RSA"),
            ("algorithm", "Ed448"),
            ("key", "AA"),
        ] {
            let mut forged = original.clone();
            forged["public_key"][key] = json!(replacement);
            assert!(serde_json::from_value::<RuntimeKeyEvaluation>(forged).is_err());
        }
        let mut evaluation = serde_json::from_value::<RuntimeKeyEvaluation>(original).unwrap();
        evaluation.status = RuntimeKeyStatus::Unknown;
        assert!(serde_json::to_value(&evaluation).is_err());
        let mut snapshot = serde_json::from_value::<AgentRuntimeKeySnapshot>(issuer()).unwrap();
        evaluation.status = RuntimeKeyStatus::Current;
        snapshot.evaluated_authorization = Some(evaluation);
        assert!(snapshot.validate_for_request(Some(&id)).is_err());
        assert!(serde_json::to_value(snapshot).is_err());
    }
}
