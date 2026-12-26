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
