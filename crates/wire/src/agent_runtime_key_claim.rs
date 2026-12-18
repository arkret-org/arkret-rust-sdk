//! Direct-authorization Agent runtime key claim wire types (`0940`).

use arkret_canonical::Timestamp;
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use crate::error::{Result, WireError};
use crate::{AccountId, Base64UrlString, BlobRef, RealmId};

/// Maximum permitted validity window (`expires_at - created_at`) for an
/// `ak.agent_runtime_key_claim_proof.v1` PoP (`900s`).
pub const AGENT_RUNTIME_KEY_CLAIM_MAX_LIFETIME: SignedDuration = SignedDuration::from_secs(900);

/// Maximum permitted future clock skew (`created_at <= now + 60s`) for an
/// `ak.agent_runtime_key_claim_proof.v1` PoP.
pub const AGENT_RUNTIME_KEY_CLAIM_MAX_CLOCK_SKEW: SignedDuration = SignedDuration::from_secs(60);

/// Closed three-member raw public key carried by [`AgentRuntimeKeyClaim`].
///
/// Counterpart: `agent-operations.schema.json#/$defs/agent_runtime_claim_public_key`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeClaimPublicKey {
    pub kty: String,
    pub algorithm: String,
    pub key: Base64UrlString,
}

impl AgentRuntimeClaimPublicKey {
    /// Construct a canonical `OKP` / `Ed25519` claim public key from a
    /// 43-character unpadded Base64URL string.
    #[must_use]
    pub fn ed25519(key: Base64UrlString) -> Self {
        Self {
            kty: "OKP".to_owned(),
            algorithm: "Ed25519".to_owned(),
            key,
        }
    }

    /// Validate closed key parameters and decode the 32-byte Ed25519 public key.
    pub fn validate(&self) -> Result<[u8; 32]> {
        if self.kty != "OKP" || self.algorithm != "Ed25519" {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "agent runtime claim public_key must use kty=OKP and algorithm=Ed25519"
                    .into(),
            });
        }
        if self.key.as_str().len() != 43 {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "agent runtime claim public_key.key must be 43 base64url chars".into(),
            });
        }
        let decoded = arkret_canonical::base64url::base64url_decode(self.key.as_str())?;
        let raw: [u8; 32] = decoded.try_into().map_err(|_| WireError::ProtocolCode {
            code: crate::ErrorCode::SchemaViolation,
            message: "agent runtime claim public_key.key must decode to 32 bytes".into(),
        })?;
        if arkret_canonical::base64url::base64url_encode(raw) != self.key.as_str() {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "agent runtime claim public_key.key must use canonical base64url".into(),
            });
        }
        Ok(raw)
    }
}

/// Proof-of-possession signature object for [`AgentRuntimeKeyClaim`].
///
/// Counterpart: `agent-operations.schema.json#/$defs/agent_runtime_key_claim_proof`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeKeyClaimProof {
    pub signature_algorithm: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub signature: Base64UrlString,
}

impl AgentRuntimeKeyClaimProof {
    /// Validate closed proof parameters, lifetime bounds, and decode the
    /// 64-byte raw Ed25519 signature.
    pub fn validate(&self) -> Result<[u8; 64]> {
        if self.signature_algorithm != "Ed25519" {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "agent runtime key claim proof must use signature_algorithm=Ed25519"
                    .into(),
            });
        }
        if self.expires_at <= self.created_at
            || self.expires_at - self.created_at > AGENT_RUNTIME_KEY_CLAIM_MAX_LIFETIME
        {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "agent runtime key claim proof validity must satisfy 0 < expires_at - created_at <= 900s".into(),
            });
        }
        if self.signature.as_str().len() != 86 {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "agent runtime key claim proof signature must be 86 base64url chars"
                    .into(),
            });
        }
        let decoded = arkret_canonical::base64url::base64url_decode(self.signature.as_str())?;
        let raw: [u8; 64] = decoded.try_into().map_err(|_| WireError::ProtocolCode {
            code: crate::ErrorCode::SchemaViolation,
            message: "agent runtime key claim proof signature must decode to 64 bytes".into(),
        })?;
        if arkret_canonical::base64url::base64url_encode(raw) != self.signature.as_str() {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "agent runtime key claim proof signature must use canonical base64url"
                    .into(),
            });
        }
        Ok(raw)
    }
}

/// Closed runtime attestation kind carried by [`AgentRuntimeAttestation`].
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRuntimeAttestationKind {
    SelfAsserted,
}

/// Optional closed runtime attestation carried by [`AgentRuntimeKeyClaim`].
///
/// Counterpart: `agent-operations.schema.json#/$defs/runtime_attestation`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeAttestation {
    pub kind: AgentRuntimeAttestationKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub software: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub attestation_ref: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub recipient_hpke_key_base64url: Option<Base64UrlString>,
}

/// Ephemeral target-bound possession claim for one controller-signed Agent
/// runtime key admission.
///
/// Counterpart: `agent-operations.schema.json#/$defs/agent_runtime_key_claim`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeKeyClaim {
    pub agent_account_id: AccountId,
    pub controller_account_id: AccountId,
    pub principal_control_realm_id: RealmId,
    pub public_key: AgentRuntimeClaimPublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub runtime_attestation: Option<AgentRuntimeAttestation>,
    pub proof_of_possession: AgentRuntimeKeyClaimProof,
}

impl AgentRuntimeKeyClaim {
    /// Validate closed structural invariants of the claim, key, and proof.
    pub fn validate(&self) -> Result<()> {
        self.public_key.validate()?;
        self.proof_of_possession.validate()?;
        Ok(())
    }
}
