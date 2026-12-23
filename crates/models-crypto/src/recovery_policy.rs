//! PCR recovery policy: the single signed source of recovery acceptance.
//!
//! An accepted policy is bound through signed control Events to one exact
//! [`AccountId`] and its local PCR lineage. Receivers reject `ak.device.reanchor`
//! and `pcr_recovery` device authorization whose proof family or optional
//! DID-root factor the currently accepted policy does not allow.

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, Base64UrlString, DidUrl, EventId, Hash, PolicyId, Result, SchemaId, StreamCommitId,
    TrustDomainId, WireError, XExtensionMap,
};
pub use arkret_wire::{
    RECOVERY_POLICY_MAX_METHODS, RECOVERY_UNLOCK_MAX_KEYS, RecoveryBackupHpkeSuite,
    RecoveryKeyAgreementAlgorithm, RecoveryKeyAgreementEntry, RecoveryKeyAgreementUse,
    RecoveryKeyEntry, RecoveryMethod, RecoverySignatureAlgorithm,
    TRUSTED_RECOVERY_SERVICE_MAX_ENTRIES, TrustedRecoveryServiceEntry,
};
use serde::{Deserialize, Serialize};

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/properties/signature_proof.

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/properties.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPolicy {
    pub schema: String,
    pub policy_id: PolicyId,
    pub account_id: AccountId,
    pub policy_revision: u64,
    /// Predecessor policy. Null only for the genesis policy of an exact
    /// account, so the member is always serialized.
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub supersedes_id: Option<PolicyId>,
    pub trust_domain: TrustDomainId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub cooldown_ms: Option<u64>,
    pub methods: Vec<RecoveryMethod>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub not_before: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub expires_at: Option<Timestamp>,
    pub signature_proof: RecoveryPolicySignatureProof,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

impl RecoveryPolicy {
    pub fn endpoint_projection(&self) -> Result<arkret_wire::EndpointRecoveryPolicyCore> {
        let policy = self;
        use arkret_wire::EndpointCustodyMode;
        let core = arkret_wire::EndpointRecoveryPolicyCore {
            policy_revision: policy.policy_revision,
            policy_digest: arkret_wire::Hash::new(arkret_canonical::canonical_sha256(policy)?)?,
            custody_mode: if policy.methods.iter().any(|method| {
                matches!(
                    method,
                    arkret_wire::RecoveryMethod::TrustedRecoveryService { .. }
                )
            }) {
                EndpointCustodyMode::EnterpriseCustodial
            } else {
                EndpointCustodyMode::SelfCustodial
            },
            methods: policy.methods.clone(),
            cooldown_ms: policy.cooldown_ms.unwrap_or_default(),
            not_before: policy.not_before.unwrap_or(policy.issued_at),
            expires_at: policy.expires_at,
        };
        core.validate_shape()?;
        Ok(core)
    }
    pub fn validate_shape(&self) -> Result<()> {
        if self.schema != SchemaId::RECOVERY_POLICY_V1 {
            return Err(WireError::Protocol(
                "recovery policy schema is invalid".to_owned(),
            ));
        }
        if self.cooldown_ms.is_some_and(|ms| ms >= 900_000) {
            return Err(WireError::Protocol(
                "recovery policy cooldown_ms must be below 900000".to_owned(),
            ));
        }
        if self.policy_revision == 0 {
            return Err(WireError::Protocol(
                "recovery policy policy_revision starts at 1".to_owned(),
            ));
        }
        if self.methods.len() > RECOVERY_POLICY_MAX_METHODS {
            return Err(WireError::Protocol(
                "recovery policy carries at most four method entries".to_owned(),
            ));
        }
        let mut seen: Vec<&'static str> = Vec::with_capacity(self.methods.len());
        for method in &self.methods {
            method.validate_shape()?;
            if seen.contains(&method.kind_str()) {
                return Err(WireError::Protocol(
                    "recovery policy carries each method kind at most once".to_owned(),
                ));
            }
            seen.push(method.kind_str());
        }
        Ok(())
    }

    /// An accepted policy whose `methods` is empty is explicit revocation of
    /// every recovery factor for this account.
    pub fn revokes_recovery(&self) -> bool {
        self.methods.is_empty()
    }
}

/// Build the formal RecoveryPolicy signature transcript.
///
/// The v1 transcript is
/// `UTF8("ak.identity.recovery_policy.signature.v1\n") || RFC8785_JCS(policy
/// without the top-level signature_proof member)`. Every present optional and `x_*`
/// top-level member remains covered; only `signature_proof` is excluded as one whole
/// top-level member.
pub fn recovery_policy_signature_transcript_bytes(policy: &RecoveryPolicy) -> Result<Vec<u8>> {
    policy.validate_shape()?;
    let mut value = serde_json::to_value(policy)?;
    let removed = value
        .as_object_mut()
        .ok_or_else(|| WireError::Protocol("recovery policy must be an object".to_owned()))?
        .remove("signature_proof");
    if removed.is_none() {
        return Err(WireError::Protocol(
            "recovery policy is missing signature_proof".to_owned(),
        ));
    }
    let canonical = arkret_canonical::canonical_json_bytes(&value)?;
    let domain = arkret_wire::RECOVERY_POLICY_SIGNATURE_TYPE.as_bytes();
    let mut transcript = Vec::with_capacity(domain.len() + 1 + canonical.len());
    transcript.extend_from_slice(domain);
    transcript.push(b'\n');
    transcript.extend(canonical);
    Ok(transcript)
}

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/$defs/recovery_policy_set_payload.

impl RecoveryPolicySetPayload {
    pub fn validate_shape(&self) -> Result<()> {
        self.value.validate_shape()?;
        if self.policy_id != self.value.policy_id {
            return Err(WireError::Protocol(
                "recovery policy set payload policy_id must equal value.policy_id".to_owned(),
            ));
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/$defs/recovery_policy_ref.

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/$defs/recovery_policy_summary.

impl RecoveryPolicySummary {
    pub fn validate_shape(&self) -> Result<()> {
        if let Some(reference) = &self.recovery_policy_ref
            && (reference.policy_id != self.policy_id
                || reference.policy_revision != self.policy_revision)
        {
            return Err(WireError::Protocol(
                "recovery policy summary ref must match policy_id and policy_revision".to_owned(),
            ));
        }
        if let Some(policy) = &self.policy {
            policy.validate_shape()?;
            if policy.policy_id != self.policy_id || policy.policy_revision != self.policy_revision
            {
                return Err(WireError::Protocol(
                    "disclosed recovery policy must match the summary identity".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/$defs/authority_stream_head.

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/$defs/recovery_policy_status_view.

impl RecoveryPolicyStatusView {
    pub fn validate_shape(&self) -> Result<()> {
        match (&self.active_policy, &self.recovery_policy_ref) {
            (None, Some(_)) => Err(WireError::Protocol(
                "recovery policy ref must be absent when no policy is active".to_owned(),
            )),
            (Some(summary), reference) => {
                summary.validate_shape()?;
                if let Some(reference) = reference
                    && (reference.policy_id != summary.policy_id
                        || reference.policy_revision != summary.policy_revision)
                {
                    return Err(WireError::Protocol(
                        "recovery policy ref must match the active policy".to_owned(),
                    ));
                }
                Ok(())
            }
            (None, None) => Ok(()),
        }
    }
}

#[cfg(test)]
pub(crate) mod fixtures;

#[cfg(test)]
mod tests;

include!("generated/recovery_policy_contracts.rs");
