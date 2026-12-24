//! PCR recovery policy: the single signed source of recovery acceptance.
//!
//! An accepted policy is bound through signed control Events to one exact
//! [`AccountId`] and its local PCR lineage. Receivers reject `ak.device.reanchor`
//! and `pcr_recovery` device authorization whose proof family or optional
//! DID-root factor the currently accepted policy does not allow.

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, Base64UrlString, DidUrl, Hash, PolicyId, Result, SchemaId, StreamCommitId,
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
    /// Locate the generation that introduced this policy. Generation changes
    /// must carry the existing policy forward unchanged, without a new signature.
    pub fn publishing_generation<'a>(
        &self,
        bundle: &'a arkret_wire::EndpointAuthBundle,
    ) -> Result<&'a arkret_wire::EndpointGenerationEntry> {
        let invalid = || WireError::Protocol("policy is not the accepted chain tip".into());
        bundle.validate_shape()?;
        let core = self.endpoint_projection()?;
        let last = bundle.generation_entries.last().ok_or_else(invalid)?;
        if bundle.account_id != self.account_id
            || !bundle.capability_certificates.is_empty()
            || last
                .policy_updates
                .last()
                .map_or(&last.certificate.initial_recovery_policy, |u| &u.policy)
                != &core
        {
            return Err(invalid());
        }
        if self.policy_revision == 1 {
            return bundle
                .generation_entries
                .first()
                .filter(|entry| entry.certificate.initial_recovery_policy == core)
                .ok_or_else(invalid);
        }
        bundle
            .generation_entries
            .iter()
            .find(|g| g.policy_updates.iter().any(|u| u.policy == core))
            .ok_or_else(invalid)
    }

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
        let policy = &self.policy;
        policy.validate_shape()?;
        if self.policy_id != policy.policy_id
            || self.account_id != policy.account_id
            || self.policy_revision != policy.policy_revision
            || self.trust_domain != policy.trust_domain
            || self.supersedes_id != policy.supersedes_id
            || self.issued_at != policy.issued_at
            || self.expires_at != policy.expires_at
            || self.methods != policy.methods
        {
            return Err(WireError::Protocol(
                "recovery policy summary differs from its signed original".to_owned(),
            ));
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/$defs/recovery_policy_status_view.

mod publication;

impl RecoveryPolicyStatusView {
    /// Check against independently resolved PCR authority before trusting this view.
    pub fn validate_for_pcr(
        &self,
        account: &AccountId,
        realm: &arkret_wire::RealmId,
    ) -> Result<()> {
        self.validate_shape()?;
        if self.account_id.as_ref().is_some_and(|a| a != account)
            || self.authority_stream_head.as_ref().is_some_and(|h| {
                h.stream_ref
                    != (arkret_wire::StreamRef::Realm {
                        realm_id: realm.clone(),
                    })
            })
        {
            return Err(WireError::Protocol(
                "recovery checkpoint belongs to another Account or PCR".into(),
            ));
        }
        Ok(())
    }

    /// Refuse rollback, same-position forks and cross-stream substitution.
    pub fn check_successor(&self, next: &arkret_wire::CommitStreamHead) -> Result<()> {
        self.validate_shape()?;
        let head = self
            .authority_stream_head
            .as_ref()
            .ok_or_else(|| WireError::Protocol("missing recovery checkpoint".into()))?;
        if next.stream_ref != head.stream_ref
            || next.stream_position < head.stream_position
            || (next.stream_position == head.stream_position && next.commit_id != head.commit_id)
        {
            return Err(WireError::Protocol(
                "recovery PCR checkpoint conflict".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_shape(&self) -> Result<()> {
        let invalid =
            || WireError::Protocol("inconsistent recovery policy discovery snapshot".to_owned());
        let Some(summary) = &self.active_policy else {
            if self.recovery_policy_ref.is_some()
                || self.evaluated_at.is_some()
                || self.authority_stream_head.is_some()
                || self.current_device_generation.is_some()
                || self.current_endpoint_auth_bundle.is_some()
                || self.policy_signer_capability_path.is_some()
                || self.publication_authority_context.is_some()
                || self.publication_authority_context_digest.is_some()
            {
                return Err(invalid());
            }
            return Ok(());
        };
        summary.validate_shape()?;
        let bundle = self
            .current_endpoint_auth_bundle
            .as_ref()
            .ok_or_else(invalid)?;
        let path = self
            .policy_signer_capability_path
            .as_deref()
            .ok_or_else(invalid)?;
        let policy = &summary.policy;
        let publishing = policy.publishing_generation(bundle)?;
        let anchor = &publishing.certificate;
        anchor.validate_path(path)?;
        let (_, signer) = policy
            .signature_proof
            .verification_method
            .as_str()
            .split_once('#')
            .ok_or_else(invalid)?;
        let leaf = path.last().map(|cert| &cert.endpoint_subject);
        let signer_matches = match leaf {
            Some(arkret_wire::EndpointSubject::HumanDevice { device_id, .. }) => {
                device_id.as_str() == signer
            }
            None => signer == anchor.anchor_device_id.as_str(),
            _ => false,
        };
        if !signer_matches
            || (policy.revokes_recovery() && self.publication_authority_context.is_some())
            || bundle.account_id != summary.account_id
            || bundle
                .generation_entries
                .last()
                .map(|g| g.certificate.device_generation)
                != self.current_device_generation
            || path.iter().any(|cert| {
                !matches!(
                    cert.endpoint_subject,
                    arkret_wire::EndpointSubject::HumanDevice { .. }
                ) || policy.issued_at < cert.not_before
                    || policy.issued_at >= cert.expires_at
                    || summary.accepted_at.is_some_and(|cut| {
                        !arkret_wire::ProtocolTimeToleranceScenario::EndpointCert.accepts_window(
                            cert.not_before,
                            cert.expires_at,
                            cut,
                        )
                    })
            })
        {
            return Err(invalid());
        }
        if self.account_id.as_ref() != Some(&summary.account_id)
            || self.recovery_policy_ref.as_ref().is_none_or(|reference| {
                reference.policy_id != summary.policy_id
                    || reference.policy_revision != summary.policy_revision
            })
            || self.evaluated_at.is_none()
            || !matches!(
                self.authority_stream_head.as_ref().map(|h| &h.stream_ref),
                Some(arkret_wire::StreamRef::Realm { .. })
            )
            || !self
                .current_device_generation
                .is_some_and(|n| (1..=9_007_199_254_740_991).contains(&n))
        {
            return Err(invalid());
        }
        match (
            &self.publication_authority_context,
            &self.publication_authority_context_digest,
        ) {
            (Some(context), Some(digest))
                if context.checked_recovery_digest(&summary.acceptance_basis_ref)? == *digest
                    && self
                        .authority_stream_head
                        .as_ref()
                        .and_then(|h| h.stream_ref.realm_id())
                        == Some(context.scope_ref.require_realm_id()?) =>
            {
                Ok(())
            }
            (None, None) => Ok(()),
            _ => Err(invalid()),
        }
    }
}

#[cfg(test)]
pub(crate) mod fixtures;

#[cfg(test)]
mod tests;

include!("generated/recovery_policy_contracts.rs");
