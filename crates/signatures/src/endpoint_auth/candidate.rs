//! Out-of-band exchange of the candidate transcript before issuing an endpoint.
//! Neither message authorizes an endpoint. Only a fully verified path does.
use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, Base64UrlString, DeviceId, DomainSeparationId, EndpointCapabilityCert,
    EndpointSubject, Result,
};
use serde::{Deserialize, Serialize};

use super::{invalid, key_material, require_signature, transcript};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointCapabilityProposal {
    pub account_id: AccountId,
    pub device_generation: u64,
    pub delegation_depth: u64,
    pub issuer_device_id: DeviceId,
    pub endpoint_subject: EndpointSubject,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub not_before: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointCapabilityCandidateProof {
    pub candidate_digest: arkret_wire::Hash,
    pub proposal: EndpointCapabilityProposal,
    pub candidate_pop_signature: Base64UrlString,
}

impl EndpointCapabilityProposal {
    pub fn digest(&self) -> Result<arkret_wire::Hash> {
        Ok(arkret_wire::Hash::new(arkret_canonical::canonical_sha256(
            self,
        )?)?)
    }
    pub fn validate_exchange(&self, now: Timestamp, min_generation: u64) -> Result<()> {
        self.signing_input()?;
        if self.device_generation < min_generation
            || self.not_before > now + jiff::SignedDuration::from_secs(60)
            || now - self.not_before > jiff::SignedDuration::from_secs(900)
            || now >= self.expires_at
        {
            return Err(invalid("stale or future candidate or rejected generation"));
        }
        Ok(())
    }
    pub fn signing_input(&self) -> Result<Vec<u8>> {
        self.account_id.validate()?;
        self.endpoint_subject.validate_shape()?;
        let days = if matches!(
            self.endpoint_subject,
            EndpointSubject::EphemeralSession { .. }
        ) {
            1
        } else {
            90
        };
        if !(1..=2).contains(&self.delegation_depth)
            || !(1..=9_007_199_254_740_991).contains(&self.device_generation)
            || self.not_before >= self.expires_at
            || self.expires_at - self.not_before > jiff::SignedDuration::from_hours((days) * 24)
            || matches!(&self.endpoint_subject,EndpointSubject::HumanDevice{device_id,..} if device_id==&self.issuer_device_id)
        {
            return Err(invalid(
                "invalid endpoint candidate window, path or generation",
            ));
        }
        transcript(
            DomainSeparationId::ENDPOINT_AUTH_CAPABILITY_CANDIDATE_POP_V1,
            self,
            &[],
            false,
        )
    }
    pub fn with_candidate_pop(
        self,
        signature: Base64UrlString,
    ) -> Result<EndpointCapabilityCandidateProof> {
        let proof = EndpointCapabilityCandidateProof {
            candidate_digest: self.digest()?,
            proposal: self,
            candidate_pop_signature: signature,
        };
        proof.verify()?;
        Ok(proof)
    }
}

impl EndpointCapabilityCandidateProof {
    pub fn verify(&self) -> Result<()> {
        if self.candidate_digest != self.proposal.digest()? {
            return Err(invalid("endpoint candidate digest mismatch"));
        }
        require_signature(
            &self.proposal.signing_input()?,
            &self.candidate_pop_signature,
            &key_material(self.proposal.endpoint_subject.signing_key())?,
        )
    }
    /// Compare the complete frozen proposal before consulting the issuer key.
    pub fn issuer_signing_input(
        &self,
        frozen: &EndpointCapabilityProposal,
        now: Timestamp,
    ) -> Result<Vec<u8>> {
        frozen.validate_exchange(now, frozen.device_generation)?;
        if frozen != &self.proposal || now < frozen.not_before || now >= frozen.expires_at {
            return Err(invalid("endpoint proposal changed or expired"));
        }
        self.verify()?;
        #[derive(Serialize)]
        struct CounterSignature<'a> {
            #[serde(flatten)]
            proposal: &'a EndpointCapabilityProposal,
            candidate_pop_signature: &'a Base64UrlString,
        }
        transcript(
            DomainSeparationId::ENDPOINT_AUTH_ENDPOINT_CAPABILITY_CERT_V1,
            &CounterSignature {
                proposal: frozen,
                candidate_pop_signature: &self.candidate_pop_signature,
            },
            &[],
            false,
        )
    }
    pub fn finish(
        self,
        frozen: &EndpointCapabilityProposal,
        now: Timestamp,
        issuer_key: &Base64UrlString,
        issuer_signature: Base64UrlString,
    ) -> Result<EndpointCapabilityCert> {
        require_signature(
            &self.issuer_signing_input(frozen, now)?,
            &issuer_signature,
            &key_material(issuer_key)?,
        )?;
        let EndpointCapabilityProposal {
            account_id,
            device_generation,
            delegation_depth,
            issuer_device_id,
            endpoint_subject,
            not_before,
            expires_at,
        } = self.proposal;
        let cert = EndpointCapabilityCert {
            account_id,
            device_generation,
            delegation_depth,
            issuer_device_id,
            endpoint_subject,
            not_before,
            expires_at,
            candidate_pop_signature: self.candidate_pop_signature,
            issuer_signature,
        };
        cert.validate_shape()?;
        Ok(cert)
    }
}

impl From<EndpointCapabilityProposal> for arkret_wire::EndpointCapabilityProposal {
    fn from(input: EndpointCapabilityProposal) -> Self {
        Self {
            account_id: input.account_id,
            device_generation: input.device_generation,
            delegation_depth: input.delegation_depth,
            issuer_device_id: input.issuer_device_id,
            endpoint_subject: input.endpoint_subject,
            not_before: input.not_before,
            expires_at: input.expires_at,
        }
    }
}

impl From<arkret_wire::EndpointCapabilityProposal> for EndpointCapabilityProposal {
    fn from(input: arkret_wire::EndpointCapabilityProposal) -> Self {
        Self {
            account_id: input.account_id,
            device_generation: input.device_generation,
            delegation_depth: input.delegation_depth,
            issuer_device_id: input.issuer_device_id,
            endpoint_subject: input.endpoint_subject,
            not_before: input.not_before,
            expires_at: input.expires_at,
        }
    }
}

#[cfg(feature = "collaboration")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointAgentCandidate {
    pub candidate: EndpointCapabilityProposal,
    pub agent_key_scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope,
}
#[cfg(feature = "collaboration")]
impl EndpointAgentCandidate {
    pub fn validate_exchange(&self, now: Timestamp, min_generation: u64) -> Result<()> {
        self.candidate.validate_exchange(now, min_generation)?;
        let EndpointSubject::OwnedAgentRuntime {
            agent_key_scope_digest,
            key_id,
            verification_method,
            ..
        } = &self.candidate.endpoint_subject
        else {
            return Err(invalid("candidate is not an Agent endpoint"));
        };
        if agent_key_scope_digest.as_str()
            != arkret_canonical::canonical_sha256(&self.agent_key_scope)?
            || verification_method
                .as_str()
                .split_once('#')
                .map(|(_, fragment)| fragment)
                != Some(key_id.as_str())
        {
            return Err(invalid("Agent candidate scope digest or method mismatch"));
        }
        Ok(())
    }
}
