//! Original owning-Station recovery proof; never a current routing source.

use arkret_canonical::Timestamp;
use arkret_models_crypto::{
    ContentBackupSourceAttestation, ContentEndpoint, ContentRecoveryBinding,
    ContentRecoverySourceAttestation,
};
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_wire::{Event, EventKind, Hash, Result, WireError};
use serde::{Deserialize, Serialize};

use crate::authority_commit::HistoricalProducerSignerFact;

include!("generated/content_history_contracts.rs");

impl arkret_wire::MlsCommitHttpSource for ContentRecoverySource {
    const CLIENT_SUBMISSION: bool = false;
}

impl ContentRecoveryScopeCleanupSource {
    /// Shape and owning-Station binding only. Native method history, accepted
    /// episode, current reader and inventory completeness are not inferred.
    pub fn validate_shape(&self) -> Result<()> {
        self.attestation.validate()?;
        let account = self
            .attestation
            .replacement
            .actor_id
            .as_account_id()
            .ok_or_else(|| {
                WireError::Protocol("cleanup source requires an Account subject".into())
            })?;
        if self.origin_resolution.service_id != account.station_id
            || self.origin_resolution.service_kind != "station"
        {
            return Err(WireError::Protocol(
                "cleanup source differs from its owning Station".into(),
            ));
        }
        Ok(())
    }
}

impl ContentBackupSource {
    /// Byte binding after independent original producer and typed-slot projection.
    /// This does not verify the Service method history, signature or storage.
    pub fn validate_submission_binding(
        &self,
        event: &Event,
        actual_producer: &ContentEndpoint,
        destination: &arkret_wire::DidCoreId,
        registered_protections_digest: &Hash,
        resolutions: &[AuthenticatedServiceResolution],
    ) -> Result<()> {
        let source = &self.attestation;
        source.validate()?;
        let account = actual_producer.actor_id.as_account_id().ok_or_else(|| {
            WireError::Protocol("backup source requires an actual Account producer".to_owned())
        })?;
        let origin_resolution = resolutions
            .get(self.service_resolution_index as usize)
            .ok_or_else(|| WireError::Protocol("unknown backup service resolution".into()))?;
        if origin_resolution.service_id != account.station_id
            || origin_resolution.service_kind != "station"
        {
            return Err(WireError::Protocol(
                "backup source is not the actual owning Station".to_owned(),
            ));
        }
        source.validate_original_binding(
            event,
            actual_producer,
            destination,
            registered_protections_digest,
        )
    }
}

/// Candidate integrity only. Native admission independently enforces complete
/// registered-slot coverage, issuer qualification, signature and destination.
pub fn validate_backup_source_candidates(
    events: &[&Event],
    sources: Option<&[ContentBackupSource]>,
    resolutions: &[AuthenticatedServiceResolution],
) -> Result<()> {
    let sources = sources.unwrap_or_default();
    let mut required = Vec::new();
    for event in events {
        if !crate::content_slots::registered_content_slots(event)?.is_empty()
            && event.account_device_producer()?.is_some()
        {
            required.push(*event);
        }
    }
    if sources.len() != required.len() || sources.len() > 2 {
        return Err(WireError::Protocol(
            "expected one custody source per encrypted Human Device original".into(),
        ));
    }
    for (source, event) in sources.iter().zip(required) {
        source.attestation.validate()?;
        if source.attestation.event_ref != event.event_id {
            return Err(WireError::Protocol(
                "backup sources differ from original submission order".into(),
            ));
        }
        let declared = &source.attestation;
        let account = declared
            .producer
            .actor_id
            .as_account_id()
            .expect("validated Account producer");
        let origin_resolution = resolutions
            .get(source.service_resolution_index as usize)
            .ok_or_else(|| WireError::Protocol("unknown backup service resolution".into()))?;
        if !declared.matches_producer_proof(event)?
            || declared.effective_scope != event.scope_ref
            || &declared.producer.actor_id != event.executed_by.as_ref().unwrap_or(&event.actor_id)
            || origin_resolution.service_id != account.station_id
            || origin_resolution.service_kind != "station"
        {
            return Err(WireError::Protocol(
                "backup-source candidate differs from original bytes".to_owned(),
            ));
        }
    }
    Ok(())
}

/// The original client carrier rejects source; only the owning Station emits this peer form.
pub type PeerMlsCommitSubmission = arkret_wire::MlsCommitSubmission<ContentRecoverySource>;

#[derive(Serialize)]
struct UnsignedRecoverySourceAttestation<'a> {
    #[serde(rename = "event_id")]
    event_ref: &'a arkret_wire::EventId,
    replacement: &'a ContentEndpoint,
    effective_scope: &'a arkret_wire::ScopeRef,
    #[serde(rename = "base_group_state_event_id")]
    base_group_state_ref: &'a arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    previous_epoch: u64,
    inventory_digest: &'a Hash,
    verification_method: &'a arkret_wire::DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    attested_at: &'a Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    expires_at: &'a Timestamp,
}

impl ContentRecoverySource {
    pub fn signing_payload_bytes(&self) -> Result<Vec<u8>> {
        let ContentRecoverySourceAttestation {
            event_ref,
            replacement,
            effective_scope,
            base_group_state_ref,
            previous_epoch,
            inventory_digest,
            verification_method,
            attested_at,
            expires_at,
            signature: _,
        } = &self.attestation;
        let value = UnsignedRecoverySourceAttestation {
            event_ref,
            replacement,
            effective_scope,
            base_group_state_ref,
            previous_epoch: *previous_epoch,
            inventory_digest,
            verification_method,
            attested_at,
            expires_at,
        };
        let mut bytes = b"ak.mls.recovery_source.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&value)?);
        Ok(bytes)
    }

    /// Byte binding at forwarding time. Native authority, original service
    /// signature and the accepting clock remain separate mandatory checks.
    pub fn validate_submission_binding(&self, event: &Event) -> Result<()> {
        let source = &self.attestation;
        let account = event.actual_signer().as_account_id().ok_or_else(|| {
            WireError::Protocol(
                "recovery source requires the original actual Account signer".to_owned(),
            )
        })?;
        let binding: ContentRecoveryBinding = serde_json::from_value(
            event
                .payload
                .get("recovery_binding")
                .cloned()
                .ok_or_else(|| WireError::Protocol("missing recovery binding".to_owned()))?,
        )?;
        binding.validate()?;
        if event.kind != EventKind::MlsCommit
            || self.origin_resolution.service_id != account.station_id
            || self.origin_resolution.service_kind != "station"
            || source.event_ref != event.event_id
            || source.replacement != binding.replacement
            || &source.replacement.actor_id != event.actual_signer()
            || source.effective_scope != event.scope_ref
            || source.base_group_state_ref != binding.base_group_state_ref
            || event.payload.get("base_group_state_event_id")
                != Some(&serde_json::to_value(&source.base_group_state_ref)?)
            || event
                .payload
                .get("previous_epoch")
                .and_then(serde_json::Value::as_str)
                != Some(source.previous_epoch.to_string().as_str())
            || source.previous_epoch != binding.expected_epoch
            || source.inventory_digest != binding.inventory_digest
            || source.expires_at - source.attested_at > jiff::SignedDuration::from_secs(300)
            || source.expires_at <= source.attested_at
            || event.producer_proof.is_none()
        {
            return Err(WireError::Protocol(
                "recovery source differs from exact original submission binding".to_owned(),
            ));
        }
        Ok(())
    }

    /// Original-time byte binding; native historical authority and signature are independent.
    pub fn validate_original_binding(
        &self,
        event: &Event,
        committed_at: Timestamp,
        fact: &HistoricalProducerSignerFact,
    ) -> Result<()> {
        self.validate_submission_binding(event)?;
        let source = &self.attestation;
        if !arkret_wire::ProtocolTimeToleranceScenario::ContentRecoveryCommit.accepts_window(
            source.attested_at,
            source.expires_at,
            committed_at,
        ) {
            return Err(WireError::Protocol(
                "recovery source was not fresh at original acceptance".into(),
            ));
        }
        let (actor, authorization, valid_origin_time) = match fact {
            HistoricalProducerSignerFact::AccountDevice(f) => {
                f.validate_event_binding(event, event.event_id.digest_suite_code().digest_suite())?;
                if source.replacement.endpoint
                    != (arkret_wire::EndpointId::Device {
                        device_id: f.device_id.clone(),
                    })
                {
                    return Err(WireError::Protocol(
                        "recovery source Device mismatch".to_owned(),
                    ));
                }
                (
                    &f.actor,
                    &f.key.authorization_ref.event_id,
                    arkret_wire::ProtocolTimeToleranceScenario::ContentFact
                        .accepts_at(f.accepted_at, source.attested_at),
                )
            }
            HistoricalProducerSignerFact::AgentRuntime(f) => {
                f.validate_event_binding(event, event.event_id.digest_suite_code().digest_suite())?;
                if source.replacement.endpoint
                    != (arkret_wire::EndpointId::AgentRuntime {
                        verification_method: f.verification_method.clone(),
                    })
                    || f.public_key_base64url != source.replacement.signature_key_base64url
                {
                    return Err(WireError::Protocol(
                        "Agent recovery source differs from its original runtime endpoint or signing key".to_owned(),
                    ));
                }
                (
                    &f.actor_id,
                    &f.authorization_event_ref,
                    f.accepted_at == committed_at,
                )
            }
            _ => {
                return Err(WireError::Protocol(
                    "unsupported recovery source producer".to_owned(),
                ));
            }
        };
        // Each fact's original validate_event_binding above binds the actual
        // Event producer method. H's source method is an independent service
        // signer; the accepted RFC path binds the replacement leaf key.
        if actor != &source.replacement.actor_id
            || authorization != &source.replacement.authorization_event_ref
            || !valid_origin_time
            || fact.event_id() != &event.event_id
        {
            return Err(WireError::Protocol(
                "original signer fact differs from origin endpoint proof".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn original_fact_digest(fact: &HistoricalProducerSignerFact) -> Result<Hash> {
        fact.digest()
    }
}
