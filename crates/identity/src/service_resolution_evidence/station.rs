use std::sync::Arc;

use arkret_models_identity::ResolutionCommitment;
use arkret_signatures::PublicKeyMaterial;
use arkret_wire::{DetachedSignatureContext, ProtocolTimeToleranceScenario, StreamCommit};

use super::*;

/// Immutable, independently verified Station history. Clones share the
/// carrier and its version index. Persist only the carrier and reverify on load.
#[derive(Clone, Debug)]
pub struct VerifiedStationHistory {
    resolution: Arc<AuthenticatedServiceResolution>,
    times: Arc<[Timestamp]>,
}

impl VerifiedStationHistory {
    pub fn verify(
        resolution: AuthenticatedServiceResolution,
        station: &DidCoreId,
        now: Timestamp,
    ) -> Result<Self> {
        if resolution.service_kind != "station" {
            return Err(IdentityError::Protocol(
                "expected a Station resolution".into(),
            ));
        }
        let log = verified_service_history(&resolution, station, now)?
            .ok_or_else(|| IdentityError::Protocol("missing Station WebVH history".into()))?;
        resolution.projection()?;
        let times: Vec<_> = log
            .entries
            .iter()
            .map(|entry| entry.version_created_at)
            .collect();
        if !times.is_sorted_by(|a, b| a < b)
            || times.last().is_none_or(|head| {
                !ProtocolTimeToleranceScenario::MethodHistoryHead.accepts_at(*head, now)
            })
        {
            return Err(IdentityError::Protocol(
                "invalid Station history timeline".into(),
            ));
        }
        Ok(Self {
            resolution: Arc::new(resolution),
            times: times.into(),
        })
    }

    pub fn resolution(&self) -> &AuthenticatedServiceResolution {
        &self.resolution
    }

    pub fn commitment(&self) -> ResolutionCommitment {
        let head = self.resolution.method_history_evidence.boundary();
        ResolutionCommitment {
            did: self.resolution.normalized_did_document.id.clone(),
            version_id: head.to_version_id.clone(),
            method_history_head: head.to_method_history_head.clone(),
        }
    }

    fn entries(&self) -> &[Value] {
        let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
            &self.resolution.method_history_evidence
        else {
            unreachable!("verified Station history always uses WebVH")
        };
        log_entries
    }

    /// Require exact inclusion of the advertised or previously accepted native
    /// head, even when the incoming history is longer or the DID has relocated.
    pub fn require_commitment(&self, floor: &ResolutionCommitment) -> Result<()> {
        require_webvh_head(
            self.entries(),
            &floor.did,
            &floor.version_id,
            &floor.method_history_head,
        )
    }

    fn version_at(&self, at: Timestamp) -> Result<usize> {
        match self.times.partition_point(|time| *time <= at) {
            0 if ProtocolTimeToleranceScenario::ServiceDidGenesis.accepts_at(self.times[0], at) => {
                Ok(0)
            }
            0 => Err(IdentityError::Protocol(
                "commit precedes Station inception".into(),
            )),
            count => Ok(count - 1),
        }
    }

    /// Authenticate the original signature at both cuts. The caller binds
    /// the event, governance tenure, receipt position and continuity separately.
    pub fn verify_stream_commit(&self, commit: &StreamCommit) -> Result<()> {
        commit.validate_content_address()?;
        let method = &commit.signature.verification_method;
        let (controller, _) = method
            .as_str()
            .split_once('#')
            .ok_or_else(|| IdentityError::Protocol("missing Station method fragment".into()))?;
        let did = Did::new(controller)?;
        if project_did_to_core_id(&did)? != self.resolution.service_id {
            return Err(IdentityError::Protocol("wrong Station signer".into()));
        }
        let signed = self.version_at(commit.signature.created_at)?;
        let committed = self.version_at(commit.committed_at)?;
        let unsigned = arkret_canonical::canonical::unsigned_value(commit, &["signature"])?;
        for index in std::iter::once(signed).chain((committed != signed).then_some(committed)) {
            let document: W3cDidDocument =
                serde_json::from_value(self.entries()[index]["state"].clone())?;
            crate::validate_verification_method_relationship(
                &document,
                method,
                &did,
                crate::DidVerificationRelationship::AssertionMethod,
            )
            .map_err(|error| IdentityError::Protocol(error.to_string()))?;
            let key = crate::jws::resolve_ed25519_pubkey_from_document(&document, method.as_str())
                .map_err(|error| IdentityError::Protocol(error.to_string()))?;
            arkret_signatures::detached_object::verify_detached_object_signature(
                &commit.signature,
                &unsigned,
                DetachedSignatureContext::StreamCommit,
                &PublicKeyMaterial::Ed25519Raw {
                    bytes: key.to_bytes().to_vec(),
                },
            )?;
        }
        Ok(())
    }
}
