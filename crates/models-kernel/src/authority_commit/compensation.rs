//! Original executor evidence committed by the governor for a compensated membership.
use arkret_wire::{Base64UrlString, CommittedEventFullView};

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompensationStationSigner {
    pub event_id: EventId,
    pub actor: ActorId,
    pub verification_method: DidUrl,
    pub public_key_base64url: Base64UrlString,
    #[serde(with = "arkret_wire::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CompensationExecutorSignerFact {
    AccountDevice(AccountDeviceHistoricalSignerFact),
    Station(CompensationStationSigner),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationSignerFact {
    pub compensation_basis_digest: Hash,
    pub executor_signer_fact: CompensationExecutorSignerFact,
}

pub fn uses_compensation_delegation(event: &Event) -> bool {
    event.authorization_ref.as_ref().is_some_and(|reference| {
        // A committed timeout must resolve the original executor and the
        // signed compensation basis. Never fall back to an ordinary signer.
        reference.as_str() == arkret_wire::MLS_JOIN_TIMEOUT_COMPENSATION_AUTHORITY_REF
            || MembershipCompensationDelegationRef::new(reference.as_str()).is_ok()
    })
}

impl MembershipCompensationSignerFact {
    pub fn event_id(&self) -> &EventId {
        match &self.executor_signer_fact {
            CompensationExecutorSignerFact::AccountDevice(f) => &f.event_id,
            CompensationExecutorSignerFact::Station(f) => &f.event_id,
        }
    }

    pub fn digest(&self) -> Result<Hash> {
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }

    pub fn validate_event_binding(
        &self,
        event: &Event,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        if !uses_compensation_delegation(event)
            || event.executed_by.is_none()
            || event.kind != EventKind::MemberState
            || event.payload.get("membership").and_then(|m| m.as_str()) != Some("leave")
        {
            return Err(WireError::Protocol(
                "compensation fact requires a delegated membership reduction".into(),
            ));
        }
        match &self.executor_signer_fact {
            CompensationExecutorSignerFact::AccountDevice(f) => {
                f.validate_event_binding(event, suite)
            }
            CompensationExecutorSignerFact::Station(f) => {
                event.verify_producer_proof_self_consistency(suite)?;
                if f.event_id != event.event_id
                    || !matches!(f.actor, ActorId::Service { .. })
                    || event.executed_by.as_ref() != Some(&f.actor)
                    || event
                        .producer_proof
                        .as_ref()
                        .is_none_or(|p| p.verification_method != f.verification_method)
                    || arkret_canonical::base64url_decode(f.public_key_base64url.as_str())?.len()
                        != 32
                {
                    return Err(WireError::Protocol(
                        "compensation differs from its original Station executor".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn validate_commit_binding(
        &self,
        full: &CommittedEventFullView,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        full.validate_shape()?;
        full.commit.validate_content_address()?;
        self.validate_event_binding(&full.event, suite)?;
        if matches!(&self.executor_signer_fact, CompensationExecutorSignerFact::Station(f)
            if f.accepted_at != full.commit.committed_at)
            || full.commit.producer_signer_fact_digest.as_ref() != Some(&self.digest()?)
        {
            return Err(WireError::Protocol(
                "original governance Commit differs from its compensation fact".into(),
            ));
        }
        Ok(())
    }
}

/// Governor-private opening of the signed compensation commitment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationOpening {
    pub nonce: Base64UrlString,
    #[serde(rename = "join_commit_id")]
    pub join_commit_ref: StreamCommitId,
    pub member_event: Event,
    pub mls_join_admission_receipt: arkret_wire::MlsJoinAdmissionReceipt,
    pub compensation_submission: MembershipCompensationUnitSubmission,
}

impl MembershipCompensationOpening {
    /// Bind the admitted originals before calculating the commitment. Authorization
    /// of each signature and the exclusive membership cut are verified separately.
    pub fn basis_digest(&self) -> Result<Hash> {
        let nonce = arkret_canonical::base64url_decode(self.nonce.as_str())?;
        if nonce.len() != 32 || arkret_canonical::base64url_encode(&nonce) != self.nonce.as_str() {
            return Err(WireError::Protocol(
                "invalid compensation commitment nonce".into(),
            ));
        }
        let unit = &self.compensation_submission;
        unit.validate()?;
        let evidence = &unit.membership_compensation_evidence;
        let delegation = &evidence.delegation;
        let core = &delegation.core;
        let cert = &evidence.terminal_certificate;
        let reduction = &unit.event_submission.event;
        let reservation = &self.mls_join_admission_receipt.reservation;
        let mut admission = EventAdmissionSubmission::new(self.member_event.clone());
        admission.mls_join_admission_receipt =
            Some(Box::new(self.mls_join_admission_receipt.clone()));
        if core.reservation_digest.is_some() {
            admission.membership_compensation_delegation = Some(Box::new(delegation.clone()));
        }
        admission.validate()?;
        if cert
            .join_commit_ref
            .as_ref()
            .or(core.join_commit_ref.as_ref())
            != Some(&self.join_commit_ref)
            || core.join_event_ref != self.member_event.event_id
            || Some(&core.resource_realm_id) != self.member_event.scope_ref.as_realm_scope()
            || core.subject_id != reservation.target.actor_id
            || core.admission_id.to_string() != reservation.admission_id
            || reduction.actor_id != self.member_event.actor_id
            || reduction.scope_ref != self.member_event.scope_ref
            || reduction.executed_by.as_ref() != Some(&core.executor_id)
            || reduction
                .producer_proof
                .as_ref()
                .is_none_or(|proof| proof.verification_method != core.verification_method)
            || reduction.authorization_ref.as_ref().map(|id| id.as_str())
                != Some(delegation.delegation_id.as_str())
            || reduction.kind != EventKind::MemberState
            || reduction.payload.get("membership").and_then(|m| m.as_str()) != Some("leave")
            || reduction.payload.get("member_actor_id")
                != Some(&serde_json::to_value(&core.subject_id)?)
            || cert.issuer_id != reservation.issuer_station_id
            || cert.proof.created_at != cert.certified_at
            || cert.certified_at < reservation.expires_at
        {
            return Err(WireError::Protocol(
                "compensation differs from its original admission or terminal evidence".into(),
            ));
        }
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }
}

impl MembershipCompensationTerminalCertificate {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut certificate = serde_json::to_value(self)?;
        certificate
            .as_object_mut()
            .expect("certificate serializes as an object")
            .remove("proof");
        let proof = serde_json::to_value(&self.proof)?;
        Ok(arkret_canonical::canonical_json_bytes(
            &serde_json::json!({
                "certificate": certificate,
                "verification_method": self.proof.verification_method,
                "created_at": proof["created_at"],
            }),
        )?)
    }
}
