use arkret_models_identity::{
    AgentProducerEvidence, AuthenticatedServiceResolution, ForwardAccountDeviceSignerEvidence,
};
use arkret_models_kernel::authority_commit::*;
use arkret_wire::{Result, StreamRef, WireError};
use serde::{Deserialize, Serialize};

use crate::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence;

/// Only the covered Event ID can differ within one founding Device cut.
pub fn same_founding_device_authority(
    first: &AccountDeviceHistoricalSignerFact,
    other: &AccountDeviceHistoricalSignerFact,
) -> bool {
    first.actor == other.actor
        && first.device_id == other.device_id
        && first.verification_method == other.verification_method
        && first.endpoint_bundle_id == other.endpoint_bundle_id
        && first.key == other.key
        && first.accepted_at == other.accepted_at
}

/// One authorization version covers the four ordered founding originals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FoundingUnitDeviceAuthorization {
    pub event_ids: [arkret_wire::EventId; 4],
    pub verification_method: arkret_wire::DidUrl,
    pub destination_service_id: arkret_wire::DidCoreId,
    pub forward_body_digest: arkret_wire::Hash,
    pub authorization_ref: arkret_wire::CommittedEventRef,
    pub revision: arkret_wire::CurrentRevision,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub accepted_at: arkret_canonical::Timestamp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FoundingUnitDeviceEvidence {
    pub endpoint_liveness_attestation: arkret_models_crypto::EndpointLivenessAttestation,
    pub service_resolution_index: u32,
    pub founding_unit_device_authorization: FoundingUnitDeviceAuthorization,
}

impl FoundingUnitDeviceEvidence {
    /// Extend the checked first producer's authorization to the frozen unit.
    /// All slots must subsequently pass the common method and bundle checks.
    pub fn from_origin(
        source: ForwardAccountDeviceSignerEvidence,
        unit: &DirectConversationFoundingUnitSubmission,
    ) -> Result<Self> {
        let auth = source.event_authorization;
        let event_ids = unit
            .events
            .each_ref()
            .map(|item| item.event.event_id.clone());
        if auth.event_id != event_ids[0] || source.service_resolution_index != 0 {
            return Err(WireError::Protocol(
                "invalid founding authorization origin".into(),
            ));
        }
        Ok(Self {
            endpoint_liveness_attestation: source.endpoint_liveness_attestation,
            service_resolution_index: 0,
            founding_unit_device_authorization: FoundingUnitDeviceAuthorization {
                event_ids,
                verification_method: auth.verification_method,
                destination_service_id: auth.destination_service_id,
                forward_body_digest: auth.forward_body_digest,
                authorization_ref: auth.authorization_ref,
                revision: auth.revision,
                governance_generation: auth.governance_generation,
                accepted_at: auth.accepted_at,
            },
        })
    }

    /// Project a checked slot for the ordinary per-Event verification path.
    /// The wire request and retry identity always carry the complete unit.
    pub fn for_slot(
        &self,
        slot: usize,
        id: &arkret_wire::EventId,
    ) -> Result<ForwardAccountDeviceSignerEvidence> {
        let auth = &self.founding_unit_device_authorization;
        if self.service_resolution_index != 0
            || self
                .endpoint_liveness_attestation
                .owner_transfer_acceptance_intent_digest
                .is_some()
            || auth.event_ids.get(slot) != Some(id)
            || auth
                .event_ids
                .iter()
                .enumerate()
                .any(|(i, event)| auth.event_ids[..i].contains(event))
        {
            return Err(WireError::Protocol(
                "invalid founding Device slot or attestation".into(),
            ));
        }
        Ok(ForwardAccountDeviceSignerEvidence {
            endpoint_liveness_attestation: self.endpoint_liveness_attestation.clone(),
            service_resolution_index: 0,
            event_authorization: arkret_models_identity::AccountDeviceEventAuthorization {
                event_id: id.clone(),
                verification_method: auth.verification_method.clone(),
                destination_service_id: auth.destination_service_id.clone(),
                forward_body_digest: auth.forward_body_digest.clone(),
                authorization_ref: auth.authorization_ref.clone(),
                revision: auth.revision.clone(),
                governance_generation: auth.governance_generation,
                accepted_at: auth.accepted_at,
            },
        })
    }
}

/// Cross-station forwarding of the four original Direct Conversation Events.
/// Idempotency belongs to the transport and is absent from the founding unit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectConversationFoundingForward<U = DirectConversationFoundingUnitSubmission> {
    pub unit: U,
    pub founding_authority_evidence: DirectConversationFoundingAuthorityEvidence,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_device_evidence: Option<FoundingUnitDeviceEvidence>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_agent_evidence: Option<AgentProducerEvidence>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAuthorityForwardDirectConversationRequestBody<
    U = DirectConversationFoundingUnitSubmission,
> {
    #[serde(rename = "submission_kind")]
    pub branch: AuthorityForwardBranch,
    /// Authenticated lineage origin for session-based forwarding. Absence
    /// alone does not establish a sessionless authentication branch.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub session_anchor_at: Option<arkret_canonical::Timestamp>,
    pub direct_conversation_founding_forward: DirectConversationFoundingForward<U>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_direct_resolutions"
    )]
    pub service_resolutions: Vec<AuthenticatedServiceResolution>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}

pub type PeerAuthorityForwardDirectConversationHttpBody =
    PeerAuthorityForwardDirectConversationRequestBody<DirectConversationFoundingHttpBody>;

fn deserialize_direct_resolutions<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Vec<AuthenticatedServiceResolution>, D::Error> {
    let rows = Vec::deserialize(de)?;
    if rows.len() != 1 {
        return Err(serde::de::Error::custom(
            "direct founding requires exactly one service resolution when present",
        ));
    }
    Ok(rows)
}

/// Freeze the request before binding the ordered founding authorization.
/// Neither the transport key nor a placeholder signature participates.
pub fn direct_founding_device_forward_body_digest(
    unit: &DirectConversationFoundingHttpBody,
    founding_authority_evidence: &DirectConversationFoundingAuthorityEvidence,
    service_resolutions: &[AuthenticatedServiceResolution],
    endpoint_auth_bundles: &[arkret_wire::EndpointAuthBundleEntry],
    session_anchor_at: Option<arkret_canonical::Timestamp>,
) -> Result<arkret_wire::Hash> {
    authority_forward_body_digest(&PeerAuthorityForwardDirectConversationHttpBody {
        branch: AuthorityForwardBranch::AuthorityForward,
        session_anchor_at,
        direct_conversation_founding_forward: DirectConversationFoundingForward {
            unit: unit.clone(),
            founding_authority_evidence: founding_authority_evidence.clone(),
            producer_device_evidence: None,
            producer_agent_evidence: None,
        },
        service_resolutions: service_resolutions.to_vec(),
        endpoint_auth_bundles: endpoint_auth_bundles.to_vec(),
    })
}

impl<U> PeerAuthorityForwardDirectConversationRequestBody<U> {
    fn with_unit<V>(self, unit: V) -> PeerAuthorityForwardDirectConversationRequestBody<V> {
        let forward = self.direct_conversation_founding_forward;
        PeerAuthorityForwardDirectConversationRequestBody {
            branch: self.branch,
            session_anchor_at: self.session_anchor_at,
            direct_conversation_founding_forward: DirectConversationFoundingForward {
                unit,
                founding_authority_evidence: forward.founding_authority_evidence,
                producer_device_evidence: forward.producer_device_evidence,
                producer_agent_evidence: forward.producer_agent_evidence,
            },
            service_resolutions: self.service_resolutions,
            endpoint_auth_bundles: self.endpoint_auth_bundles,
        }
    }
}

impl PeerAuthorityForwardDirectConversationHttpBody {
    pub fn into_submission(
        self,
        key: Option<arkret_wire::UuidV7>,
    ) -> Result<PeerAuthorityForwardDirectConversationRequestBody> {
        let unit = self
            .direct_conversation_founding_forward
            .unit
            .clone()
            .into_submission(key)?;
        Ok(self.with_unit(unit))
    }
}

impl DirectConversationFoundingForward {
    /// Validate exact originals and bind the winning participant to the contact
    /// pair. The static founder selects the immutable governance Station only.
    pub fn validate(&self) -> Result<()> {
        use arkret_models_kernel::events_payloads::realm::RealmCreatePayload;
        use arkret_models_kernel::governance::membership_invite::MembershipPayload;
        let invalid = || WireError::ProtocolCode {
            code: arkret_wire::ErrorCode::SchemaViolation,
            message: "Direct Conversation producer, pair, or founding Station mismatch".into(),
        };
        validate_direct_conversation_event_order(&self.unit.events)?;
        let events = self.unit.events.each_ref().map(|x| &x.event);
        crate::direct_conversation::DirectConversationFoundingPlan::from_events(events)?;
        let (participants, static_founder) = self
            .founding_authority_evidence
            .participants_and_founder()?;
        let owner = static_founder.as_account_id().ok_or_else(invalid)?;
        let winner = &events[0].actor_id;
        let account = winner.as_account_id().ok_or_else(invalid)?;
        let genesis: RealmCreatePayload =
            serde_json::from_value(serde_json::to_value(&events[0].payload)?)?;
        let peer: MembershipPayload =
            serde_json::from_value(serde_json::to_value(&events[2].payload)?)?;
        if !participants.contains(winner)
            || !participants.contains(&peer.member_id)
            || genesis.object.governance_station_id != owner.station_id
            || owner.station_id == account.station_id
            || events[0].semantic_refs.as_slice()
                != [self.founding_authority_evidence.founding_ref()]
            || self.producer_device_evidence.is_some() == self.producer_agent_evidence.is_some()
        {
            return Err(invalid());
        }
        for (index, event) in events.into_iter().enumerate() {
            let suite = event.event_id.digest_suite_code().digest_suite();
            event.verify_event_id_matches_content_with_digest_suite(suite)?;
            event.verify_producer_proof_self_consistency(suite)?;
            let device = self
                .producer_device_evidence
                .as_ref()
                .map(|evidence| evidence.for_slot(index, &event.event_id))
                .transpose()?;
            if event.executed_by.is_some() || event.applet_id.is_some() {
                return Err(invalid());
            }
            let proof = event.producer_proof.as_ref().ok_or_else(invalid)?;
            validate_producer_agent_evidence_presence(
                event,
                self.producer_agent_evidence.as_ref(),
            )?;
            let producer = validate_producer_device_evidence_presence(event, device.as_ref())?;
            match (device, &self.producer_agent_evidence, producer) {
                (Some(device), None, Some(_signer)) => {
                    let attestation = &device.endpoint_liveness_attestation;
                    let source = &device.event_authorization;
                    source.validate_for_attestation(attestation)?;
                    if source.event_id != event.event_id
                        || source.accepted_at > attestation.attested_at
                        || proof.verification_method != source.verification_method
                        || owner.station_id != source.destination_service_id
                    {
                        return Err(invalid());
                    }
                }
                (None, Some(agent), None) => {
                    let signer = &agent.authenticated_signer_evidence;
                    if signer.subject_id != account.principal_id
                        || signer.verification_method != proof.verification_method
                    {
                        return Err(invalid());
                    }
                }
                _ => return Err(invalid()),
            }
        }
        Ok(())
    }
}

impl PeerAuthorityForwardDirectConversationRequestBody {
    pub fn http_body(&self) -> PeerAuthorityForwardDirectConversationHttpBody {
        self.clone()
            .with_unit(self.direct_conversation_founding_forward.unit.http_body())
    }

    pub fn validate(&self) -> Result<()> {
        let forward = &self.direct_conversation_founding_forward;
        forward.validate()?;
        let mut ids = Vec::with_capacity(1);
        if let Some(evidence) = &forward.producer_device_evidence {
            validate_forward_resolution_order(
                std::iter::once(evidence.service_resolution_index),
                &self.service_resolutions,
            )?;
            if evidence
                .founding_unit_device_authorization
                .forward_body_digest
                != authority_forward_body_digest(&self.http_body())?
            {
                return Err(WireError::Protocol(
                    "founding authorization does not bind its complete forwarding request".into(),
                ));
            }
            let bundle_id = &evidence.endpoint_liveness_attestation.endpoint_bundle_id;
            let entry = self
                .endpoint_auth_bundles
                .iter()
                .find(|entry| &entry.endpoint_bundle_id == bundle_id)
                .ok_or_else(|| {
                    WireError::Protocol("missing direct founding device endpoint bundle".into())
                })?;
            for (index, item) in forward.unit.events.iter().enumerate() {
                let signer = item.event.account_device_producer()?.ok_or_else(|| {
                    WireError::Protocol("missing direct founding device signer".into())
                })?;
                evidence
                    .for_slot(index, &item.event.event_id)?
                    .validate_bundle_binding(
                        entry,
                        &signer.account_id,
                        &signer.device_id,
                        &self.service_resolutions,
                    )?;
            }
            ids.push(bundle_id);
        } else if let Some(agent) = &forward.producer_agent_evidence {
            if !self.service_resolutions.is_empty() {
                return Err(WireError::Protocol(
                    "Agent direct founding forbids service resolutions".into(),
                ));
            }
            ids.push(&agent.endpoint_bundle_id);
        }
        arkret_wire::validate_endpoint_auth_dictionary(&self.endpoint_auth_bundles, ids)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectConversationFoundingFederationSubmission {
    pub unit_kind: DirectConversationFoundingUnitKind,
    pub committed_events: [CommittedEventSubmission; 4],
    pub founding_authority_evidence: DirectConversationFoundingAuthorityEvidence,
}

impl DirectConversationFoundingFederationSubmission {
    pub fn validate(&self) -> Result<()> {
        let events = self
            .committed_events
            .each_ref()
            .map(|item| &item.event_submission);
        validate_direct_conversation_event_order(&events.map(Clone::clone))?;
        let first = self.committed_events[0]
            .producer_signer_fact
            .as_ref()
            .and_then(HistoricalProducerSignerFact::as_account_device);
        for item in &self.committed_events {
            item.validate()?;
            match (
                first,
                item.producer_signer_fact
                    .as_ref()
                    .and_then(HistoricalProducerSignerFact::as_account_device),
            ) {
                (Some(a), Some(b)) if same_founding_device_authority(a, b) => {}
                (None, None) => {}
                _ => {
                    return Err(WireError::Protocol(
                        "mixed founding Device authority".into(),
                    ));
                }
            }
        }
        self.founding_authority_evidence.validate()?;
        if !self.committed_events.windows(2).all(|pair| {
            pair[1].source_commit.stream_position
                == pair[0].source_commit.stream_position.saturating_add(1)
                && pair[1].source_commit.previous_commit_ref
                    == Some(pair[0].source_commit.commit_id.clone())
        }) {
            return Err(WireError::Protocol(
                "Direct Conversation source commits must be one consecutive chain".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum PeerRegisteredAtomicUnit {
    DirectConversationFounding(DirectConversationFoundingFederationSubmission),
    MembershipCompensation(MembershipCompensationFederationSubmission),
}

impl PeerRegisteredAtomicUnit {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::DirectConversationFounding(value) => value.validate(),
            Self::MembershipCompensation(value) => value.validate(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRegisteredAtomicUnitRequestBody {
    #[serde(rename = "submission_kind")]
    pub branch: RegisteredAtomicUnitBranch,
    pub unit: PeerRegisteredAtomicUnit,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum PeerAuthoritySubmitRequestBody {
    AuthorityForwardEvent(PeerAuthorityForwardEventRequestBody),
    AuthorityForwardMls(PeerAuthorityForwardMlsRequestBody),

    AuthorityForwardDirectConversation(Box<PeerAuthorityForwardDirectConversationRequestBody>),
    CommittedReplication(PeerCommittedReplicationRequestBody),
    RegisteredAtomicUnit(PeerRegisteredAtomicUnitRequestBody),
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PeerAuthoritySubmitHttpBody {
    AuthorityForwardEvent(Box<PeerAuthorityForwardEventRequestBody>),
    AuthorityForwardMls(Box<PeerAuthorityForwardMlsHttpBody>),

    AuthorityForwardDirectConversation(Box<PeerAuthorityForwardDirectConversationHttpBody>),
    CommittedReplication(Box<PeerCommittedReplicationRequestBody>),
    RegisteredAtomicUnit(Box<PeerRegisteredAtomicUnitRequestBody>),
}
impl PeerAuthoritySubmitRequestBody {
    pub fn http_idempotency_key(&self) -> Option<arkret_wire::UuidV7> {
        match self {
            Self::AuthorityForwardMls(v) => Some(v.mls_submission.idempotency_key),
            Self::AuthorityForwardDirectConversation(v) => {
                Some(v.direct_conversation_founding_forward.unit.idempotency_key)
            }
            _ => None,
        }
    }
    pub fn http_body(&self) -> PeerAuthoritySubmitHttpBody {
        match self {
            Self::AuthorityForwardEvent(v) => {
                PeerAuthoritySubmitHttpBody::AuthorityForwardEvent(Box::new(v.clone()))
            }
            Self::AuthorityForwardMls(v) => {
                PeerAuthoritySubmitHttpBody::AuthorityForwardMls(Box::new(v.http_body()))
            }
            Self::AuthorityForwardDirectConversation(v) => {
                PeerAuthoritySubmitHttpBody::AuthorityForwardDirectConversation(Box::new(
                    v.http_body(),
                ))
            }
            Self::CommittedReplication(v) => {
                PeerAuthoritySubmitHttpBody::CommittedReplication(Box::new(v.clone()))
            }
            Self::RegisteredAtomicUnit(v) => {
                PeerAuthoritySubmitHttpBody::RegisteredAtomicUnit(Box::new(v.clone()))
            }
        }
    }
}
impl PeerAuthoritySubmitHttpBody {
    pub fn into_submission(
        self,
        key: Option<arkret_wire::UuidV7>,
    ) -> Result<PeerAuthoritySubmitRequestBody> {
        let request = match self {
            Self::AuthorityForwardEvent(v) if key.is_none() => {
                PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(*v)
            }
            Self::AuthorityForwardMls(v) => {
                PeerAuthoritySubmitRequestBody::AuthorityForwardMls(v.into_submission(key)?)
            }
            Self::AuthorityForwardDirectConversation(v) => {
                PeerAuthoritySubmitRequestBody::AuthorityForwardDirectConversation(Box::new(
                    v.into_submission(key)?,
                ))
            }
            Self::CommittedReplication(v) if key.is_none() => {
                PeerAuthoritySubmitRequestBody::CommittedReplication(*v)
            }
            Self::RegisteredAtomicUnit(v) if key.is_none() => {
                PeerAuthoritySubmitRequestBody::RegisteredAtomicUnit(*v)
            }
            _ => return Err(WireError::Protocol("unexpected Idempotency-Key".into())),
        };
        match &request {
            PeerAuthoritySubmitRequestBody::AuthorityForwardMls(value)
                if value.is_original_result_probe() =>
            {
                value.validate_replay_shape()?
            }
            _ => request.validate()?,
        }
        Ok(request)
    }
}

impl PeerAuthoritySubmitRequestBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::AuthorityForwardEvent(value) => value.validate(),
            Self::AuthorityForwardMls(value) => value.validate(),

            Self::AuthorityForwardDirectConversation(value) => value.validate(),
            Self::CommittedReplication(value) => {
                arkret_wire::validate_endpoint_auth_dictionary(
                    &value.endpoint_auth_bundles,
                    value
                        .replications
                        .iter()
                        .filter_map(|r| r.producer_signer_fact.as_ref()?.user_bundle_id()),
                )?;
                if value.replications.is_empty() || value.replications.len() > 100 {
                    return Err(WireError::Protocol(
                        "committed replication requires 1..=100 replications".to_owned(),
                    ));
                }
                let mut last_position_by_stream =
                    std::collections::BTreeMap::<&StreamRef, u64>::new();
                for replication in &value.replications {
                    let stream_ref = &replication.source_commit.stream_ref;
                    let position = replication.source_commit.stream_position;
                    if let Some(prev_pos) = last_position_by_stream.get(stream_ref)
                        && position <= *prev_pos
                    {
                        return Err(WireError::Protocol(
                            "committed replication requires unique, strictly increasing stream_position per stream_ref".to_owned(),
                        ));
                    }
                    last_position_by_stream.insert(stream_ref, position);
                }
                for replication in &value.replications {
                    replication.validate()?;
                    if uses_compensation_delegation(&replication.event_submission.event) {
                        return Err(WireError::Protocol(
                            "compensation requires registered atomic replication".into(),
                        ));
                    }
                }
                Ok(())
            }
            Self::RegisteredAtomicUnit(value) => {
                value.unit.validate()?;
                let events: &[CommittedEventSubmission] = match &value.unit {
                    PeerRegisteredAtomicUnit::DirectConversationFounding(unit) => {
                        &unit.committed_events
                    }
                    PeerRegisteredAtomicUnit::MembershipCompensation(unit) => {
                        std::slice::from_ref(&unit.committed_event)
                    }
                };
                arkret_wire::validate_endpoint_auth_dictionary(
                    &value.endpoint_auth_bundles,
                    events
                        .iter()
                        .filter_map(|e| e.producer_signer_fact.as_ref()?.user_bundle_id()),
                )
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum RegisteredAtomicUnitAdmissionOutcome {
    DirectConversationFounding(DirectConversationFoundingAcceptanceOutcome),
    MembershipCompensation(MembershipCompensationAcceptanceOutcome),

    Rejected(RegisteredAtomicUnitRejection),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRegisteredAtomicUnitResponseBody {
    #[serde(rename = "submission_kind")]
    pub branch: RegisteredAtomicUnitBranch,
    pub outcome: RegisteredAtomicUnitAdmissionOutcome,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum PeerAuthoritySubmitResponseBody {
    AuthorityForward(PeerAuthorityForwardResponseBody),
    CommittedReplication(PeerCommittedReplicationResponseBody),
    RegisteredAtomicUnit(PeerRegisteredAtomicUnitResponseBody),
}

impl PeerAuthoritySubmitResponseBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::AuthorityForward(value) => value.response_body.validate_shape(),
            Self::CommittedReplication(value) => {
                if value.replication_outcomes.is_empty() || value.replication_outcomes.len() > 100 {
                    return Err(WireError::Protocol(
                        "committed replication outcome requires 1..=100 replication_outcomes"
                            .to_owned(),
                    ));
                }
                for record in &value.replication_outcomes {
                    if let CommittedEventReplicationOutcome::Rejected { reason_code } = record {
                        validate_reason_code(reason_code)?;
                    }
                }
                Ok(())
            }
            Self::RegisteredAtomicUnit(value) => match &value.outcome {
                RegisteredAtomicUnitAdmissionOutcome::DirectConversationFounding(value) => {
                    value.validate()
                }
                RegisteredAtomicUnitAdmissionOutcome::MembershipCompensation(value) => {
                    value.validate()
                }

                RegisteredAtomicUnitAdmissionOutcome::Rejected(value) => {
                    validate_reason_code(&value.reason_code)?;
                    if let Some(missing_dependencies) = &value.missing_dependencies {
                        arkret_models_kernel::authority_commit::validate_missing_dependencies(
                            missing_dependencies,
                        )?;
                    }
                    Ok(())
                }
            },
        }
    }

    pub fn validate_for_request(&self, request: &PeerAuthoritySubmitRequestBody) -> Result<()> {
        match request {
            PeerAuthoritySubmitRequestBody::AuthorityForwardMls(value)
                if value.is_original_result_probe() =>
            {
                value.validate_replay_shape()?
            }
            _ => request.validate()?,
        }
        self.validate()?;
        match (request, self) {
            (
                PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(_)
                | PeerAuthoritySubmitRequestBody::AuthorityForwardMls(_),
                Self::AuthorityForward(PeerAuthorityForwardResponseBody {
                    response_body: ForwardedAuthorityResponseBody::Ordinary(_),
                    ..
                }),
            ) => Ok(()),
            (
                PeerAuthoritySubmitRequestBody::AuthorityForwardDirectConversation(request),
                Self::AuthorityForward(PeerAuthorityForwardResponseBody {
                    response_body:
                        ForwardedAuthorityResponseBody::DirectConversationFounding(outcome),
                    ..
                }),
            ) => {
                let events = &request.direct_conversation_founding_forward.unit.events;
                for (submission, commit) in events.iter().zip(&outcome.commits) {
                    arkret_wire::CommittedEventFullView {
                        event: submission.event.clone(),
                        commit: commit.clone(),
                    }
                    .validate_shape()?;
                }
                Ok(())
            }

            (
                PeerAuthoritySubmitRequestBody::CommittedReplication(request),
                Self::CommittedReplication(outcome),
            ) => {
                if request.replications.len() == outcome.replication_outcomes.len() {
                    Ok(())
                } else {
                    Err(WireError::Protocol(
                        "replication_outcomes must contain one same-order row per replication"
                            .to_owned(),
                    ))
                }
            }
            (
                PeerAuthoritySubmitRequestBody::RegisteredAtomicUnit(request),
                Self::RegisteredAtomicUnit(outcome),
            ) => {
                let request_kind = match request.unit {
                    PeerRegisteredAtomicUnit::DirectConversationFounding(_) => {
                        RegisteredAtomicUnitKind::DirectConversationFounding
                    }
                    PeerRegisteredAtomicUnit::MembershipCompensation(_) => {
                        RegisteredAtomicUnitKind::MembershipCompensation
                    }
                };
                let outcome_kind = match &outcome.outcome {
                    RegisteredAtomicUnitAdmissionOutcome::DirectConversationFounding(_) => {
                        RegisteredAtomicUnitKind::DirectConversationFounding
                    }
                    RegisteredAtomicUnitAdmissionOutcome::MembershipCompensation(_) => {
                        RegisteredAtomicUnitKind::MembershipCompensation
                    }

                    RegisteredAtomicUnitAdmissionOutcome::Rejected(value) => value.unit_kind,
                };

                if request_kind == outcome_kind {
                    Ok(())
                } else {
                    Err(WireError::Protocol(
                        "registered unit outcome unit_kind does not match request".to_owned(),
                    ))
                }
            }
            _ => Err(WireError::Protocol(
                "peer submit response branch does not match request branch".to_owned(),
            )),
        }
    }
}
