pub use arkret_models_kernel::authority_commit::*;

use arkret_wire::{Result, StreamRef, WireError};
use serde::{Deserialize, Serialize};

use crate::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence;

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
        for item in &self.committed_events {
            item.validate()?;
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
    pub branch: RegisteredAtomicUnitBranch,
    pub unit: PeerRegisteredAtomicUnit,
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

    AuthorityForwardCompensation(PeerAuthorityForwardCompensationRequestBody),
    CommittedReplication(PeerCommittedReplicationRequestBody),
    RegisteredAtomicUnit(PeerRegisteredAtomicUnitRequestBody),
}

impl PeerAuthoritySubmitRequestBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::AuthorityForwardEvent(value) => value.validate(),
            Self::AuthorityForwardMls(value) => value.validate(),

            Self::AuthorityForwardCompensation(value) => value.validate(),
            Self::CommittedReplication(value) => {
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
            Self::RegisteredAtomicUnit(value) => value.unit.validate(),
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
                    if let Some(details) = &value.details {
                        details.validate()?;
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
                PeerAuthoritySubmitRequestBody::AuthorityForwardCompensation(request),
                Self::AuthorityForward(PeerAuthorityForwardResponseBody {
                    response_body: ForwardedAuthorityResponseBody::MembershipCompensation(outcome),
                    ..
                }),
            ) if outcome.commit.event_ref
                == request.atomic_submission.event_submission.event.event_id =>
            {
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
