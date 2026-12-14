//! Exact, Account-authorized reads of lightweight Ghost control material.
use arkret_models_collaboration::authority_commit::HistoricalProducerSignerFact;
use arkret_models_collaboration::events_payloads::realm::{
    RealmGhostProfileUpdatePayload, RealmGhostStatusSetPayload, RealmGhostStatusValue,
};
use arkret_wire::{
    AccountId, ActorId, CapabilityActionId, CommitStreamHead, CommittedEventRef, CurrentSelector,
    CurrentState, DetachedObjectSignature, DetachedSignatureContext, Event, EventKind, Hash,
    RealmGhostId, RealmId, Result, ScopeRef, StreamCommit, StreamCommitAuthorityRef, StreamRef,
    WireError, WireResourceSelector,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use super::{
    RealmActorMaterialCurrentEntry, RealmActorMaterialPurpose, RealmActorMaterialRequestBody,
    RealmActorMaterialResponseBody,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "purpose", rename_all = "snake_case", deny_unknown_fields)]
pub enum RealmGhostMaterialRequestBody {
    Current {
        realm_ghost_id: RealmGhostId,
        request_nonce: String,
        selectors: [CurrentSelector; 1],
    },
    Event {
        realm_ghost_id: RealmGhostId,
        request_nonce: String,
        target: CommittedEventRef,
    },
}

impl RealmGhostMaterialRequestBody {
    pub fn realm_ghost_id(&self) -> &RealmGhostId {
        match self {
            Self::Current { realm_ghost_id, .. } | Self::Event { realm_ghost_id, .. } => {
                realm_ghost_id
            }
        }
    }

    pub fn request_nonce(&self) -> &str {
        match self {
            Self::Current { request_nonce, .. } | Self::Event { request_nonce, .. } => {
                request_nonce
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        let ghost = self.realm_ghost_id();
        let nonce = self.request_nonce();
        if !(22..=128).contains(&nonce.len())
            || !nonce
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        {
            return Err(invalid());
        }
        match self {
            Self::Current {
                selectors: [CurrentSelector::RealmGhostStatus { realm_ghost_id }],
                ..
            } if realm_ghost_id == ghost => Ok(()),
            Self::Event { target, .. } if target.stream_ref == control_stream(&ghost.realm_id) => {
                Ok(())
            }
            _ => Err(invalid()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccountRealmMaterialRequest {
    Actor(RealmActorMaterialRequestBody),
    Ghost(RealmGhostMaterialRequestBody),
}

impl AccountRealmMaterialRequest {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Actor(request) => request.validate(),
            Self::Ghost(request) => request.validate(),
        }
    }

    pub fn realm_id(&self) -> Result<&RealmId> {
        match self {
            Self::Actor(request) => request
                .actor_id()
                .as_realm_actor_id()
                .map(|actor| &actor.realm_id)
                .ok_or_else(invalid),
            Self::Ghost(request) => Ok(&request.realm_ghost_id().realm_id),
        }
    }

    pub fn request_nonce(&self) -> &str {
        match self {
            Self::Actor(request) => request.request_nonce(),
            Self::Ghost(request) => request.request_nonce(),
        }
    }

    pub fn audit_target(&self) -> Result<(CapabilityActionId, WireResourceSelector)> {
        Ok(match self {
            Self::Actor(request) => (
                CapabilityActionId::RealmActorAudit,
                WireResourceSelector::realm_actor(request.actor_id().clone())?,
            ),
            Self::Ghost(request) => (
                CapabilityActionId::RealmGhostAudit,
                WireResourceSelector::realm_ghost(request.realm_ghost_id().clone()),
            ),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAccountRealmMaterialRequest {
    pub requester_account_id: AccountId,
    pub request: AccountRealmMaterialRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum RealmGhostMaterial {
    Current {
        entries: [RealmActorMaterialCurrentEntry; 1],
    },
    Event {
        event: Event,
        commit: StreamCommit,
        producer_signer_fact: HistoricalProducerSignerFact,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmGhostMaterialSignatureInput {
    pub realm_id: RealmId,
    pub realm_ghost_id: RealmGhostId,
    pub purpose: RealmActorMaterialPurpose,
    pub request_digest: Hash,
    pub request_nonce: String,
    pub requester_actor_id: ActorId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub authority_ref: StreamCommitAuthorityRef,
    pub control_stream_head: CommitStreamHead,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    pub material: RealmGhostMaterial,
}

#[derive(Clone, Debug, Serialize)]
pub struct RealmGhostMaterialResponseBody {
    #[serde(flatten)]
    pub input: RealmGhostMaterialSignatureInput,
    pub signature: DetachedObjectSignature,
}

impl<'de> Deserialize<'de> for RealmGhostMaterialResponseBody {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let mut value = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        let signature = value
            .remove("signature")
            .ok_or_else(|| serde::de::Error::missing_field("signature"))?;
        Ok(Self {
            input: serde_json::from_value(serde_json::Value::Object(value))
                .map_err(serde::de::Error::custom)?,
            signature: serde_json::from_value(signature).map_err(serde::de::Error::custom)?,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccountRealmMaterialResponseBody {
    Actor(RealmActorMaterialResponseBody),
    Ghost(RealmGhostMaterialResponseBody),
}

impl AccountRealmMaterialResponseBody {
    pub fn validate_for_request(
        &self,
        request: &AccountRealmMaterialRequest,
        requester: &ActorId,
        now: DateTime<Utc>,
    ) -> Result<()> {
        match (self, request) {
            (Self::Actor(outcome), AccountRealmMaterialRequest::Actor(request)) => {
                outcome.validate_for_request(request, requester, now)
            }
            (Self::Ghost(outcome), AccountRealmMaterialRequest::Ghost(request)) => {
                outcome.validate_for_request(request, requester, now)
            }
            _ => Err(invalid()),
        }
    }

    pub fn realm_authority_cut(&self) -> (&RealmId, u64, &StreamCommitAuthorityRef) {
        match self {
            Self::Actor(response) => (
                &response.realm_id,
                response.governance_generation,
                &response.authority_ref,
            ),
            Self::Ghost(response) => (
                &response.input.realm_id,
                response.input.governance_generation,
                &response.input.authority_ref,
            ),
        }
    }

    pub fn validity_window(&self) -> (DateTime<Utc>, DateTime<Utc>) {
        match self {
            Self::Actor(response) => (response.issued_at, response.expires_at),
            Self::Ghost(response) => (response.input.issued_at, response.input.expires_at),
        }
    }
}

impl RealmGhostMaterialResponseBody {
    pub fn validate_for_request(
        &self,
        request: &RealmGhostMaterialRequestBody,
        requester: &ActorId,
        now: DateTime<Utc>,
    ) -> Result<()> {
        request.validate()?;
        let input = &self.input;
        let ghost = request.realm_ghost_id();
        let stream = control_stream(&ghost.realm_id);
        let head = &input.control_stream_head;
        if &input.realm_ghost_id != ghost
            || input.realm_id != ghost.realm_id
            || input.request_nonce != request.request_nonce()
            || input.request_digest.as_str() != arkret_canonical::canonical_sha256(request)?
            || &input.requester_actor_id != requester
            || requester.as_account_id().is_none()
            || input.issued_at > now
            || input.expires_at <= now
            || input.expires_at - input.issued_at > TimeDelta::seconds(60)
            || head.stream_ref != stream
            || self.signature.context != DetachedSignatureContext::RealmActorMaterial
        {
            return Err(invalid());
        }
        let (commit_id, position) = match (request, input.purpose, &input.material) {
            (
                RealmGhostMaterialRequestBody::Current { selectors, .. },
                RealmActorMaterialPurpose::Current,
                RealmGhostMaterial::Current {
                    entries:
                        [
                            RealmActorMaterialCurrentEntry::Present {
                                current_state:
                                    CurrentState::Value {
                                        selector,
                                        source_stream_ref,
                                        revision,
                                        value,
                                    },
                                source_ref,
                            },
                        ],
                },
            ) if selector == &selectors[0]
                && source_ref.stream_ref == stream
                && source_stream_ref == &stream
                && source_ref.commit_id == revision.commit_id
                && source_ref.stream_position == revision.stream_position
                && serde_json::from_value::<RealmGhostStatusValue>(value.clone())?
                    .realm_ghost_id
                    == *ghost =>
            {
                (&revision.commit_id, revision.stream_position)
            }
            (
                RealmGhostMaterialRequestBody::Event { target, .. },
                RealmActorMaterialPurpose::Event,
                RealmGhostMaterial::Event { event, commit, .. },
            ) if &commit.stream_ref == &stream
                && commit.event_ref == event.event_id
                && target.event_id == event.event_id
                && target.commit_id == commit.commit_id
                && target.stream_position == commit.stream_position
                && ghost_event_subject(event)?.as_ref() == Some(ghost) =>
            {
                (&commit.commit_id, commit.stream_position)
            }
            _ => return Err(invalid()),
        };
        if position > head.stream_position
            || (position == head.stream_position && commit_id != &head.commit_id)
        {
            return Err(invalid());
        }
        Ok(())
    }
}

pub fn ghost_event_subject(event: &Event) -> Result<Option<RealmGhostId>> {
    if event.scope_ref
        != (ScopeRef::RealmControl {
            realm_id: event.require_realm_id()?,
        })
    {
        return Ok(None);
    }
    let ghost = match event.kind {
        EventKind::RealmGhostCreate => {
            RealmGhostId::from_creation(event.require_realm_id()?, &event.event_id)
        }
        EventKind::RealmGhostProfileUpdate => {
            serde_json::from_value::<RealmGhostProfileUpdatePayload>(serde_json::to_value(
                &event.payload,
            )?)?
            .realm_ghost_id
        }
        EventKind::RealmGhostStatusSet => {
            serde_json::from_value::<RealmGhostStatusSetPayload>(serde_json::to_value(
                &event.payload,
            )?)?
            .realm_ghost_id
        }
        _ => return Ok(None),
    };
    Ok((Some(&ghost.realm_id) == event.scope_ref.realm_id()).then_some(ghost))
}

fn control_stream(realm_id: &RealmId) -> StreamRef {
    StreamRef::RealmControl {
        realm_id: realm_id.clone(),
    }
}

fn invalid() -> WireError {
    WireError::Protocol("invalid exact Ghost material or cut".into())
}
