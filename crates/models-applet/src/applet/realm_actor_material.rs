//! Private exact-selector control material, never a member history feed.
use arkret_canonical::Timestamp;
use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
use arkret_wire::{
    ActorId, AuthoritySubmitResponseBody, CommitStreamHead, CommittedEventRef, CurrentSelector,
    CurrentState, DetachedObjectSignature, Event, Hash, RealmId, Result, StreamCommit,
    StreamCommitAuthorityRef, StreamRef, WireError,
};
use serde::{Deserialize, Serialize};

/// The authenticated Account Station supplies the requester, never the client.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRealmActorMaterialRequestBody {
    pub requester_account_id: arkret_wire::AccountId,
    pub request: RealmActorMaterialRequestBody,
}

impl PeerRealmActorMaterialRequestBody {
    pub fn validate_source(&self, source: &arkret_wire::DidCoreId) -> Result<()> {
        self.request.validate()?;
        if &self.requester_account_id.station_id != source {
            return Err(WireError::Protocol(
                "material requester belongs to another Station".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "material_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RealmActorMaterialRequestBody {
    Current {
        actor_id: ActorId,
        request_nonce: String,
        selectors: Vec<CurrentSelector>,
    },
    Event {
        actor_id: ActorId,
        request_nonce: String,
        target: CommittedEventRef,
    },
    RequestStatus {
        actor_id: ActorId,
        request_nonce: String,
        target_request_digest: Hash,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmActorMaterialPurpose {
    Current,
    Event,
    RequestStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
// Keep the public wire carrier's fields inline, matching the other material DTOs.
#[allow(clippy::large_enum_variant)]
pub enum RealmActorMaterialCurrentEntry {
    Present {
        current_state: CurrentState,
        source_ref: CommittedEventRef,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmActorOperationStatus {
    Pending,
    Unknown,
    Denied,
    Cancelled,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum RealmActorRequestStatus {
    Submitted(AuthoritySubmitResponseBody),
    Status { status: RealmActorOperationStatus },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
// Accepted originals are carried intact; boxing would change the public Rust API.
#[allow(clippy::large_enum_variant)]
pub enum RealmActorMaterial {
    Current {
        entries: Vec<RealmActorMaterialCurrentEntry>,
    },
    Event {
        event: Event,
        commit: StreamCommit,
        producer_signer_fact: HistoricalProducerSignerFact,
    },
    RequestStatus {
        target_request_digest: Hash,
        request_status: RealmActorRequestStatus,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmActorMaterialResponseBody {
    pub realm_id: RealmId,
    pub actor_id: ActorId,
    #[serde(rename = "material_kind")]
    pub purpose: RealmActorMaterialPurpose,
    pub request_digest: Hash,
    pub request_nonce: String,
    pub requester_actor_id: ActorId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub authority_ref: StreamCommitAuthorityRef,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub control_stream_head: Option<CommitStreamHead>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub material: RealmActorMaterial,
    pub signature: DetachedObjectSignature,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmActorMaterialSignatureInput {
    pub realm_id: RealmId,
    pub actor_id: ActorId,
    #[serde(rename = "material_kind")]
    pub purpose: RealmActorMaterialPurpose,
    pub request_digest: Hash,
    pub request_nonce: String,
    pub requester_actor_id: ActorId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub authority_ref: StreamCommitAuthorityRef,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub control_stream_head: Option<CommitStreamHead>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub material: RealmActorMaterial,
}

impl RealmActorMaterialSignatureInput {
    pub fn into_signed(self, signature: DetachedObjectSignature) -> RealmActorMaterialResponseBody {
        RealmActorMaterialResponseBody {
            realm_id: self.realm_id,
            actor_id: self.actor_id,
            purpose: self.purpose,
            request_digest: self.request_digest,
            request_nonce: self.request_nonce,
            requester_actor_id: self.requester_actor_id,
            governance_generation: self.governance_generation,
            authority_ref: self.authority_ref,
            control_stream_head: self.control_stream_head,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            material: self.material,
            signature,
        }
    }
}

fn invalid() -> WireError {
    WireError::Protocol("Realm actor material selectors, cut or bindings are invalid".into())
}

pub fn realm_actor_selector_subject(selector: &CurrentSelector) -> Option<&ActorId> {
    match selector {
        CurrentSelector::RealmActorState { actor_id } => Some(actor_id),
        _ => None,
    }
}

impl RealmActorMaterialRequestBody {
    pub fn actor_id(&self) -> &ActorId {
        match self {
            Self::Current { actor_id, .. }
            | Self::Event { actor_id, .. }
            | Self::RequestStatus { actor_id, .. } => actor_id,
        }
    }
    pub fn request_nonce(&self) -> &str {
        match self {
            Self::Current { request_nonce, .. }
            | Self::Event { request_nonce, .. }
            | Self::RequestStatus { request_nonce, .. } => request_nonce,
        }
    }
    pub fn validate(&self) -> Result<()> {
        self.actor_id().validate()?;
        let actor = self.actor_id().as_realm_actor_id().ok_or_else(invalid)?;
        let nonce = self.request_nonce();
        if !(22..=128).contains(&nonce.len())
            || !nonce
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        {
            return Err(invalid());
        }
        match self {
            Self::Current { selectors, .. } => {
                if !(1..=1).contains(&selectors.len()) {
                    return Err(invalid());
                }
                let mut seen = std::collections::BTreeSet::new();
                for selector in selectors {
                    if realm_actor_selector_subject(selector) != Some(self.actor_id())
                        || !seen.insert(arkret_canonical::canonical_json_bytes(selector)?)
                    {
                        return Err(invalid());
                    }
                }
            }
            Self::Event { target, .. }
                if target.stream_ref
                    != (StreamRef::RealmControl {
                        realm_id: actor.realm_id.clone(),
                    }) =>
            {
                return Err(invalid());
            }
            _ => {}
        }
        Ok(())
    }
}

impl RealmActorMaterialResponseBody {
    pub fn validate(&self) -> Result<()> {
        self.actor_id.validate()?;
        self.requester_actor_id.validate()?;
        if self
            .actor_id
            .as_realm_actor_id()
            .is_none_or(|actor| actor.realm_id != self.realm_id)
            || !arkret_wire::ProtocolTimeToleranceScenario::RealmActorMaterial
                .accepts_lifetime(self.issued_at, self.expires_at)
            || self.signature.created_at != self.issued_at
            || arkret_canonical::canonical_json_bytes(self)?.len() > 4_194_304
        {
            return Err(invalid());
        }
        let stream = StreamRef::RealmControl {
            realm_id: self.realm_id.clone(),
        };
        if self
            .control_stream_head
            .as_ref()
            .is_some_and(|head| head.stream_ref != stream)
        {
            return Err(invalid());
        }
        match (&self.purpose, &self.material) {
            (RealmActorMaterialPurpose::Current, RealmActorMaterial::Current { entries, .. }) => {
                if self.control_stream_head.is_none() || !(1..=1).contains(&entries.len()) {
                    return Err(invalid());
                }
                let mut seen = std::collections::BTreeSet::new();
                for entry in entries {
                    let selector = match entry {
                        RealmActorMaterialCurrentEntry::Present {
                            current_state:
                                CurrentState::Value {
                                    selector, revision, ..
                                },
                            source_ref,
                        } => {
                            if source_ref.stream_ref != stream
                                || source_ref.commit_id != revision.commit_id
                                || source_ref.stream_position != revision.stream_position
                                || self.control_stream_head.as_ref().is_none_or(|head| {
                                    revision.stream_position > head.stream_position
                                        || (revision.stream_position == head.stream_position
                                            && revision.commit_id != head.commit_id)
                                })
                            {
                                return Err(invalid());
                            }
                            selector
                        }
                    };
                    if realm_actor_selector_subject(selector) != Some(&self.actor_id)
                        || !seen.insert(arkret_canonical::canonical_json_bytes(selector)?)
                    {
                        return Err(invalid());
                    }
                }
            }
            (RealmActorMaterialPurpose::Event, RealmActorMaterial::Event { event, commit, .. }) => {
                if self.control_stream_head.is_none()
                    || commit.stream_ref != stream
                    || commit.event_ref != event.event_id
                    || event.scope_ref.realm_id() != Some(&self.realm_id)
                    || event.scope_ref
                        != (arkret_wire::ScopeRef::RealmControl {
                            realm_id: self.realm_id.clone(),
                        })
                    || self.control_stream_head.as_ref().is_none_or(|head| {
                        commit.stream_position > head.stream_position
                            || (commit.stream_position == head.stream_position
                                && commit.commit_id != head.commit_id)
                    })
                {
                    return Err(invalid());
                }
            }
            (
                RealmActorMaterialPurpose::RequestStatus,
                RealmActorMaterial::RequestStatus { .. },
            ) => {}
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

impl RealmActorMaterialResponseBody {
    pub fn validate_for_request(
        &self,
        request: &RealmActorMaterialRequestBody,
        requester: &ActorId,
        now: Timestamp,
    ) -> Result<()> {
        request.validate()?;
        self.validate()?;
        if &self.actor_id != request.actor_id()
            || self.request_nonce != request.request_nonce()
            || &self.requester_actor_id != requester
            || self.request_digest.as_str() != arkret_canonical::canonical_sha256(request)?
            || !arkret_wire::ProtocolTimeToleranceScenario::RealmActorMaterial.accepts_window(
                self.issued_at,
                self.expires_at,
                now,
            )
        {
            return Err(invalid());
        }
        match (request, &self.material) {
            (
                RealmActorMaterialRequestBody::Current { selectors, .. },
                RealmActorMaterial::Current { entries, .. },
            ) => {
                if selectors.len() != entries.len()
                    || selectors.iter().zip(entries).any(|(requested, returned)| {
                        let actual = match returned {
                            RealmActorMaterialCurrentEntry::Present {
                                current_state: CurrentState::Value { selector, .. },
                                ..
                            } => selector,
                        };
                        requested != actual
                    })
                {
                    return Err(invalid());
                }
            }
            (
                RealmActorMaterialRequestBody::Event { target, .. },
                RealmActorMaterial::Event { event, commit, .. },
            ) => {
                if target.event_id != event.event_id
                    || target.commit_id != commit.commit_id
                    || target.stream_ref != commit.stream_ref
                    || target.stream_position != commit.stream_position
                {
                    return Err(invalid());
                }
                validate_realm_actor_current_writer(
                    &CurrentSelector::RealmActorState {
                        actor_id: self.actor_id.clone(),
                    },
                    event,
                )?;
            }
            (
                RealmActorMaterialRequestBody::RequestStatus {
                    target_request_digest,
                    ..
                },
                RealmActorMaterial::RequestStatus {
                    target_request_digest: returned,
                    ..
                },
            ) if target_request_digest == returned => {}
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

/// Check that a private selector's retained writer can actually produce that
/// selector. Cryptographic acceptance and the exact coordinate are verified
/// separately; another valid Event must never repair a missing current source.
pub fn validate_realm_actor_current_writer(
    selector: &CurrentSelector,
    event: &Event,
) -> Result<()> {
    use arkret_wire::{EventKind as K, ScopeRef};
    let actor = realm_actor_selector_subject(selector).ok_or_else(invalid)?;
    let subject = actor.as_realm_actor_id().ok_or_else(invalid)?;
    let matching = match event.kind {
        K::RealmActorCreate => subject.bot_id.event_id() == event.event_id,
        K::RealmActorUpdate => {
            event.payload.get("bot_id").and_then(|v| v.as_str()) == Some(subject.bot_id.as_str())
        }
        K::RealmActorStatusSet => {
            event.payload.get("target_actor_id") == Some(&serde_json::to_value(actor)?)
        }
        _ => false,
    };
    if !matching
        || event.scope_ref
            != (ScopeRef::RealmControl {
                realm_id: subject.realm_id.clone(),
            })
    {
        return Err(invalid());
    }
    Ok(())
}
