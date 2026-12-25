//! Realm-owned Applet identities and control transactions.

use arkret_wire::{Result, SchemaId, ScopeRef, WireError};

#[path = "generated/realm_actor_contracts.rs"]
mod contracts;
pub use contracts::*;

/// Creation has no predecessor. The required member must contain JSON null.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum NoBotPredecessor {}

use arkret_wire::{
    ActorId, BotId, CurrentRevision, CurrentSelector, CurrentState, EventKind, StreamRef,
};
use serde::{Deserialize, Serialize};

fn check_keys(keys: &[RealmActorEndpointKey]) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    if keys.is_empty() {
        return Err(WireError::Protocol("Bot requires an endpoint".into()));
    }
    for key in keys {
        let sig = arkret_canonical::base64url_decode(&key.possession_signature)?;
        if !seen.insert(&key.device_id)
            || !key.device_public_key_did.starts_with("did:key:z6Mk")
            || !arkret_wire::is_x25519_multikey(&key.hpke_key)
            || sig.len() != 64
            || arkret_canonical::base64url_encode(&sig) != key.possession_signature
        {
            return Err(WireError::Protocol("invalid Bot endpoint".into()));
        }
    }
    Ok(())
}

impl RealmActorProfile {
    pub fn validate(&self) -> Result<()> {
        arkret_wire::validate_single_line_display_text(&self.display_name, 128)?;
        if let Some(intent) = &self.applet_interaction
            && intent.effective_scope.realm_id().is_none()
        {
            return Err(WireError::Protocol(
                "Bot applet_interaction requires a Collaboration Realm scope".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_for_realm(&self, realm_id: &arkret_wire::RealmId) -> Result<()> {
        self.validate()?;
        if let Some(intent) = &self.applet_interaction
            && intent.effective_scope != ScopeRef::realm(realm_id.clone())
        {
            return Err(WireError::Protocol(
                "Bot applet_interaction effective_scope differs from owning Realm".into(),
            ));
        }
        Ok(())
    }
}

impl RealmActorCreatePayload {
    pub const SCHEMA: &'static str = SchemaId::REALM_ACTOR_CREATE_V1;

    pub fn validate(&self) -> Result<()> {
        let Some(realm_id) = self.creation_scope.realm_id() else {
            return Err(WireError::Protocol("invalid Bot creation".into()));
        };
        if self.schema != Self::SCHEMA {
            return Err(WireError::Protocol("invalid Bot creation".into()));
        }
        self.profile.validate_for_realm(realm_id)?;
        check_keys(&self.active_endpoint_keys)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum RealmActorUpdatePayload {
    Local {
        expected_commit_id: arkret_wire::StreamCommitId,
        bot_id: BotId,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        profile: Option<RealmActorProfile>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        active_endpoint_keys: Option<Vec<RealmActorEndpointKey>>,
    },
    Transfer {
        expected_commit_id: arkret_wire::StreamCommitId,
        bot_id: BotId,
        new_service_id: arkret_wire::DidCoreId,
        new_registration_event_id: arkret_wire::EventId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        next_control_generation: u64,
        active_endpoint_keys: Vec<RealmActorEndpointKey>,
        management_authorization_grant_id: arkret_wire::GrantId,
        new_service_acceptance_signature: arkret_wire::DetachedObjectSignature,
    },
}

impl RealmActorUpdatePayload {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Local {
                profile,
                active_endpoint_keys,
                ..
            } => {
                if profile.is_none() && active_endpoint_keys.is_none() {
                    return Err(WireError::Protocol("empty Bot update".into()));
                }
                if let Some(value) = profile {
                    value.validate()?;
                }
                if let Some(keys) = active_endpoint_keys {
                    check_keys(keys)?;
                }
                Ok(())
            }
            Self::Transfer {
                active_endpoint_keys,
                ..
            } => check_keys(active_endpoint_keys),
        }
    }

    pub fn acceptance_transcript(&self) -> Option<RealmActorManagerAcceptanceTranscript> {
        let Self::Transfer {
            expected_commit_id,
            bot_id,
            new_service_id,
            new_registration_event_id,
            next_control_generation,
            active_endpoint_keys,
            ..
        } = self
        else {
            return None;
        };
        Some(RealmActorManagerAcceptanceTranscript {
            expected_commit_id: expected_commit_id.clone(),
            bot_id: bot_id.to_string(),
            new_service_id: new_service_id.clone(),
            new_registration_ref: new_registration_event_id.clone(),
            next_control_generation: *next_control_generation,
            active_endpoint_keys: active_endpoint_keys.clone(),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmActorStateValue {
    pub applet_id: arkret_wire::AppletId,
    pub service_id: arkret_wire::DidCoreId,
    pub registration_ref: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub control_generation: u64,
    pub owner_status: RealmActorStatusSetPayloadState,
    pub governance_status: RealmActorStatusSetPayloadState,
    pub active_endpoint_keys: Vec<RealmActorEndpointKey>,
    pub profile: RealmActorProfile,
}

pub fn realm_actor_creation_current_rows(
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> Result<Vec<arkret_wire::CurrentState>> {
    let invalid = || WireError::Protocol("Realm actor creation and accepting Commit differ".into());
    let candidate: RealmActorCreatePayload =
        serde_json::from_value(serde_json::to_value(&event.payload)?)?;
    candidate.validate()?;
    let realm_id = candidate
        .creation_scope
        .realm_id()
        .ok_or_else(invalid)?
        .clone();
    let owner = arkret_wire::RealmActorId::from_creation(realm_id, &event.event_id);
    let stream = StreamRef::RealmControl {
        realm_id: owner.realm_id.clone(),
    };
    if event.kind != EventKind::RealmActorCreate
        || event.scope_ref.realm_id() != Some(&owner.realm_id)
        || event.scope_ref
            != (ScopeRef::RealmControl {
                realm_id: owner.realm_id.clone(),
            })
        || commit.realm_id() != Some(&owner.realm_id)
        || commit.stream_ref != stream
        || commit.event_ref != event.event_id
        || event.actor_id != ActorId::service(candidate.service_id.clone())
        || event.executed_by.is_some()
        || event.applet_id.as_ref() != Some(&candidate.applet_id)
        || event.authorization_ref.as_deref() != Some(candidate.creation_authorization_ref.as_str())
    {
        return Err(invalid());
    }
    let state = RealmActorStateValue {
        applet_id: candidate.applet_id,
        service_id: candidate.service_id,
        registration_ref: candidate.registration_ref,
        control_generation: 0,
        owner_status: RealmActorStatusSetPayloadState::Active,
        governance_status: RealmActorStatusSetPayloadState::Active,
        active_endpoint_keys: candidate.active_endpoint_keys,
        profile: candidate.profile,
    };
    Ok(vec![CurrentState::Value {
        selector: CurrentSelector::RealmActorState {
            actor_id: ActorId::realm(owner),
        },
        revision: CurrentRevision {
            commit_id: commit.commit_id.clone(),
            stream_position: commit.stream_position,
        },
        value: serde_json::to_value(state)?,
    }])
}
