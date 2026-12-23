//! Single-request home Station creation and initial private context binding.

pub use arkret_wire::SidecarContextRef;
use arkret_wire::{
    ActorId, CommittedEventRef, Event, EventKind, IdempotencyKey, RealmId, Result, ScopeRef,
    WireError,
};
use serde::{Deserialize, Serialize};

use crate::agent_operations::SidecarView;
use crate::objects::profiles::{STRAND_TRACK_NAME_DISCUSSION, StrandTrack};
use crate::objects::strand::Strand;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SidecarEnsureJournalEntry {
    pub idempotency_key: IdempotencyKey,
    pub body: SidecarEnsureHttpBody,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SidecarMlsGenesisSubmission {
    #[cfg_attr(feature="openapi",salvo(schema(value_type=serde_json::Value)))]
    pub event: Event,
    pub mls_group_state_material: arkret_wire::MlsGroupStateMaterial,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Default)]
pub struct SidecarEnsureHttpBody {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    #[cfg_attr(feature="openapi",salvo(schema(value_type=serde_json::Value)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub create_event: Option<Event>,
    #[cfg_attr(feature="openapi",salvo(schema(value_type=serde_json::Value)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub main_strand_event: Option<Event>,
    #[cfg_attr(feature="openapi",salvo(schema(value_type=serde_json::Value)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub context_attach_event: Option<Event>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub mls_genesis_submission: Option<SidecarMlsGenesisSubmission>,
    #[cfg_attr(feature="openapi",salvo(schema(value_type=serde_json::Value)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub audience_confirm_event: Option<Event>,
    #[cfg_attr(feature="openapi",salvo(schema(value_type=serde_json::Value)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub permission_set_events: Option<Vec<Event>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub claim_confirmed_agent_keypackages: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub confirmed_agent_claim_requests:
        Option<Vec<arkret_models_crypto::KeyPackagesClaimRequestBody>>,
}

impl SidecarEnsureHttpBody {
    pub fn into_submission(self, key: Option<IdempotencyKey>) -> Result<SidecarEnsureJournalEntry> {
        let request = SidecarEnsureJournalEntry {
            body: self,
            idempotency_key: key
                .ok_or_else(|| WireError::Protocol("missing Idempotency-Key".into()))?,
        };
        request.validate_shape()?;
        Ok(request)
    }
}

impl SidecarEnsureJournalEntry {
    pub fn http_body(&self) -> &SidecarEnsureHttpBody {
        &self.body
    }
    pub fn idempotency_key(&self) -> &IdempotencyKey {
        &self.idempotency_key
    }
    pub fn events(&self) -> Vec<&Event> {
        let b = &self.body;
        b.create_event
            .iter()
            .chain(&b.main_strand_event)
            .chain(&b.context_attach_event)
            .chain(b.mls_genesis_submission.iter().map(|s| &s.event))
            .chain(&b.audience_confirm_event)
            .chain(b.permission_set_events.iter().flatten())
            .collect()
    }
    pub fn target(&self) -> Result<RealmId> {
        match (
            &self.body.realm_id,
            &self.body.create_event,
            &self.body.main_strand_event,
        ) {
            (Some(id), None, None) => Ok(id.clone()),
            (None, Some(create), Some(main)) => {
                validate_founding_unit(create, main)?;
                Ok(RealmId::from_event_id(&create.event_id))
            }
            _ => Err(WireError::Protocol(
                "Sidecar requires one existing Realm or both founding events".into(),
            )),
        }
    }
    pub fn validate_shape(&self) -> Result<()> {
        let realm_id = self.target()?;
        let b = &self.body;
        let events = self.events();
        let scope = ScopeRef::Realm { realm_id };
        if b.confirmed_agent_claim_requests.is_some()
            != (b.claim_confirmed_agent_keypackages == Some(true))
        {
            return Err(WireError::Protocol(
                "Sidecar claim requires signed endpoint requests".into(),
            ));
        }
        if let Some(claims) = &b.confirmed_agent_claim_requests {
            if claims.is_empty()
                || claims.iter().enumerate().any(|(i, c)| {
                    c.intended_scope != scope
                        || c.target_agent_id.is_none()
                        || c.validate_shape().is_err()
                        || claims[..i].iter().any(|prior| {
                            prior.claim_request_token == c.claim_request_token
                                || prior.target_agent_verification_method
                                    == c.target_agent_verification_method
                        })
                })
            {
                return Err(WireError::Protocol("invalid Sidecar Agent claims".into()));
            }
        }
        if (events.is_empty() && b.claim_confirmed_agent_keypackages != Some(true))
            || b.permission_set_events.as_ref().is_some_and(|v| {
                v.is_empty() || v.iter().any(|e| e.kind != EventKind::SidecarPermissionSet)
            })
            || b.context_attach_event
                .as_ref()
                .is_some_and(|e| e.kind != EventKind::SidecarContextAttach)
            || b.mls_genesis_submission
                .as_ref()
                .is_some_and(|s| s.event.kind != EventKind::MlsGenesis)
            || b.audience_confirm_event
                .as_ref()
                .is_some_and(|e| e.kind != EventKind::SidecarAudienceConfirm)
            || events.iter().enumerate().any(|(i, e)| {
                e.actor_id != events[0].actor_id
                    || e.actor_id.as_account_id().is_none()
                    || e.executed_by.is_some()
                    || e.applet_id.is_some()
                    || ((i > 0 || b.create_event.is_none()) && e.scope_ref != scope)
                    || events[..i].iter().any(|prior| prior.event_id == e.event_id)
            })
        {
            return Err(WireError::Protocol(
                "invalid Sidecar owner, target, or ordered slots".into(),
            ));
        }
        Ok(())
    }
}

/// The immutable primary discussion has no title, lifecycle fields or other tracks.
pub fn main_strand(
    realm_id: RealmId,
    owner: ActorId,
    created_at: arkret_canonical::Timestamp,
) -> Strand {
    Strand {
        id: None,
        schema: Strand::SCHEMA.to_owned(),
        realm_id,
        tracks: [(
            STRAND_TRACK_NAME_DISCUSSION.to_owned(),
            StrandTrack {
                is_primary: Some(true),
                ..Default::default()
            },
        )]
        .into(),
        created_by: owner,
        created_at,
        schema_refs: None,
        agent_participation: None,
        metadata: None,
        encrypted_metadata: None,
        topic: None,
        chat_rank: None,
        content: None,
        encrypted_content: None,
        state: None,
        state_changed_at: None,
        stage: None,
        stage_changed_at: None,
        updated_by: None,
        updated_at: None,
        synthesis_revision: None,
    }
}

/// Used on both the submission and the accepted history. Authentication remains
/// the responsibility of the signature and admission layers.
pub fn validate_founding_unit(create: &Event, main: &Event) -> Result<()> {
    let realm_id = RealmId::from_event_id(&create.event_id);
    let genesis: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&create.payload)?)?;
    genesis.object.validate()?;
    let mut expected = main_strand(realm_id.clone(), create.actor_id.clone(), main.created_at);
    if main
        .payload
        .get("object")
        .and_then(|object| object.pointer("/tracks/discussion/enabled"))
        .is_some()
    {
        expected
            .tracks
            .get_mut(STRAND_TRACK_NAME_DISCUSSION)
            .expect("main discussion")
            .enabled = Some(true);
    }
    if !create.is_sidecar_genesis()
        || main.kind != EventKind::StrandCreate
        || create
            .actor_id
            .as_account_id()
            .is_none_or(|a| a.station_id != genesis.object.governance_station_id)
        || create.actor_id != main.actor_id
        || create.executed_by.is_some()
        || main.executed_by.is_some()
        || create.applet_id.is_some()
        || main.applet_id.is_some()
        || create.scope_ref != ScopeRef::RealmGenesis
        || main.scope_ref
            != (ScopeRef::Realm {
                realm_id: realm_id.clone(),
            })
        || main.payload.len() != 1
        || main.payload.get("object") != Some(&serde_json::to_value(expected)?)
    {
        return Err(WireError::Protocol(
            "invalid private Realm and main Strand founding unit".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum SidecarEnsureResponseBody {
    Committed {
        sidecar_view: Box<SidecarView>,
        claimed_agent_keypackages: Vec<arkret_models_crypto::KeyPackagesClaimResponseBody>,
        committed_event_refs: Vec<CommittedEventRef>,
    },
    Duplicate {
        sidecar_view: Box<SidecarView>,
        claimed_agent_keypackages: Vec<arkret_models_crypto::KeyPackagesClaimResponseBody>,
        committed_event_refs: Vec<CommittedEventRef>,
    },
    Existing {
        sidecar_view: Box<SidecarView>,
        claimed_agent_keypackages: Vec<arkret_models_crypto::KeyPackagesClaimResponseBody>,
    },
}
impl SidecarEnsureResponseBody {
    pub fn validate_for_request(&self, request: &SidecarEnsureJournalEntry) -> Result<()> {
        request.validate_shape()?;
        let (view, claims, refs) = match self {
            Self::Committed {
                sidecar_view,
                claimed_agent_keypackages,
                committed_event_refs,
            }
            | Self::Duplicate {
                sidecar_view,
                claimed_agent_keypackages,
                committed_event_refs,
            } => (
                sidecar_view,
                claimed_agent_keypackages,
                Some(committed_event_refs),
            ),
            Self::Existing {
                sidecar_view,
                claimed_agent_keypackages,
            } => (sidecar_view, claimed_agent_keypackages, None),
        };
        view.validate()?;
        let events = request.events();
        let target = request.target()?;
        let expected = request
            .body
            .confirmed_agent_claim_requests
            .as_deref()
            .unwrap_or_default();
        if claims.len() != expected.len()
            || claims
                .iter()
                .zip(expected)
                .any(|(result, original)| result.validate_for_request(original).is_err())
        {
            return Err(WireError::Protocol(
                "Sidecar claim receipt does not bind its original".into(),
            ));
        }
        if (!claims.is_empty() && request.body.claim_confirmed_agent_keypackages != Some(true))
            || events.first().is_some_and(|e| {
                e.actor_id.as_account_id() != Some(&view.sidecar.controller_account_id)
            })
            || ((refs.is_some() || request.body.realm_id.is_some()) && view.sidecar.id != target)
        {
            return Err(WireError::Protocol(
                "Sidecar result differs from owner, realm or requested claims".into(),
            ));
        }
        if let Some(create) = &request.body.create_event {
            let payload: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
                serde_json::from_value(serde_json::to_value(&create.payload)?)?;
            if payload.object.source_realm_id.as_ref() != Some(&view.sidecar.source_realm_id) {
                return Err(WireError::Protocol("Sidecar project differs".into()));
            }
        }
        if let Some(refs) = refs {
            if refs.len() != events.len() || refs.is_empty() {
                return Err(WireError::Protocol("Sidecar receipt length differs".into()));
            }
            let start = if request.body.create_event.is_some() {
                0
            } else {
                refs[0].stream_position
            };
            for (i, (r, e)) in refs.iter().zip(events).enumerate() {
                if r.event_id != e.event_id
                    || r.stream_ref != e.stream_ref()?
                    || Some(r.stream_position) != start.checked_add(i as u64)
                {
                    return Err(WireError::Protocol("Sidecar receipt order differs".into()));
                }
            }
        }
        Ok(())
    }
}
