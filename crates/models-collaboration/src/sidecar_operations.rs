//! Single-request home Station creation and initial private context binding.

pub use arkret_wire::SidecarContextRef;
use arkret_wire::{
    CommittedEventRef, Event, EventId, EventKind, IdempotencyKey, RealmId, Result, ScopeRef,
    WireError,
};
use serde::{Deserialize, Serialize};

use crate::agent_operations::SidecarView;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SidecarEnsureJournalEntry {
    pub idempotency_key: IdempotencyKey,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type=serde_json::Value)))]
    pub create_event: Event,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type=serde_json::Value)))]
    pub main_strand_event: Event,
}

// The journal retains request identity independently of the canonical HTTP
// entity. Never serialize a journal entry as the entity or accept its header
// inside the entity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SidecarEnsureHttpBody {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type=serde_json::Value)))]
    pub create_event: Event,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type=serde_json::Value)))]
    pub main_strand_event: Event,
}
impl SidecarEnsureJournalEntry {
    pub fn http_body(&self) -> SidecarEnsureHttpBody {
        SidecarEnsureHttpBody {
            create_event: self.create_event.clone(),
            main_strand_event: self.main_strand_event.clone(),
        }
    }
}
impl SidecarEnsureHttpBody {
    pub fn into_submission(self, key: Option<IdempotencyKey>) -> Result<SidecarEnsureJournalEntry> {
        Ok(SidecarEnsureJournalEntry {
            create_event: self.create_event,
            main_strand_event: self.main_strand_event,
            idempotency_key: key
                .ok_or_else(|| WireError::Protocol("missing Idempotency-Key".into()))?,
        })
    }
}

impl SidecarEnsureJournalEntry {
    pub fn idempotency_key(&self) -> &IdempotencyKey {
        &self.idempotency_key
    }

    /// Both signed originals must address a single new stream with one owner.
    pub fn validate_shape(&self) -> Result<()> {
        let create = &self.create_event;
        let main = &self.main_strand_event;
        let realm_id = RealmId::from_event_id(&create.event_id);
        let genesis: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
            serde_json::from_value(serde_json::to_value(&create.payload)?)?;
        genesis.object.validate()?;
        let strand: crate::events_payloads::StrandCreatePayload =
            serde_json::from_value(serde_json::to_value(&main.payload)?)?;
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
            || strand.object.realm_id != realm_id
            || strand.object.id.is_some()
            || strand.participant_authority_digest.is_some()
            || strand.audience_revision.is_some()
        {
            return Err(WireError::Protocol(
                "invalid private Realm and main Strand founding unit".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum SidecarEnsureResponseBody {
    Committed {
        committed_event_refs: [CommittedEventRef; 2],
    },
    Duplicate {
        committed_event_refs: [CommittedEventRef; 2],
    },
    Existing {
        existing: Box<SidecarView>,
    },
}

impl SidecarEnsureResponseBody {
    pub fn validate_for_request(&self, request: &SidecarEnsureJournalEntry) -> Result<()> {
        request.validate_shape()?;
        match self {
            Self::Committed {
                committed_event_refs,
            }
            | Self::Duplicate {
                committed_event_refs,
            } => {
                for (position, (reference, event)) in committed_event_refs
                    .iter()
                    .zip([&request.create_event, &request.main_strand_event])
                    .enumerate()
                {
                    if reference.stream_ref != event.stream_ref()?
                        || reference.event_id != event.event_id
                        || reference.stream_position != position as u64
                    {
                        return Err(WireError::Protocol(
                            "Sidecar result does not commit the supplied originals in order".into(),
                        ));
                    }
                }
            }
            Self::Existing { existing } => {
                existing.validate()?;
                let payload: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
                    serde_json::from_value(serde_json::to_value(&request.create_event.payload)?)?;
                if request.create_event.actor_id.as_account_id()
                    != Some(&existing.sidecar.controller_account_id)
                    || payload.object.source_realm_id.as_ref()
                        != Some(&existing.sidecar.source_realm_id)
                {
                    return Err(WireError::Protocol(
                        "Sidecar result does not match owner and project".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

include!("generated/sidecar_operations_contracts.rs");
