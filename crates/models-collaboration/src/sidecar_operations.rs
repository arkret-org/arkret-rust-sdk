//! Single-request home Station creation and initial private context binding.

pub use arkret_wire::SidecarContextRef;
use arkret_wire::{
    CommittedEventRef, Event, EventId, EventKind, IdempotencyKey, Result, ScopeRef, SidecarId,
    WireError,
};
use serde::{Deserialize, Serialize};

use crate::agent_operations::SidecarView;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SidecarEnsureRequestBody {
    pub idempotency_key: IdempotencyKey,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type=serde_json::Value)))]
    pub create_event: Event,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type=serde_json::Value)))]
    pub context_attach_event: Event,
}

impl SidecarEnsureRequestBody {
    pub fn idempotency_key(&self) -> &IdempotencyKey {
        &self.idempotency_key
    }

    /// Both signed originals must address a single new stream with one owner.
    pub fn validate_shape(&self) -> Result<()> {
        let create = &self.create_event;
        let attach = &self.context_attach_event;
        if create.kind != EventKind::SidecarCreate
            || attach.kind != EventKind::SidecarContextAttach
            || create.actor_id.as_account_id().is_none()
            || create.actor_id != attach.actor_id
            || create.executed_by.is_some()
            || attach.executed_by.is_some()
            || create.scope_ref != ScopeRef::SidecarGenesis
            || attach.scope_ref.sidecar_id() != Some(&SidecarId::from_event_id(&create.event_id))
        {
            return Err(WireError::Protocol(
                "Sidecar ensure needs one owner's genesis and attachment".into(),
            ));
        }
        let payload: crate::events_payloads::SidecarCreatePayload =
            serde_json::from_value(serde_json::to_value(&create.payload)?)?;
        payload.validate()?;
        let context: crate::events_payloads::SidecarContextAttachPayload =
            serde_json::from_value(serde_json::to_value(&attach.payload)?)?;
        context.validate()?;
        if context.version != 1 {
            return Err(WireError::Protocol(
                "initial context must begin at version one".into(),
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
    pub fn validate_for_request(&self, request: &SidecarEnsureRequestBody) -> Result<()> {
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
                    .zip([&request.create_event, &request.context_attach_event])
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
                let payload: crate::events_payloads::SidecarCreatePayload =
                    serde_json::from_value(serde_json::to_value(&request.create_event.payload)?)?;
                if request.create_event.actor_id.as_account_id()
                    != Some(&existing.sidecar.controller_account_id)
                    || payload.source_realm_id != existing.sidecar.source_realm_id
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
