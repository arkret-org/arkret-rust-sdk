//! Sidecar Event payloads.

use arkret_models_crypto::EncryptedEnvelope;
use arkret_wire::{EventId, Result, WireError};
use serde::{Deserialize, Serialize};

use crate::sidecar_operations::SidecarContextRef;

// Counterpart for
// `event-payload.schema.json#/$defs/sidecar_context_attach_payload`.
//
// Controller-signed versioned attachment of a source Realm context to an
// existing native Sidecar. It creates no Strand and no Relation protocol
// object. `revision` 1 opens the chain and carries no predecessor; every later
// revision names the attach Event it supersedes.
// Field declaration order is byte-for-byte the properties order of
// event-payload.schema.json#/$defs/sidecar_context_attach_payload.

impl SidecarContextAttachPayload {
    /// The schema's revision/predecessor conditional: the opening revision has
    /// no predecessor, and every later revision must name one.
    pub fn validate(&self) -> Result<()> {
        if self.revision == 0 {
            return Err(WireError::Protocol(
                "Sidecar context attach revision starts at 1".to_owned(),
            ));
        }
        if (self.revision == 1) != self.predecessor_event_ref.is_none() {
            return Err(WireError::Protocol(
                "Sidecar context attach carries a predecessor for exactly every revision after the first"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

include!("generated/sidecar_contracts.rs");

impl SidecarExchangeControlPayload {
    pub fn strand_context(&self) -> SidecarContextRef {
        SidecarContextRef::Strand {
            strand_id: self.strand_id.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.encrypted_payload.validate()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SidecarPermissionSetPayload {
    pub agent_account_id: arkret_wire::AccountId,
    pub controller_join_event_id: EventId,
    pub agent_join_event_id: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub admission_generation: u64,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub expected_commit_id: Option<arkret_wire::StreamCommitId>,
    pub reply_allowed: bool,
    pub call_initiate_allowed: bool,
    pub allowed_call_media: crate::call_invitation::CallInvitationMedia,
    pub recording_allowed: bool,
    pub transcription_allowed: bool,
}

impl SidecarPermissionSetPayload {
    pub fn validate(&self) -> Result<()> {
        let media = &self.allowed_call_media;
        if !self.call_initiate_allowed && (media.audio || media.video || media.screen) {
            return Err(WireError::Protocol(
                "disabled Agent call initiation requires empty media permissions".into(),
            ));
        }
        self.agent_account_id.validate()
    }
}
