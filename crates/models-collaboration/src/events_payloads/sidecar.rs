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
// object. `version` 1 opens the chain and carries no predecessor; every later
// version names the attach Event it supersedes.
// Field declaration order is byte-for-byte the properties order of
// event-payload.schema.json#/$defs/sidecar_context_attach_payload.

impl SidecarContextAttachPayload {
    /// The schema's version/predecessor conditional: the opening version has
    /// no predecessor, and every later version must name one.
    pub fn validate(&self) -> Result<()> {
        if self.version == 0 {
            return Err(WireError::Protocol(
                "Sidecar context attach version starts at 1".to_owned(),
            ));
        }
        if (self.version == 1) != self.predecessor_event_ref.is_none() {
            return Err(WireError::Protocol(
                "Sidecar context attach carries a predecessor for exactly every version after the first"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

include!("generated/sidecar_contracts.rs");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SidecarSoloBeginPayload {
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub expected_audience_revision: u64,
}

impl SidecarExchangeControlPayload {
    pub fn strand_context(&self) -> SidecarContextRef {
        SidecarContextRef::Strand {
            strand_id: self.strand_id.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.plaintext_control.is_some() == self.encrypted_payload.is_some()
            || self.plaintext_control.is_some() != self.audience_revision.is_some()
            || self.plaintext_control.is_some() != self.participant_authority_digest.is_some()
        {
            return Err(WireError::Protocol(
                "a Sidecar exchange carries exactly one control representation".into(),
            ));
        }
        if let Some(control) = &self.plaintext_control {
            control.validate_shape()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SidecarAudienceConfirmPayload {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<String>)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::optional_uint64_decimal"
    )]
    pub epoch: Option<u64>,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub expected_audience_revision: u64,
    pub participant_authority: crate::sidecar::SidecarParticipantAuthorityPreimage,
    pub participant_authority_digest: arkret_wire::Hash,
    pub encryption_mode: crate::sidecar::SidecarEncryptionMode,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub genesis_event_ref: Option<EventId>,
}

impl SidecarAudienceConfirmPayload {
    pub fn validate(&self) -> Result<()> {
        let solo = self.participant_authority.mode == crate::sidecar::SidecarAudienceMode::Solo;
        let mls = self.encryption_mode == crate::sidecar::SidecarEncryptionMode::MlsRequired;
        if solo != self.epoch.is_some() || (solo && !mls) || mls != self.genesis_event_ref.is_some()
        {
            return Err(WireError::Protocol(
                "invalid Sidecar audience MLS evidence".into(),
            ));
        }
        if self.participant_authority.digest()? != self.participant_authority_digest {
            return Err(WireError::Protocol(
                "Sidecar audience confirmation differs from its signed authority".into(),
            ));
        }
        Ok(())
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SidecarEndpointConfirmPayload {
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub admission_generation: u64,
    pub endpoint: arkret_wire::EndpointId,
    pub authorization_event_ref: EventId,
    pub audience_event_ref: EventId,
}

impl SidecarEndpointConfirmPayload {
    pub fn validate(&self) -> Result<()> {
        if !matches!(self.endpoint, arkret_wire::EndpointId::AgentRuntime { .. }) {
            return Err(WireError::Protocol(
                "Sidecar confirmation requires the signed runtime endpoint".into(),
            ));
        }
        Ok(())
    }
}
