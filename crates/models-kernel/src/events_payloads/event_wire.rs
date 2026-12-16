//! Event wire schema artifact counterparts.

use arkret_wire::{AccountStatusRecordId, Event, EventId};
use serde::de::DeserializeOwned;

use crate::internal_prelude::*;

/// Decode payload bytes only after the enclosing model has proved the Event's
/// exact kind. This crate-private boundary exists because the payload model
/// crate cannot depend on the higher-level `arkret-event-draft` binding crate.
pub(crate) fn decode_payload_after_kind_validation<T: DeserializeOwned>(
    event: &Event,
) -> Result<T> {
    serde_json::from_value(Value::Object(event.payload.clone().into_iter().collect()))
        .map_err(Into::into)
}

pub use arkret_models_crypto::encrypted_envelope::{
    EncryptedEnvelope, EncryptedEnvelopeEncryptionContext, EncryptedEnvelopeRoutingContext,
    EventContentPreEncryptionHeader, EventContentRoutingContext, base64url_token,
    content_type_byte, content_type_token, fixed_base64url_token, major_minor_version,
};
pub use arkret_wire::EventProofAudience;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ErasureTrigger {
    Event {
        event_id: EventId,
    },
    AccountStatusRecord {
        account_status_record_id: AccountStatusRecordId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(untagged)]
pub enum LegalHoldRef {
    PolicyId(PolicyId),
    Hash(Hash),
}
