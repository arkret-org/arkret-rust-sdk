//! Event wire schema artifact counterparts.

use arkret_wire::{AccountStatusRecordId, CommittedEventRef, Event, EventId};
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

/// Counterpart for
/// `spec/v1/artifacts/schemas/erasure-verification-stub.schema.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct VerificationStubSubject {
    pub kind: String,
    pub subject_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct VerificationStubScope {
    pub storage_boundary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_id: Option<RealmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_refs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_policy_id: Option<PolicyId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_scope: Option<String>,
}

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
#[serde(deny_unknown_fields)]
pub struct VerificationStub {
    pub stub_schema: String,
    pub trigger: ErasureTrigger,
    pub subject: VerificationStubSubject,
    pub scope: VerificationStubScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_digest: Option<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_digests: Option<Vec<Hash>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_ref: Option<CommittedEventRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redaction_authorization_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_hold_ref: Option<LegalHoldRef>,
    pub receipt_id: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub completed_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(untagged)]
pub enum LegalHoldRef {
    PolicyId(PolicyId),
    Hash(Hash),
}
