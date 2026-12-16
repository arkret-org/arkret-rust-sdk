//! Transient Signal submission requests and results.

use arkret_wire::{Hash, ScopeRef, SignalEnvelope};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalBatchSubmitRequestBody {
    pub signals: Vec<SignalEnvelope>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum SignalBatchItemOutcome {
    Accepted {
        accepted: bool,
        scope_ref: ScopeRef,
        envelope_digest: Hash,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dispatched_recipient_count: Option<u64>,
    },
    Rejected {
        accepted: bool,
        scope_ref: ScopeRef,
        envelope_digest: Hash,
        error_code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason_code: Option<String>,
    },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalBatchSubmitResponseBody {
    #[serde(rename = "outcomes")]
    pub results: Vec<SignalBatchItemOutcome>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub server_received_at: DateTime<Utc>,
}

/// Local projection of an accepted batch item plus its batch timestamp.
/// The transport response is always SignalBatchSubmitResponseBody.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalSubmitResponseBody {
    pub accepted: bool,
    pub scope_ref: ScopeRef,
    pub envelope_digest: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatched_recipient_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub server_received_at: Option<DateTime<Utc>>,
}
