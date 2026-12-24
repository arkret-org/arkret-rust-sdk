//! Transient Signal submission requests and results.

use arkret_canonical::Timestamp;
use arkret_wire::{Hash, ScopeRef, SignalEnvelope};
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
        #[serde(deserialize_with = "accepted_flag")]
        accepted: bool,
        scope_ref: ScopeRef,
        envelope_digest: Hash,
    },
    Rejected {
        #[serde(deserialize_with = "rejected_flag")]
        accepted: bool,
        scope_ref: ScopeRef,
        envelope_digest: Hash,
        error_code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde(
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        reason_code: Option<String>,
    },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalBatchSubmitResponseBody {
    pub outcomes: Vec<SignalBatchItemOutcome>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub server_received_at: Timestamp,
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
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub server_received_at: Option<Timestamp>,
}

fn accepted_flag<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    if bool::deserialize(d)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom("missing Signal rejection code"))
    }
}
fn rejected_flag<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    if bool::deserialize(d)? {
        Err(serde::de::Error::custom(
            "accepted Signal has a rejection code",
        ))
    } else {
        Ok(false)
    }
}
