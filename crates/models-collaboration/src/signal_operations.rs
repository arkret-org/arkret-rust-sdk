//! Transient Signal submission requests and results.

use arkret_canonical::Timestamp;
use arkret_wire::{ErrorCode, Hash, ReasonCode, ScopeRef, SignalEnvelope};
use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalBatchSubmitRequestBody {
    pub signals: Vec<SignalEnvelope>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(remote = "Self", untagged, deny_unknown_fields)]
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
        reason_code: SignalRejectionReason,
    },
}

/// The closed per-envelope failure vocabulary of a successful batch response.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignalRejectionReason {
    SignalClassDenied,
    ProofInvalid,
    SignalTtlOutOfRange,
    ParamInvalid,
    SignalPlaintextForbidden,
    MlsGovernanceBindingStale,
    SignalScopeRateLimited,
    SignalDeliveryUnavailable,
}

impl SignalRejectionReason {
    pub fn error_code(self) -> ErrorCode {
        match self {
            Self::SignalClassDenied => ErrorCode::CapabilityDenied,
            Self::ProofInvalid => ErrorCode::SignatureInvalid,
            Self::SignalTtlOutOfRange | Self::ParamInvalid => ErrorCode::InvalidRequest,
            Self::SignalPlaintextForbidden | Self::MlsGovernanceBindingStale => {
                ErrorCode::FailedPrecondition
            }
            Self::SignalScopeRateLimited => ErrorCode::RateLimited,
            Self::SignalDeliveryUnavailable => ErrorCode::TemporarilyUnavailable,
        }
    }

    pub fn reason_code(self) -> ReasonCode {
        match self {
            Self::SignalClassDenied => ReasonCode::SignalClassDenied,
            Self::ProofInvalid => ReasonCode::ProofInvalid,
            Self::SignalTtlOutOfRange => ReasonCode::SignalTtlOutOfRange,
            Self::ParamInvalid => ReasonCode::ParamInvalid,
            Self::SignalPlaintextForbidden => ReasonCode::SignalPlaintextForbidden,
            Self::MlsGovernanceBindingStale => ReasonCode::MlsGovernanceBindingStale,
            Self::SignalScopeRateLimited => ReasonCode::SignalScopeRateLimited,
            Self::SignalDeliveryUnavailable => ReasonCode::SignalDeliveryUnavailable,
        }
    }
}

impl SignalBatchItemOutcome {
    pub fn rejected(
        scope_ref: ScopeRef,
        envelope_digest: Hash,
        reason_code: SignalRejectionReason,
    ) -> Self {
        Self::Rejected {
            accepted: false,
            scope_ref,
            envelope_digest,
            error_code: reason_code.error_code().as_str().to_owned(),
            reason_code,
        }
    }

    fn valid_pair(&self) -> bool {
        match self {
            Self::Accepted { accepted, .. } => *accepted,
            Self::Rejected {
                accepted,
                error_code,
                reason_code,
                ..
            } => !accepted && error_code == reason_code.error_code().as_str(),
        }
    }
}

impl Serialize for SignalBatchItemOutcome {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.valid_pair() {
            return Err(serde::ser::Error::custom("invalid Signal outcome pair"));
        }
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for SignalBatchItemOutcome {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        if !value.valid_pair() {
            return Err(serde::de::Error::custom("invalid Signal outcome pair"));
        }
        Ok(value)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalBatchSubmitResponseBody {
    pub outcomes: Vec<SignalBatchItemOutcome>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub server_received_at: Timestamp,
}

impl SignalBatchSubmitResponseBody {
    pub fn validate_for(&self, batch: &SignalBatchSubmitRequestBody) -> arkret_wire::Result<()> {
        if self.outcomes.len() != batch.signals.len() || !(1..=64).contains(&self.outcomes.len()) {
            return Err(arkret_wire::WireError::Protocol(
                "Signal batch outcome count mismatch".into(),
            ));
        }
        for (item, envelope) in self.outcomes.iter().zip(&batch.signals) {
            let (SignalBatchItemOutcome::Accepted {
                scope_ref,
                envelope_digest,
                ..
            }
            | SignalBatchItemOutcome::Rejected {
                scope_ref,
                envelope_digest,
                ..
            }) = item;
            if !item.valid_pair()
                || *scope_ref != envelope.scope_ref
                || *envelope_digest != envelope.envelope_digest()?
            {
                return Err(arkret_wire::WireError::Protocol(
                    "Signal batch outcome does not match the submitted envelope".into(),
                ));
            }
        }
        Ok(())
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_results_preserve_order_and_the_closed_error_dictionary() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/signal-batch-results-fixture.json",
        )
        .unwrap();
        let request: SignalBatchSubmitRequestBody =
            serde_json::from_value(fixture["request"].clone()).unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let response =
                serde_json::from_value::<SignalBatchSubmitResponseBody>(case["response"].clone());
            assert_eq!(
                response.is_ok(),
                case["schema_valid"],
                "{}",
                case["case_id"]
            );
            if let Ok(response) = response {
                assert_eq!(
                    response.validate_for(&request).is_ok(),
                    case["binding_valid"],
                    "{}",
                    case["case_id"]
                );
            }
        }
        let envelope = &request.signals[0];
        for pair in fixture["item_results"].as_array().unwrap() {
            let reason: SignalRejectionReason =
                serde_json::from_value(pair["reason_code"].clone()).unwrap();
            let outcome = SignalBatchItemOutcome::rejected(
                envelope.scope_ref.clone(),
                envelope.envelope_digest().unwrap(),
                reason,
            );
            let mut wire = serde_json::to_value(outcome).unwrap();
            assert_eq!(wire["error_code"], pair["error_code"]);
            assert_eq!(wire["reason_code"], pair["reason_code"]);
            assert_eq!(
                reason.reason_code().as_str(),
                pair["reason_code"].as_str().unwrap()
            );
            wire["error_code"] = serde_json::json!("internal_error");
            assert!(serde_json::from_value::<SignalBatchItemOutcome>(wire.clone()).is_err());
            wire["error_code"] = pair["error_code"].clone();
            wire.as_object_mut().unwrap().remove("reason_code");
            assert!(serde_json::from_value::<SignalBatchItemOutcome>(wire).is_err());
        }
    }
}
