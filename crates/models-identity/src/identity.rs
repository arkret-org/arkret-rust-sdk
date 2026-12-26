use std::collections::BTreeMap;

use arkret_wire::{Did, Result, WireError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Closed DID method name used by method-adapter dispatch.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DidMethodName {
    Webvh,
}

impl DidMethodName {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webvh => "webvh",
        }
    }
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebvhRegistrationOperation {
    pub did: Did,
    pub did_method: DidMethodName,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub sequence: Option<u64>,
    pub operation: BTreeMap<String, Value>,
}

impl WebvhRegistrationOperation {
    pub fn validate(&self) -> Result<()> {
        if self.did.method() != self.did_method.as_str()
            || self
                .sequence
                .is_some_and(|n| !(1..=9_007_199_254_740_991).contains(&n))
        {
            return Err(WireError::Protocol(
                "invalid did:webvh registration operation".into(),
            ));
        }
        Ok(())
    }
}

/// Complete method-native history for local verification of a WebVH authority.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebvhHistory {
    pub did: Did,
    pub entries: Vec<Value>,
}
