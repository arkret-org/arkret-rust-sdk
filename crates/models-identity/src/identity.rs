use std::collections::BTreeMap;

use arkret_wire::{Did, Hash, Result, WireError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Closed DID method name used by method-adapter dispatch.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DidMethodName {
    Webvh,
    Web,
}

impl DidMethodName {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webvh => "webvh",
            Self::Web => "web",
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DidOperationSubmitRequestBody {
    pub did: Did,
    pub did_method: DidMethodName,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub previous_event_digest: Option<Hash>,
    pub operation: BTreeMap<String, Value>,
}

impl DidOperationSubmitRequestBody {
    /// Validate wrapper constraints before dispatching the complete native
    /// operation to a DID-method adapter. Controller/update/recovery proof
    /// verification remains entirely method-native.
    pub fn validate(&self) -> Result<()> {
        if self.did_method.as_str() != self.did.method() {
            return Err(WireError::Protocol(format!(
                "DID operation did_method {:?} does not match DID method {:?}",
                self.did_method,
                self.did.method()
            )));
        }
        Ok(())
    }
}
