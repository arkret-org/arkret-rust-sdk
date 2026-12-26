//! Authenticated, same-station hosting of the human registration anchor.
//! The recipient still verifies the native history and the account binding.
use arkret_canonical::Timestamp;
use arkret_models_identity::{IdentityCreationOperationStatus, PrincipalRegistrationAnchor};
use arkret_wire::{Did, DidCoreId, Result, WireError};
use serde::{Deserialize, Serialize};

pub const WEBVH_ADMIT_PATH: &str = "/_coland/account-authority/webvh/admit";
pub const WEBVH_READ_PATH: &str = "/_coland/account-authority/webvh/read";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebvhAdmitRequest {
    pub account_authority_id: DidCoreId,
    pub anchor: PrincipalRegistrationAnchor,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebvhReadRequest {
    pub account_authority_id: DidCoreId,
    pub did: Did,
}

/// A replay or lookup returns the same original acceptance time and material.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebvhReceipt {
    pub status: IdentityCreationOperationStatus,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    pub anchor: PrincipalRegistrationAnchor,
}

impl WebvhReceipt {
    pub fn validate_for_request(&self, request: &WebvhAdmitRequest) -> Result<()> {
        if self.anchor != request.anchor {
            return Err(WireError::Protocol(
                "Station admitted a different registration anchor".into(),
            ));
        }
        self.anchor.validate()
    }

    pub fn validate_for_read(&self, request: &WebvhReadRequest) -> Result<()> {
        if self.status != IdentityCreationOperationStatus::Duplicate
            || self.anchor.did() != &request.did
        {
            return Err(WireError::Protocol(
                "Station did not return the requested stored registration".into(),
            ));
        }
        self.anchor.validate()
    }
}
