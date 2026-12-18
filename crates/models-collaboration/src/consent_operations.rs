//! Holder-private consent self-management request/outcome DTOs.
//!
//! The consent state itself is a current state serialized by the current
//! governance Station. Replacement carries one caller-signed Event through
//! the single Event submission DTO; the Station submits those exact bytes and
//! never co-signs, rebuilds or synthesizes the Event.

use arkret_canonical::Timestamp;
use arkret_models_kernel::events_payloads::consent::ConsentPeer;
use arkret_wire::{
    AccountId, ConsentRequestScope, ConsentScope, CurrentRevision, Result, WireError,
};
use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentView {
    pub peer: ConsentPeer,
    pub permission_scopes: Vec<ConsentScope>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub updated_at: Timestamp,
    pub revision: CurrentRevision,
}
impl ConsentView {
    pub fn validate(&self) -> Result<()> {
        if self.permission_scopes.len() > 4
            || self
                .permission_scopes
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(WireError::Protocol(
                "Consent summary scopes require canonical unique order".into(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPage {
    pub consents: Vec<ConsentView>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}
impl ConsentPage {
    pub fn validate(&self) -> Result<()> {
        arkret_wire::cursor::validate_page_boundary(
            self.consents.len(),
            200,
            self.has_more,
            self.next_cursor.as_deref(),
        )?;
        let mut previous: Option<Vec<u8>> = None;
        for consent in &self.consents {
            consent.validate()?;
            let peer = arkret_canonical::canonical_json_bytes(&consent.peer)?;
            if previous.as_ref().is_some_and(|value| value >= &peer) {
                return Err(WireError::Protocol(
                    "Consent page peers are not in unique canonical UTF-8 order".into(),
                ));
            }
            previous = Some(peer);
        }
        arkret_wire::cursor::validate_self_read_page_bytes(self)?;
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// consent-operations.schema.json#/$defs/consent_request_request_body.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentRequestRequestBody {
    pub holder_account_id: AccountId,
    pub consent_scope: ConsentRequestScope,
}

impl ConsentRequestRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.holder_account_id.validate()?;
        Ok(())
    }
}

/// One-hop request from the authenticated requester's hosting Station.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConsentRequestBody {
    pub requester_actor_id: arkret_wire::ActorId,
    pub holder_account_id: AccountId,
    pub consent_scope: ConsentRequestScope,
}

impl PeerConsentRequestBody {
    pub fn request(&self) -> ConsentRequestRequestBody {
        ConsentRequestRequestBody {
            holder_account_id: self.holder_account_id.clone(),
            consent_scope: self.consent_scope,
        }
    }
}

/// Constant anti-enumeration response. Missing holder, denial, rate-limit drop
/// and quarantine acceptance all return this exact shape.
// Field declaration order is byte-for-byte the properties order of
// consent-operations.schema.json#/$defs/consent_request_response_body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentRequestResponseBody {
    pub accepted_for_processing: bool,
}

impl ConsentRequestResponseBody {
    #[must_use]
    pub const fn accepted() -> Self {
        Self {
            accepted_for_processing: true,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self.accepted_for_processing {
            return Err(WireError::Protocol(
                "consent request outcome is pinned to accepted_for_processing = true".to_owned(),
            ));
        }
        Ok(())
    }
}

include!("generated/consent_operations_contracts.rs");

pub use crate::call_invitation::{
    ConsentCurrentReadProof, ConsentCurrentReadRequestBody, ConsentCurrentReadResponseBody,
    ConsentCurrentReadState, ConsentCurrentSelector, ConsentCurrentSelectorKind, CurrentConsent,
    HumanSelfConsentCurrentReadResponseBody, SelfConsentCurrentReadResponseBody,
};

impl ConsentValue {
    pub fn validate(&self) -> Result<()> {
        arkret_models_kernel::events_payloads::consent::validate_permissions(&self.permissions)
    }
}
