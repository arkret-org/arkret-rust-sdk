//! Closed durable recovery transaction DTOs.
//!
//! Producer Events remain immutable producer facts. A recovery request freezes
//! the two signed Events and the current Principal Control Realm stream head;
//! only the governance Station may later create their consecutive
//! [`arkret_wire::StreamCommit`] records. No authority-side protocol carrier or
//! producer-side ordering coordinate is carried here.

use std::collections::HashSet;

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, ActorId, BackupId, BackupSeriesId, Base64UrlString, DeviceId, DidCoreId, DidUrl,
    Event, EventId, EventKind, Hash, MlsGroupId, PolicyId, RealmId, ReceiptId,
    RecoveryCompletionAttestation, RecoverySessionId, Result, SchemaId, SessionGrantRef,
    StreamCommitId, StreamRef, TransactionId, TrustDomainId, WireError,
};
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

pub const MAX_SECURITY_TRANSACTION_TTL: SignedDuration = SignedDuration::from_hours(24);
pub const RECOVERY_UNIT_EVENT_COUNT: usize = 2;

/// Counterpart: `security-transaction.schema.json#/$defs/recovery_create_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryCreateResponseBody {
    pub transaction_id: TransactionId,
    #[serde(with = "recovery_kind")]
    pub kind: SecurityTransactionKind,
    pub account_id: AccountId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub completion_attestation: RecoveryCompletionAttestation,
}

impl RecoveryCreateResponseBody {
    #[must_use]
    pub fn from_completion(completion: &RecoveryTransactionCompletion) -> Self {
        Self {
            transaction_id: completion.transaction_id.clone(),
            kind: completion.kind,
            account_id: completion.account_id.clone(),
            created_at: completion.created_at,
            completion_attestation: completion.completion_attestation.clone(),
        }
    }

    /// Reconstruct and structurally verify the full [`RecoveryTransactionCompletion`]
    /// against the caller's signed [`RecoveryTransactionCreateRequestBody`],
    /// rejecting any `account_id`, `transaction_id`, `recovery_session_id`,
    /// `terminal_receipt_digest`, or PCR event-pair mismatch.
    pub fn into_verified_completion(
        self,
        request: &RecoveryTransactionCreateRequestBody,
    ) -> Result<RecoveryTransactionCompletion> {
        let completion = RecoveryTransactionCompletion {
            transaction_id: self.transaction_id,
            kind: self.kind,
            account_id: self.account_id,
            created_at: self.created_at,
            recovery_receipt: request.recovery_receipt.clone(),
            completion_attestation: self.completion_attestation,
        };
        completion.validate_for_request(request)?;
        Ok(completion)
    }
}

/// Counterpart:
/// `security-transaction.schema.json#/$defs/security_transaction_create_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SecurityTransactionCreateResponseBody {
    Recovery(Box<RecoveryCreateResponseBody>),
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTransactionKind {
    Recovery,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryIdentityModel {
    PcrPolicy,
}
impl SecurityTransaction {
    pub fn transaction_id(&self) -> &TransactionId {
        match self {
            Self::Recovery(value) => &value.transaction_id,
        }
    }
    pub fn account_id(&self) -> &AccountId {
        match self {
            Self::Recovery(value) => &value.account_id,
        }
    }
    pub fn validate_structural(&self) -> Result<()> {
        match self {
            Self::Recovery(value) => value.validate_structural(),
        }
    }
}

impl RecoveryTransactionCreateRequestBody {
    pub fn new(recovery_receipt: RecoveryReceipt) -> Result<Self> {
        let value = Self {
            kind: SecurityTransactionKind::Recovery,
            recovery_receipt,
        };
        value.validate()?;
        Ok(value)
    }
    pub fn validate(&self) -> Result<()> {
        if self.kind != SecurityTransactionKind::Recovery
            || self.recovery_receipt.outcome != RecoveryReceiptOutcome::Completed
        {
            return protocol("Recovery create requires the sole completed signed receipt");
        }
        self.recovery_receipt.validate()
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SecurityTransactionCreateRequestBody {
    Recovery(RecoveryTransactionCreateRequestBody),
}

impl SecurityTransactionCreateRequestBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Recovery(value) => value.validate(),
        }
    }
    pub fn transaction_id(&self) -> &TransactionId {
        match self {
            Self::Recovery(value) => &value.recovery_receipt.transaction_id,
        }
    }
}

impl RecoveryTransactionCompletion {
    pub fn validate_structural(&self) -> Result<()> {
        let receipt = &self.recovery_receipt;
        let completion = &self.completion_attestation;
        receipt.validate()?;
        completion.validate_structural()?;
        let [reanchor, authorize] = &receipt.recovery_unit.events;
        if self.kind != SecurityTransactionKind::Recovery
            || receipt.outcome != RecoveryReceiptOutcome::Completed
            || self.transaction_id != receipt.transaction_id
            || self.account_id != receipt.account_id
            || completion.transaction_id != receipt.transaction_id
            || completion.account_id != receipt.account_id
            || completion.recovery_session_id != receipt.recovery_session_id
            || completion.terminal_receipt_id != receipt.receipt_id
            || completion.terminal_receipt_digest != receipt.receipt_digest()?
            || completion.replacement_device_id != receipt.new_device_id
            || completion.new_device_generation != receipt.new_device_generation
            || completion.completed_at < receipt.completed_at
            || self.created_at != completion.completed_at
            || completion.reanchor_event_ref.event_id != reanchor.event.event_id
            || completion.device_authorization_event_ref.event_id != authorize.event.event_id
            || completion.reanchor_event_ref.stream_ref
                != (StreamRef::Realm {
                    realm_id: reanchor.event.require_realm_id()?,
                })
        {
            return protocol(
                "Recovery completion changed the exact signed receipt or native Event binding",
            );
        }
        Ok(())
    }
    pub fn validate_for_request(
        &self,
        request: &RecoveryTransactionCreateRequestBody,
    ) -> Result<()> {
        self.validate_structural()?;
        request.validate()?;
        if !canonical_equal(&self.recovery_receipt, &request.recovery_receipt)? {
            return protocol("Recovery response changed the full signed receipt bytes");
        }
        Ok(())
    }
}

pub use arkret_wire::{DeviceRevokeApproval, DeviceRevokeApprovalRequestBody};

pub use crate::RecoverySessionProofSummary as RecoveryProofSummary;

include!("generated/security_transaction_contracts.rs");

#[cfg(test)]
mod tests;

arkret_wire::wire_enum_subset!(recovery_kind, super::SecurityTransactionKind, Recovery);

mod confirmation;
pub use confirmation::*;
