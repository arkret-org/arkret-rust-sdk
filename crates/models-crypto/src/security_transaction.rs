//! Closed durable recovery and security-rotation transaction DTOs.
//!
//! Producer Events remain immutable producer facts. A recovery request freezes
//! the two signed Events and the current Principal Control Realm stream head;
//! only the governance Station may later create their consecutive
//! [`arkret_wire::StreamCommit`] records. No authority-side protocol carrier or
//! producer-side ordering coordinate is carried here.

use std::collections::{BTreeSet, HashSet};

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, ActorId, BackupId, BackupSeriesId, Base64UrlString, DeviceId, DidCoreId, DidUrl,
    Event, EventId, EventKind, Hash, MlsGroupId, PolicyId, RealmId, ReceiptId,
    RecoveryCompletionAttestation, RecoverySessionId, Result, SchemaId, SessionGrantRef,
    StreamCommitId, StreamRef, TransactionId, TrustDomainId, WireError,
};
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use crate::KeyBackup;

pub const MAX_SECURITY_TRANSACTION_TTL: SignedDuration = SignedDuration::from_hours(24);
pub const RECOVERY_UNIT_EVENT_COUNT: usize = 2;

pub const SECURITY_ROTATION_STEP_ORDER: [SecurityTransactionStep; 4] = [
    SecurityTransactionStep::Revoke,
    SecurityTransactionStep::UploadNewMaterial,
    SecurityTransactionStep::SwitchAuthoritativePointer,
    SecurityTransactionStep::EraseOldMaterial,
];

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
}

/// Counterpart:
/// `security-transaction.schema.json#/$defs/security_transaction_create_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SecurityTransactionCreateResponseBody {
    Recovery(Box<RecoveryCreateResponseBody>),
    SecurityRotation(Box<SecurityRotationCreateResponseBody>),
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTransactionKind {
    Recovery,
    SecurityRotation,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryIdentityModel {
    PcrPolicy,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupRotationKind {
    SecretStorage,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTransactionStep {
    Revoke,
    UploadNewMaterial,
    SwitchAuthoritativePointer,
    EraseOldMaterial,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecurityTransactionAcceptor {
    Principal { principal_id: DidCoreId },
    Device { device_id: DeviceId },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedSecurityTransactionStep {
    pub acceptor: SecurityTransactionAcceptor,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
}

/// Exact signed producer submission batch frozen for the durable transaction.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedEventUnit {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub request: arkret_wire::EventAdmissionSubmission,
    pub request_digest: Hash,
}

impl PreparedEventUnit {
    pub fn new(
        digest_suite: arkret_canonical::DigestSuite,
        request: arkret_wire::EventAdmissionSubmission,
    ) -> Result<Self> {
        let request_digest = digest_value(digest_suite, &request)?;
        Ok(Self {
            request,
            request_digest,
        })
    }

    pub fn validate(&self) -> Result<()> {
        validate_digest_of(
            "prepared Event request",
            &self.request,
            &self.request_digest,
        )
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupObjectRef {
    pub backup_id: BackupId,
    pub ciphertext_digest: Hash,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupRotationBinding {
    pub backup_kind: BackupRotationKind,
    pub previous_series_id: BackupSeriesId,
    pub new_series_id: BackupSeriesId,
    pub new_backups: Vec<BackupObjectRef>,
    pub active_series_event_id: EventId,
    pub old_backups: Vec<BackupObjectRef>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupRotationPlan {
    pub binding: BackupRotationBinding,
    pub new_backup_envelopes: Vec<KeyBackup>,
    pub active_series_unit: PreparedEventUnit,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRotationPlan {
    pub revoke_unit: PreparedEventUnit,
    pub new_secret_commitment: Hash,
    pub backup_rotations: Vec<BackupRotationPlan>,
    pub erase_confirmation_digest: Hash,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSeriesEraseConfirmation {
    pub schema: SchemaId,
    pub transaction_id: TransactionId,
    pub transaction_request_digest: Hash,
    pub prepared_plan_digest: Hash,
    pub series: Vec<BackupRotationBinding>,
}

fn validate_backup_object_refs(refs: &[BackupObjectRef], label: &str) -> Result<()> {
    if refs.len() > 512 {
        return protocol(format!("{label} exceeds 512 backup object references"));
    }
    let mut backup_ids = BTreeSet::new();
    if refs
        .iter()
        .any(|object| !backup_ids.insert(object.backup_id.clone()))
    {
        return protocol(format!("{label} backup object references must be unique"));
    }
    Ok(())
}

fn validate_erase_rotation_bindings(series: &[BackupRotationBinding]) -> Result<()> {
    let [binding]: &[_; 1] = series.try_into().map_err(|_| {
        WireError::Protocol(
            "backup-series erase requires exactly one secret_storage series".to_owned(),
        )
    })?;
    if binding.backup_kind != BackupRotationKind::SecretStorage
        || binding.previous_series_id == binding.new_series_id
        || binding.new_backups.is_empty()
        || binding.old_backups.is_empty()
    {
        return protocol(
            "backup-series erase binding requires one changed secret_storage series with non-empty backup sets",
        );
    }
    validate_backup_object_refs(&binding.new_backups, "new_backups")?;
    validate_backup_object_refs(&binding.old_backups, "old_backups")
}

impl BackupSeriesEraseConfirmation {
    pub fn validate_structural(&self) -> Result<()> {
        if self.schema != SchemaId::BackupSeriesEraseConfirmationV1 {
            return protocol("backup-series erase confirmation schema is invalid");
        }
        validate_erase_rotation_bindings(&self.series)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum SecurityTransactionTerminalOutcome {
    Completed {
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        completed_at: Timestamp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        receipt_id: Option<ReceiptId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        completion_attestation: Option<RecoveryCompletionAttestation>,
    },
    Aborted {
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        completed_at: Timestamp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason_code: Option<String>,
    },
    Expired {
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        completed_at: Timestamp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason_code: Option<String>,
    },
}

impl SecurityTransactionTerminalOutcome {
    pub fn completed_at(&self) -> Timestamp {
        match self {
            Self::Completed { completed_at, .. }
            | Self::Aborted { completed_at, .. }
            | Self::Expired { completed_at, .. } => *completed_at,
        }
    }
}

/// The immutable PCR Event and covering Commit accepted for a device revoke.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRotationRevokeProposal {
    pub proposal_event_id: EventId,
    pub covering_commit_id: StreamCommitId,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityRotationRevokeCommandDecision {
    Accepted,
    Rejected,
}

/// Station-local terminal decision for the exact accepted proposal.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRotationRevokeCommandOutcome {
    pub proposal_event_id: EventId,
    pub covering_commit_id: StreamCommitId,
    pub outcome: SecurityRotationRevokeCommandDecision,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub decided_at: Timestamp,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRotationTransaction {
    pub transaction_id: TransactionId,
    #[serde(with = "rotation_kind")]
    pub kind: SecurityTransactionKind,
    pub account_id: AccountId,
    pub authorizing_device_id: DeviceId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub request_digest: Hash,
    pub prepared_plan: SecurityRotationPlan,
    pub prepared_plan_digest: Hash,
    pub accepted_steps: Vec<AcceptedSecurityTransactionStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub revoke_proposal: Option<SecurityRotationRevokeProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub revoke_command_outcome: Option<SecurityRotationRevokeCommandOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub terminal_outcome: Option<SecurityTransactionTerminalOutcome>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub continuation_basis: Option<SecurityRotationContinuationBasis>,
}

/// Counterpart: security-transaction.schema.json#/$defs/security_rotation_create_response_body.
/// The submitted plan stays in the durable resource and is never echoed on create.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRotationCreateResponseBody {
    pub transaction_id: TransactionId,
    #[serde(with = "rotation_kind")]
    pub kind: SecurityTransactionKind,
    pub account_id: AccountId,
    pub authorizing_device_id: DeviceId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub request_digest: Hash,
    pub prepared_plan_digest: Hash,
    pub accepted_steps: Vec<AcceptedSecurityTransactionStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub revoke_proposal: Option<SecurityRotationRevokeProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub revoke_command_outcome: Option<SecurityRotationRevokeCommandOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub terminal_outcome: Option<SecurityTransactionTerminalOutcome>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub continuation_basis: Option<SecurityRotationContinuationBasis>,
}

impl From<SecurityRotationTransaction> for SecurityRotationCreateResponseBody {
    fn from(resource: SecurityRotationTransaction) -> Self {
        Self {
            transaction_id: resource.transaction_id,
            kind: resource.kind,
            account_id: resource.account_id,
            authorizing_device_id: resource.authorizing_device_id,
            expires_at: resource.expires_at,
            created_at: resource.created_at,
            request_digest: resource.request_digest,
            prepared_plan_digest: resource.prepared_plan_digest,
            accepted_steps: resource.accepted_steps,
            revoke_proposal: resource.revoke_proposal,
            revoke_command_outcome: resource.revoke_command_outcome,
            terminal_outcome: resource.terminal_outcome,
            continuation_basis: resource.continuation_basis,
        }
    }
}

impl SecurityRotationCreateResponseBody {
    /// Reconstruct only from the exact submitted request, including on terminal replay.
    pub fn into_transaction_for(
        self,
        request: &SecurityTransactionCreateRequestBody,
    ) -> Result<SecurityRotationTransaction> {
        let SecurityTransactionCreateRequestBody::SecurityRotation(sent) = request else {
            return protocol("rotation response requires a rotation request");
        };
        if self.transaction_id != sent.transaction_id
            || self.account_id != sent.account_id
            || self.authorizing_device_id != sent.authorizing_device_id
            || self.kind != sent.kind
            || self.expires_at != sent.expires_at
        {
            return protocol("rotation response changed frozen request fields");
        }
        require_sha256("request_digest", &self.request_digest)?;
        validate_digest_of("request_digest", request, &self.request_digest)?;
        require_sha256("prepared_plan_digest", &self.prepared_plan_digest)?;
        validate_digest_of(
            "prepared_plan_digest",
            &sent.prepared_plan,
            &self.prepared_plan_digest,
        )?;
        let resource = SecurityRotationTransaction {
            prepared_plan: sent.prepared_plan.clone(),
            transaction_id: self.transaction_id,
            kind: self.kind,
            account_id: self.account_id,
            authorizing_device_id: self.authorizing_device_id,
            expires_at: self.expires_at,
            created_at: self.created_at,
            request_digest: self.request_digest,
            prepared_plan_digest: self.prepared_plan_digest,
            accepted_steps: self.accepted_steps,
            revoke_proposal: self.revoke_proposal,
            revoke_command_outcome: self.revoke_command_outcome,
            terminal_outcome: self.terminal_outcome,
            continuation_basis: self.continuation_basis,
        };
        resource.validate_structural()?;
        Ok(resource)
    }
}

impl SecurityRotationTransaction {
    pub fn step_order(&self) -> Result<&'static [SecurityTransactionStep]> {
        if self.kind != SecurityTransactionKind::SecurityRotation {
            return protocol("Rotation resource requires kind=security_rotation");
        }
        Ok(&SECURITY_ROTATION_STEP_ORDER)
    }

    pub fn next_required_step(&self) -> Result<Option<SecurityTransactionStep>> {
        if self.terminal_outcome.is_some() {
            return Ok(None);
        }
        Ok(self.step_order()?.get(self.accepted_steps.len()).copied())
    }

    pub fn validate_structural(&self) -> Result<()> {
        self.account_id.validate()?;
        self.step_order()?;
        if self.expires_at <= self.created_at
            || self.expires_at - self.created_at > MAX_SECURITY_TRANSACTION_TTL
        {
            return protocol("security transaction requires a positive TTL of at most 24 hours");
        }
        require_sha256("prepared_plan_digest", &self.prepared_plan_digest)?;
        validate_digest_of(
            "prepared_plan_digest",
            &self.prepared_plan,
            &self.prepared_plan_digest,
        )?;
        if let Some(basis) = &self.continuation_basis {
            basis
                .validate(&self.prepared_plan_digest)
                .map_err(|e| WireError::Protocol(e.into()))?;
            if self.terminal_outcome.is_some()
                || basis.transaction_request_digest != self.request_digest
                || usize::from(basis.accepted_step_count) != self.accepted_steps.len()
                || basis.previous_window_expires_at < self.expires_at
                || basis.accepted_steps_digest
                    != digest_value(arkret_canonical::DigestSuite::Sha256, &self.accepted_steps)?
            {
                return protocol("continuation basis differs from the exact paused transaction");
            }
        }
        let plan = &self.prepared_plan;
        validate_security_rotation_plan(&self.transaction_id, &self.account_id, plan)?;
        match (&self.revoke_proposal, &self.revoke_command_outcome) {
            (None, None)
                if self.accepted_steps.is_empty()
                    && matches!(
                        self.terminal_outcome,
                        None | Some(SecurityTransactionTerminalOutcome::Aborted { .. })
                            | Some(SecurityTransactionTerminalOutcome::Expired { .. })
                    ) => {}
            (Some(proposal), None)
                if self.accepted_steps.is_empty() && self.terminal_outcome.is_none() =>
            {
                if proposal.proposal_event_id != plan.revoke_unit.request.event.event_id {
                    return protocol("revoke proposal changed the prepared Event");
                }
            }
            (Some(proposal), Some(outcome)) => {
                if proposal.proposal_event_id != outcome.proposal_event_id
                    || proposal.covering_commit_id != outcome.covering_commit_id
                    || proposal.proposal_event_id != plan.revoke_unit.request.event.event_id
                {
                    return protocol("revoke command outcome changed its covering proposal");
                }
                match outcome.outcome {
                    SecurityRotationRevokeCommandDecision::Accepted
                        if self.accepted_steps.is_empty() =>
                    {
                        return protocol("accepted revoke requires an accepted step");
                    }
                    SecurityRotationRevokeCommandDecision::Rejected
                        if !self.accepted_steps.is_empty()
                            || !matches!(
                                self.terminal_outcome,
                                Some(
                                    SecurityTransactionTerminalOutcome::Aborted { .. }
                                        | SecurityTransactionTerminalOutcome::Expired { .. }
                                )
                            ) =>
                    {
                        return protocol(
                            "rejected revoke requires an empty aborted/expired transaction",
                        );
                    }
                    _ => {}
                }
            }
            _ => {
                return protocol("rotation revoke proposal/outcome progress is inconsistent");
            }
        }
        let order = self.step_order()?;
        if self.accepted_steps.len() > order.len() {
            return protocol("accepted_steps exceeds the transaction's fixed step order");
        }
        match &self.terminal_outcome {
            None if self.accepted_steps.len() == order.len() => {
                protocol("non-terminal transaction exhausted its fixed step order")
            }
            None => Ok(()),
            Some(SecurityTransactionTerminalOutcome::Completed {
                receipt_id,
                completion_attestation,
                ..
            }) => {
                if self.accepted_steps.len() != order.len()
                    || receipt_id.is_some()
                    || completion_attestation.is_some()
                {
                    return protocol(
                        "Rotation completion requires its full prefix and forbids Recovery evidence",
                    );
                }
                Ok(())
            }
            Some(SecurityTransactionTerminalOutcome::Aborted { reason_code, .. })
            | Some(SecurityTransactionTerminalOutcome::Expired { reason_code, .. }) => {
                if reason_code
                    .as_deref()
                    .is_some_and(|code| !valid_reason_code(code))
                {
                    return protocol("terminal reason_code is not canonical snake_case");
                }
                Ok(())
            }
        }
    }
}

impl SecurityTransaction {
    pub fn transaction_id(&self) -> &TransactionId {
        match self {
            Self::Recovery(value) => &value.transaction_id,
            Self::SecurityRotation(value) => &value.transaction_id,
        }
    }
    pub fn account_id(&self) -> &AccountId {
        match self {
            Self::Recovery(value) => &value.account_id,
            Self::SecurityRotation(value) => &value.account_id,
        }
    }
    pub fn validate_structural(&self) -> Result<()> {
        match self {
            Self::Recovery(value) => value.validate_structural(),
            Self::SecurityRotation(value) => value.validate_structural(),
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

impl SecurityTransactionCreateRequestBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Recovery(value) => value.validate(),
            Self::SecurityRotation(value) => value.validate(),
        }
    }
    pub fn transaction_id(&self) -> &TransactionId {
        match self {
            Self::Recovery(value) => &value.recovery_receipt.transaction_id,
            Self::SecurityRotation(value) => &value.transaction_id,
        }
    }
    pub fn into_rotation_resource(
        self,
        created_at: Timestamp,
    ) -> Result<(SecurityTransaction, Vec<u8>)> {
        self.validate()?;
        let canonical_request = arkret_canonical::canonical_json_bytes(&self)?;
        let Self::SecurityRotation(request) = self else {
            return protocol("Recovery cannot create a prepared resource");
        };
        let resource = SecurityRotationTransaction {
            transaction_id: request.transaction_id,
            kind: request.kind,
            account_id: request.account_id,
            authorizing_device_id: request.authorizing_device_id,
            expires_at: request.expires_at,
            created_at,
            request_digest: Hash::new(arkret_canonical::canonical::sha256_digest(
                &canonical_request,
            ))?,
            prepared_plan_digest: digest_value(
                arkret_canonical::DigestSuite::Sha256,
                &request.prepared_plan,
            )?,
            prepared_plan: request.prepared_plan,
            accepted_steps: Vec::new(),
            continuation_basis: None,
            revoke_proposal: None,
            revoke_command_outcome: None,
            terminal_outcome: None,
        };
        resource.validate_structural()?;
        Ok((
            SecurityTransaction::SecurityRotation(resource),
            canonical_request,
        ))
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
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityRotationAaApprovalPurpose {
    SecurityRotationCreate,
    SecurityRotationContinueIrreversiblePrefix,
}

/// Short-lived Account Authority gate approval for SecurityRotation creation or
/// irreversible-prefix continuation (`security-transactions.md` §3).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRotationAaApproval {
    pub issuer_id: DidCoreId,
    pub station_id: DidCoreId,
    pub account_id: AccountId,
    pub authorizing_device_id: DeviceId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub device_generation: u64,
    pub transaction_id: TransactionId,
    pub prepared_plan_digest: Hash,
    pub request_intent_digest: Hash,
    #[serde(rename = "rotation_kind")]
    pub purpose: SecurityRotationAaApprovalPurpose,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub verification_method: DidUrl,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp"
    )]
    pub execution_window_expires_at: Option<Timestamp>,
    pub signature: Base64UrlString,
}

impl SecurityRotationAaApproval {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let unsigned = arkret_canonical::canonical::unsigned_value(self, &["signature"])?;
        let mut bytes = b"ak.security_rotation_aa_approval.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&unsigned)?);
        Ok(bytes)
    }

    pub fn validate_structural(&self) -> Result<()> {
        self.account_id.validate()?;
        if self.station_id != self.account_id.station_id
            || self.expires_at <= self.issued_at
            || (self.purpose
                == SecurityRotationAaApprovalPurpose::SecurityRotationContinueIrreversiblePrefix)
                != self.execution_window_expires_at.is_some()
            || self.execution_window_expires_at.is_some_and(|end| {
                end <= self.issued_at || end - self.issued_at > MAX_SECURITY_TRANSACTION_TTL
            })
            || self.signature.as_str().len() != 86
            || arkret_canonical::base64url_decode(self.signature.as_str()).is_err()
        {
            return protocol("security rotation AA approval has invalid binding or window");
        }
        require_sha256("prepared_plan_digest", &self.prepared_plan_digest)?;
        require_sha256("request_intent_digest", &self.request_intent_digest)?;
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRotationTransactionCreateRequestBody {
    pub transaction_id: TransactionId,
    pub kind: SecurityTransactionKind,
    pub account_id: AccountId,
    pub authorizing_device_id: DeviceId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub prepared_plan: SecurityRotationPlan,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub aa_rotation_approval: Option<SecurityRotationAaApproval>,
}

impl SecurityRotationTransactionCreateRequestBody {
    pub fn from_prepared_rotations(
        transaction_id: TransactionId,
        account_id: AccountId,
        authorizing_device_id: DeviceId,
        expires_at: Timestamp,
        revoke_unit: PreparedEventUnit,
        new_secret_commitment: Hash,
        backup_rotations: Vec<BackupRotationPlan>,
    ) -> Result<Self> {
        let bindings = backup_rotations
            .iter()
            .map(|rotation| rotation.binding.clone())
            .collect::<Vec<_>>();
        let prepared_plan = SecurityRotationPlan {
            revoke_unit,
            erase_confirmation_digest: security_rotation_erase_confirmation_digest(
                &transaction_id,
                &bindings,
            )?,
            new_secret_commitment,
            backup_rotations,
        };
        Self::new(
            transaction_id,
            account_id,
            authorizing_device_id,
            expires_at,
            prepared_plan,
        )
    }

    pub fn new(
        transaction_id: TransactionId,
        account_id: AccountId,
        authorizing_device_id: DeviceId,
        expires_at: Timestamp,
        prepared_plan: SecurityRotationPlan,
    ) -> Result<Self> {
        validate_security_rotation_plan(&transaction_id, &account_id, &prepared_plan)?;
        Ok(Self {
            transaction_id,
            kind: SecurityTransactionKind::SecurityRotation,
            account_id,
            authorizing_device_id,
            expires_at,
            prepared_plan,
            aa_rotation_approval: None,
        })
    }

    pub fn approval_request(
        &self,
        device_generation: u64,
    ) -> Result<SecurityRotationApprovalRequestBody> {
        if self.aa_rotation_approval.is_some() {
            return protocol("rotation draft already carries approval");
        }
        validate_security_rotation_plan(
            &self.transaction_id,
            &self.account_id,
            &self.prepared_plan,
        )?;
        Ok(SecurityRotationApprovalRequestBody::Create {
            account_id: self.account_id.clone(),
            authorizing_device_id: self.authorizing_device_id.clone(),
            device_generation,
            transaction_id: self.transaction_id.clone(),
            prepared_plan_digest: digest_value(
                arkret_canonical::DigestSuite::Sha256,
                &self.prepared_plan,
            )?,
            request_intent_digest: digest_value(arkret_canonical::DigestSuite::Sha256, self)?,
        })
    }
    pub fn with_aa_rotation_approval(
        mut self,
        approval: SecurityRotationAaApproval,
    ) -> Result<Self> {
        self.approval_request(approval.device_generation)?
            .validate_response(&approval)?;
        self.aa_rotation_approval = Some(approval);
        Ok(self)
    }

    pub fn validate(&self) -> Result<()> {
        if self.kind != SecurityTransactionKind::SecurityRotation {
            return protocol("security rotation create request requires kind=security_rotation");
        }
        self.account_id.validate()?;
        let mut draft = self.clone();
        let approval = draft
            .aa_rotation_approval
            .take()
            .ok_or_else(|| WireError::Protocol("missing rotation approval".into()))?;
        draft
            .approval_request(approval.device_generation)?
            .validate_response(&approval)
    }
}

pub use crate::RecoverySessionProofSummary as RecoveryProofSummary;

include!("generated/security_transaction_contracts.rs");

#[cfg(test)]
mod tests;

arkret_wire::wire_enum_subset!(
    rotation_kind,
    super::SecurityTransactionKind,
    SecurityRotation
);

arkret_wire::wire_enum_subset!(recovery_kind, super::SecurityTransactionKind, Recovery);

mod confirmation;
pub use confirmation::*;
