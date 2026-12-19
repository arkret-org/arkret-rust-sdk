// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/common-ids.schema.json
// Input: schemas/recovery-authority.schema.json
// Input: schemas/recovery-receipt.schema.json
// Input: schemas/security-transaction.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `recovery-receipt.schema.json#/properties/recovery_unit`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryUnit {
    #[serde(rename = "predecessor_commit_id")]
    pub predecessor_ref: StreamCommitId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = [serde_json::Value; 2])))]
    pub events: [arkret_wire::EventAdmissionSubmission; 2],
}

/// Counterpart: `security-transaction.schema.json#/$defs/recovery_create_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransactionCreateRequestBody {
    #[serde(with = "recovery_kind")]
    pub kind: SecurityTransactionKind,
    pub recovery_receipt: RecoveryReceipt,
}

/// Counterpart: `security-transaction.schema.json#/$defs/recovery_transaction_completion`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTransactionCompletion {
    pub transaction_id: TransactionId,
    #[serde(with = "recovery_kind")]
    pub kind: SecurityTransactionKind,
    pub account_id: AccountId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub recovery_receipt: RecoveryReceipt,
    pub completion_attestation: RecoveryCompletionAttestation,
}

/// Counterpart: `security-transaction.schema.json`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
#[serde(untagged)]
pub enum SecurityTransaction {
    Recovery(RecoveryTransactionCompletion),
    SecurityRotation(SecurityRotationTransaction),
}

/// Counterpart: `security-transaction.schema.json#/$defs/security_transaction_create_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
#[serde(untagged)]
pub enum SecurityTransactionCreateRequestBody {
    Recovery(RecoveryTransactionCreateRequestBody),
    SecurityRotation(SecurityRotationTransactionCreateRequestBody),
}
