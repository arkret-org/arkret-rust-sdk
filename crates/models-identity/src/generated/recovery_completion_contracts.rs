// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/recovery-authority.schema.json
// sha256=cb347374d3fde68e8881b5db85a7866c2732d81ccf83e609d9f0114d138d62cf
//
// Bindings: tools/closed-model-bindings.json
// sha256=7d72237a102e72784a5cc346530fa7e075e21249cb36ffe4d52fab99ac53fcf5

/// Counterpart: `recovery-authority.schema.json#/$defs/recovery_completion_grant_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryCompletionGrantRequestBody {
    pub terminal_receipt: RecoveryReceipt,
    pub initial_session: InitialSessionGrantIntent,
    pub accepted_device_possession_proof: arkret_wire::AcceptedDeviceIssuePossessionProof,
    pub canonical_request_digest: Hash,
}

/// Counterpart:
/// `recovery-authority.schema.json#/$defs/issue_recovery_completion_grant_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueRecoveryCompletionGrantResponseBody {
    pub transaction_id: arkret_wire::TransactionId,
    pub issued_session: crate::session_credential::SessionGrantResponseBody,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
}
