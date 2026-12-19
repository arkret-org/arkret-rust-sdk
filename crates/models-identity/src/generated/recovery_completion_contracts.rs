// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/recovery-authority.schema.json
// Input: schemas/security-transaction.schema.json
// Input: schemas/service-operation-dtos.schema.json
// Input: schemas/string-profiles.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `recovery-authority.schema.json#/$defs/recovery_completion_grant_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryCompletionGrantRequestBody {
    pub transaction_id: TransactionId,
    pub receipt_digest: Hash,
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
    pub transaction_id: TransactionId,
    pub issued_session: crate::session_credential::SessionGrantResponseBody,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
}
