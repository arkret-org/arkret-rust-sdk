// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/account-operations.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/key-backup.schema.json
// Input: schemas/recovery-authority.schema.json
// Input: schemas/recovery-policy.schema.json
// Input: schemas/recovery-session.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `recovery-session.schema.json#/$defs/frozen_core_backup_summary`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenCoreBackupSummary {
    pub backup_id: arkret_wire::BackupId,
    pub series_id: arkret_wire::BackupSeriesId,
    pub series_sequence: u64,
    pub recipient_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub recipient_key_ref: Option<String>,
    pub ciphertext_digest: Hash,
}

/// Counterpart: `recovery-session.schema.json#/$defs/proof_summary`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySessionProofSummary {
    pub kind: RecoveryProofKind,
    pub proof_digest: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub verification_method: Option<DidUrl>,
}

/// Counterpart: `recovery-session.schema.json#/$defs/publication_authority_context`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationAuthorityContext {
    pub authority_commit_id: StreamCommitId,
    pub scope_ref: ScopeRef,
    pub authority_set_policy: AuthoritySetPolicy,
    pub allowed_actions: Vec<String>,
}

/// Counterpart: `recovery-session.schema.json#/$defs/recovery_session_create_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySessionCreateRequestBody {
    pub request_id: RequestId,
    pub account_id: AccountId,
    pub requesting_device_id: DeviceId,
    pub requesting_device_public_key_did: DidKey,
    pub requesting_device_signature: Base64UrlString,
    pub trust_domain: TrustDomainId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub expected_recovery_policy_ref: Option<RecoveryPolicyRef>,
}

/// Counterpart: `recovery-session.schema.json#/$defs/recovery_device_possession_transcript`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryDevicePossessionTranscript {
    pub schema: String,
    pub request_id: RequestId,
    pub session_grant_ref: SessionGrantRef,
    pub session_grant_cnf_jkt: Base64UrlString,
    pub account_id: AccountId,
    pub requesting_device_id: DeviceId,
    pub requesting_device_public_key_did: DidKey,
    pub trust_domain: TrustDomainId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub expected_recovery_policy_ref: Option<RecoveryPolicyRef>,
}

/// Counterpart: `recovery-session.schema.json#/$defs/did_root_proof`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DidRootProofBody {
    pub kind: DidRootProofKind,
    pub challenge: Base64UrlString,
    pub verification_method: DidUrl,
    pub signature_algorithm: arkret_wire::DetachedSignatureAlgorithm,
    pub signature: Base64UrlString,
}

/// Counterpart: `recovery-session.schema.json#/$defs/recovery_unlock_proof`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryUnlockProofBodyWithSignature {
    pub kind: RecoveryUnlockProofKind,
    pub challenge: Base64UrlString,
    pub verification_method: DidUrl,
    pub signature_algorithm: RecoverySignatureAlgorithm,
    pub signature: Base64UrlString,
}

/// Counterpart: `recovery-session.schema.json#/$defs/device_quorum_proof`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceQuorumProofBodyWithSignatures {
    pub kind: DeviceQuorumProofKind,
    pub challenge: Base64UrlString,
    pub min_device_count: u32,
    pub signatures: Vec<DeviceQuorumSignature>,
}

/// Counterpart: `recovery-session.schema.json#/$defs/trusted_recovery_service_proof`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedRecoveryServiceProofBodyWithSignature {
    pub kind: TrustedRecoveryServiceProofKind,
    pub challenge: Base64UrlString,
    pub service_id: DidCoreId,
    pub audience: String,
    pub verification_method: DidUrl,
    pub signature_algorithm: RecoverySignatureAlgorithm,
    pub signature: Base64UrlString,
}

/// Counterpart:
/// `recovery-session.schema.json#/$defs/device_quorum_proof/properties/signatures/items`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceQuorumSignature {
    pub device_id: DeviceId,
    pub verification_method: DidUrl,
    pub signature_algorithm: RecoverySignatureAlgorithm,
    pub signature: Base64UrlString,
}

/// Counterpart:
/// `recovery-session.schema.json#/$defs/device_quorum_proof_body/properties/signatures/items`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceQuorumSignatureBody {
    pub device_id: DeviceId,
    pub verification_method: DidUrl,
    pub signature_algorithm: RecoverySignatureAlgorithm,
}

/// Counterpart: `recovery-session.schema.json#/$defs/recovery_unlock_proof_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryUnlockProofBody {
    pub kind: RecoveryUnlockProofKind,
    pub challenge: Base64UrlString,
    pub verification_method: DidUrl,
    pub signature_algorithm: RecoverySignatureAlgorithm,
}

/// Counterpart: `recovery-session.schema.json#/$defs/device_quorum_proof_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceQuorumProofBody {
    pub kind: DeviceQuorumProofKind,
    pub challenge: Base64UrlString,
    pub min_device_count: u32,
    pub signatures: Vec<DeviceQuorumSignatureBody>,
}

/// Counterpart: `recovery-session.schema.json#/$defs/trusted_recovery_service_proof_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedRecoveryServiceProofBody {
    pub kind: TrustedRecoveryServiceProofKind,
    pub challenge: Base64UrlString,
    pub service_id: DidCoreId,
    pub audience: String,
    pub verification_method: DidUrl,
    pub signature_algorithm: RecoverySignatureAlgorithm,
}

/// Counterpart: `recovery-session.schema.json#/$defs/did_root_transcript`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DidRootRecoveryTranscript {
    pub schema: String,
    pub kind: RecoveryProofKind,
    pub request_id: RequestId,
    pub session_grant_ref: SessionGrantRef,
    pub session_grant_cnf_jkt: Base64UrlString,
    pub account_id: AccountId,
    pub requesting_device_id: DeviceId,
    pub requesting_device_public_key_did: DidKey,
    pub trust_domain: TrustDomainId,
    pub policy_id: PolicyId,
    pub policy_revision: u64,
    pub recovery_session_id: RecoverySessionId,
    pub identity_model: RecoveryIdentityModel,
    pub model_generation_ref: u64,
    pub publication_authority_context_digest: Hash,
    pub challenge: Base64UrlString,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
}

/// Counterpart: `recovery-session.schema.json#/$defs/recovery_session_proof_submit_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySessionProofSubmitRequestBody {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub proof: RecoverySessionProof,
}

/// Counterpart: `recovery-session.schema.json#/$defs/recovery_session_proof_submit_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySessionProofSubmitResponseBody {
    pub recovery_session_id: RecoverySessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub proof_summary: Option<RecoverySessionProofSummary>,
}

/// Counterpart: `recovery-session.schema.json#/$defs/recovery_session_state`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySession {
    pub schema: String,
    pub request_id: RequestId,
    pub recovery_session_id: RecoverySessionId,
    pub session_grant_ref: SessionGrantRef,
    pub session_grant_cnf_jkt: Base64UrlString,
    pub account_id: AccountId,
    pub requesting_device_id: DeviceId,
    pub requesting_device_public_key_did: DidKey,
    pub trust_domain: TrustDomainId,
    pub policy_id: PolicyId,
    pub policy_revision: u64,
    pub identity_model: RecoveryIdentityModel,
    pub current_device_generation_ref: u64,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub realm_stream_head: CommitStreamHead,
    pub publication_authority_context: PublicationAuthorityContext,
    pub publication_authority_context_digest: Hash,
    pub challenge: Base64UrlString,
    pub state: RecoverySessionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub proof_summary: Option<RecoverySessionProofSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub transaction_id: Option<TransactionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub rejection_reason_code: Option<RecoverySessionRejectionReasonCode>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frozen_core_backups: Vec<FrozenCoreBackupSummary>,
}

/// Counterpart: `recovery-session.schema.json#/$defs/generic_recovery_transcript`.
/// Canonical transcript shared by `recovery_unlock`, `device_quorum` and
/// `trusted_recovery_service` proofs. Producers and receivers bind exactly this
/// session tuple.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenericRecoveryTranscript {
    pub schema: String,
    pub kind: RecoveryProofKind,
    pub request_id: RequestId,
    pub session_grant_ref: SessionGrantRef,
    pub session_grant_cnf_jkt: Base64UrlString,
    pub account_id: AccountId,
    pub requesting_device_id: DeviceId,
    pub requesting_device_public_key_did: DidKey,
    pub trust_domain: TrustDomainId,
    pub policy_id: PolicyId,
    pub policy_revision: u64,
    pub recovery_session_id: RecoverySessionId,
    pub identity_model: RecoveryIdentityModel,
    pub model_generation_ref: u64,
    pub publication_authority_context_digest: Hash,
    pub challenge: Base64UrlString,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub proof_body: RecoveryTranscriptProofBody,
}
