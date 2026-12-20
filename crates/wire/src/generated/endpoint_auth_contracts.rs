// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/account-operations.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/endpoint-auth-bundle.schema.json
// Input: schemas/identity-resolution.schema.json
// Input: schemas/recovery-policy.schema.json
// Input: schemas/string-profiles.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `recovery-policy.schema.json#/$defs/recovery_key_entry`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryKeyEntry {
    pub verification_method: DidUrl,
    pub public_key_multibase: String,
    pub signature_algorithm: RecoverySignatureAlgorithm,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub not_before: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub revoked_at: Option<Timestamp>,
    pub backup_hpke: RecoveryKeyAgreementEntry,
}

/// Counterpart: `recovery-policy.schema.json#/$defs/recovery_key_agreement_entry`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryKeyAgreementEntry {
    pub key_agreement_ref: DidUrl,
    pub key_agreement_algorithm: RecoveryKeyAgreementAlgorithm,
    pub public_key_multibase: String,
    pub hpke_suites: Vec<RecoveryBackupHpkeSuite>,
    pub r#use: RecoveryKeyAgreementUse,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub not_before: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub revoked_at: Option<Timestamp>,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/endpoint_capability_certificate`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointCapabilityCert {
    pub account_id: AccountId,
    pub device_generation: u64,
    pub delegation_depth: u64,
    pub issuer_device_id: DeviceId,
    pub endpoint_subject: EndpointSubject,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub not_before: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub candidate_pop_signature: Base64UrlString,
    pub issuer_signature: Base64UrlString,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/recovery_policy_core`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointRecoveryPolicyCore {
    pub policy_revision: u64,
    pub policy_digest: Hash,
    pub custody_mode: EndpointCustodyMode,
    pub methods: Vec<RecoveryMethod>,
    pub cooldown_ms: u64,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub not_before: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/authority_proof`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointAuthorityProof {
    pub method: EndpointAuthorityMethod,
    pub signer_kids: Vec<DidUrl>,
    pub device_witnesses: Vec<Vec<EndpointCapabilityCert>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub recovery_service_audience: Option<String>,
    pub signatures: Vec<Base64UrlString>,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/recovery_policy_cert`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicyCert {
    pub account_id: AccountId,
    pub device_generation: u64,
    pub previous_policy_digest: Hash,
    pub policy: EndpointRecoveryPolicyCore,
    pub authority_proof: EndpointAuthorityProof,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub republication_device_approval: Option<RepublicationDeviceApproval>,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/republication_device_approval`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepublicationDeviceApproval {
    pub approver_device_id: DeviceId,
    pub capability_path: Vec<EndpointCapabilityCert>,
    pub signature: Base64UrlString,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/account_generation_certificate`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountGenerationCert {
    pub account_id: AccountId,
    pub device_generation: u64,
    pub anchor_device_id: DeviceId,
    pub anchor_signing_key: Base64UrlString,
    pub anchor_hpke_key: Base64UrlString,
    pub anchor_algorithms: Vec<String>,
    pub initial_recovery_policy: EndpointRecoveryPolicyCore,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub previous_generation_cert_digest: Option<Hash>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub previous_policy_digest: Option<Hash>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    pub anchor_device_pop_signature: Base64UrlString,
    pub authority_proof: EndpointAuthorityProof,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/generation_entry`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointGenerationEntry {
    pub certificate: AccountGenerationCert,
    pub policy_updates: Vec<RecoveryPolicyCert>,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/endpoint_auth_bundle`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointAuthBundle {
    pub account_id: AccountId,
    pub did_webvh_control_proof: ResolutionMethodHistoryEvidence,
    pub generation_entries: Vec<EndpointGenerationEntry>,
    pub capability_certificates: Vec<EndpointCapabilityCert>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_service_histories"
    )]
    pub service_resolutions: Vec<AuthenticatedServiceResolution>,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/bundle_entry`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointAuthBundleEntry {
    pub endpoint_auth_bundle_id: EndpointAuthBundleId,
    pub bundle: EndpointAuthBundle,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/endpoint_capability_proposal`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointCapabilityProposal {
    pub account_id: AccountId,
    pub device_generation: u64,
    pub delegation_depth: u64,
    pub issuer_device_id: DeviceId,
    pub endpoint_subject: EndpointSubject,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub not_before: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

/// Counterpart:
/// `endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_register_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointReconfirmationRegisterRequestBody {
    pub candidate: EndpointCapabilityProposal,
}

/// Counterpart:
/// `endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_exchange_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointReconfirmationExchangeRequestBody {
    pub account_id: AccountId,
    pub endpoint_subject: EndpointSubject,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    pub nonce: String,
    pub holder_signature: Base64UrlString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub candidate_digest: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub candidate_pop_signature: Option<Base64UrlString>,
}

/// Counterpart: `endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointReconfirmationResponseBody {
    pub candidate: EndpointCapabilityProposal,
    pub current_endpoint_auth_bundle: EndpointAuthBundle,
    pub candidate_digest: Hash,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub candidate_pop_signature: Option<Base64UrlString>,
}
