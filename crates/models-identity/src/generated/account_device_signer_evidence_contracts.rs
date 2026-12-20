// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/account-device-signer-evidence.schema.json
// Input: schemas/authority-commit-operations.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/current-state.schema.json
// Input: schemas/decimal-integers.schema.json
// Input: schemas/identity-resolution.schema.json
// Input: schemas/keys-operations.schema.json
// Input: schemas/string-profiles.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `account-device-signer-evidence.schema.json`.
/// `account-device-signer-evidence.schema.json` exact two-member root.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AccountDeviceSignerEvidence {
    pub endpoint_liveness_attestation: arkret_models_crypto::EndpointLivenessAttestation,
    pub service_resolution: AuthenticatedServiceResolution,
}

/// Counterpart:
/// `account-device-signer-evidence.schema.json#/$defs/account_device_event_authorization`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AccountDeviceEventAuthorization {
    pub event_id: arkret_wire::EventId,
    pub verification_method: arkret_wire::DidUrl,
    pub destination_service_id: arkret_wire::DidCoreId,
    pub forward_body_digest: arkret_wire::Hash,
    pub authorization_ref: arkret_wire::CommittedEventRef,
    pub revision: arkret_wire::CurrentRevision,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub governance_generation: u64,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub accepted_at: arkret_canonical::Timestamp,
}

/// Counterpart:
/// `account-device-signer-evidence.schema.json#/$defs/forward_account_device_signer_evidence`.
/// Closed authority-forward sibling; never accepted as a directory row.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ForwardAccountDeviceSignerEvidence {
    pub endpoint_liveness_attestation: arkret_models_crypto::EndpointLivenessAttestation,
    pub service_resolution_index: u32,
    pub event_authorization: AccountDeviceEventAuthorization,
}
