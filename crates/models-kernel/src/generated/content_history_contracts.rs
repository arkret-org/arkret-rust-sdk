// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/common-ids.schema.json
// Input: schemas/content-encryption.schema.json
// Input: schemas/decimal-integers.schema.json
// Input: schemas/identity-resolution.schema.json
// Input: schemas/string-profiles.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_source`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoverySource {
    pub attestation: ContentRecoverySourceAttestation,
    pub origin_resolution: AuthenticatedServiceResolution,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_source/oneOf/0`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryScopeCleanupInline {
    pub attestation: arkret_models_crypto::ContentRecoveryScopeCleanupAuthorization,
    pub origin_resolution: AuthenticatedServiceResolution,
    #[serde(rename = "predecessor_authorization_event_ids")]
    pub predecessor_authorization_event_refs: Vec<arkret_wire::EventId>,
    pub superseded_endpoints: Vec<arkret_models_crypto::ContentSupersededEndpoint>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_source/oneOf/1`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryScopeCleanupFinalize {
    pub attestation: arkret_models_crypto::ContentRecoveryScopeCleanupAuthorization,
    pub origin_resolution: AuthenticatedServiceResolution,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_source/oneOf/2/properties/intent`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryCensusIntent {
    pub replacement: ContentEndpoint,
    pub inventory_digest: Hash,
    pub inventory_entry: arkret_models_crypto::ContentRecoveryInventoryEntry,
    pub nonce_base64url: String,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_source/oneOf/2/properties/
/// array_kind`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentRecoveryPredecessorPageKind {
    #[serde(rename = "predecessor_authorization_event_ids")]
    PredecessorAuthorizationEventIds,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_source/oneOf/2`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoveryPredecessorPage {
    pub intent: ContentRecoveryCensusIntent,
    pub source_service_id: arkret_wire::DidCoreId,
    pub destination_service_id: arkret_wire::DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub governance_generation: u64,
    pub census_commitment: arkret_models_crypto::ContentRecoveryCensusCommitment,
    pub array_kind: ContentRecoveryPredecessorPageKind,
    pub start_index: u64,
    pub items: Vec<arkret_wire::EventId>,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/recovery_scope_cleanup_source/oneOf/3/properties/
/// array_kind`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentRecoverySupersededPageKind {
    #[serde(rename = "superseded_endpoints")]
    SupersededEndpoints,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_source/oneOf/3`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRecoverySupersededPage {
    pub intent: ContentRecoveryCensusIntent,
    pub source_service_id: arkret_wire::DidCoreId,
    pub destination_service_id: arkret_wire::DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub governance_generation: u64,
    pub census_commitment: arkret_models_crypto::ContentRecoveryCensusCommitment,
    pub array_kind: ContentRecoverySupersededPageKind,
    pub start_index: u64,
    pub items: Vec<arkret_models_crypto::ContentSupersededEndpoint>,
}

/// Counterpart: `content-encryption.schema.json#/$defs/recovery_scope_cleanup_source`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
#[serde(untagged)]
pub enum ContentRecoveryScopeCleanupSource {
    Inline(ContentRecoveryScopeCleanupInline),
    Finalize(ContentRecoveryScopeCleanupFinalize),
    Predecessors(ContentRecoveryPredecessorPage),
    Superseded(ContentRecoverySupersededPage),
}
