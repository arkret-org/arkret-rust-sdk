// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/common-ids.schema.json
// Input: schemas/content-encryption.schema.json
// Input: schemas/decimal-integers.schema.json
// Input: schemas/encrypted-envelope.schema.json
// Input: schemas/event-payload.schema.json
// Input: schemas/key-backup.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `content-encryption.schema.json#/$defs/root_context`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRootContext {
    pub effective_scope: arkret_wire::ScopeRef,
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub epoch: u64,
    #[serde(rename = "group_state_event_id")]
    pub group_state_ref: arkret_wire::EventId,
    pub cipher_suite: String,
    #[serde(rename = "encryption_backup_policy")]
    pub encryption_backup_strategy: arkret_wire::EncryptionBackupStrategy,
    #[serde(rename = "backup_strategy_event_id")]
    pub backup_strategy_ref: arkret_wire::EventId,
}

/// Counterpart: `content-encryption.schema.json#/$defs/endpoint`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentEndpoint {
    pub actor_id: arkret_wire::ActorId,
    pub endpoint: arkret_wire::EndpointId,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: arkret_wire::EventId,
    pub signature_key_base64url: String,
}

/// Counterpart: `content-encryption.schema.json#/$defs/content_context/properties/purpose`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentPurpose {
    #[serde(rename = "event_body")]
    EventBody,
}

/// Counterpart:
/// `content-encryption.schema.json#/$defs/content_context/properties/encryption_algorithm`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentEncryptionAlgorithm {
    #[serde(rename = "aes128_gcm")]
    Aes128Gcm,
}

/// Counterpart: `content-encryption.schema.json#/$defs/content_context`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentKdfContext {
    pub root_ref: arkret_wire::Hash,
    pub purpose: ContentPurpose,
    #[serde(rename = "encryption_profile")]
    pub encryption_scheme: arkret_wire::EncryptedPayloadScheme,
    pub encryption_algorithm: ContentEncryptionAlgorithm,
    pub producer: ContentEndpoint,
    pub content_key_salt: String,
}

/// Counterpart: `content-encryption.schema.json#/$defs/protection`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentProtection {
    pub root_refs: Vec<arkret_wire::Hash>,
    pub blob_refs: Vec<arkret_wire::BlobRef>,
    #[serde(rename = "backup_ids")]
    pub backup_refs: Vec<arkret_wire::BackupId>,
}

/// Counterpart: `encrypted-envelope.schema.json`.
/// Counterpart for `spec/v1/artifacts/schemas/encrypted-envelope.schema.json`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedEnvelope {
    pub version: String,
    pub content_type: String,
    #[serde(rename = "encryption_profile")]
    pub encryption_scheme: EncryptedPayloadScheme,
    pub encryption_context: EncryptedEnvelopeEncryptionContext,
    pub ciphertext: String,
}
