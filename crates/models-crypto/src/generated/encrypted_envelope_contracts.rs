// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/content-encryption.schema.json
// Input: schemas/encrypted-envelope.schema.json
// Bindings: tools/closed-model-bindings.json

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
