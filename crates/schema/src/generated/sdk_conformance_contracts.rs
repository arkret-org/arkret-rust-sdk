// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/common-ids.schema.json
// Input: schemas/sdk-conformance-claim.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `sdk-conformance-claim.schema.json#/$defs/issuer`.
/// `spec/v1/artifacts/schemas/sdk-conformance-claim.schema.json#/$defs/issuer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkClaimIssuer {
    pub id: DidCoreId,
    pub verification_method: DidUrl,
}
