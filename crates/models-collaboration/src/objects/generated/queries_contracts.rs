// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/query.schema.json
// sha256=8b2e1542801ae4137d13b6b273aa16c2da051d68c20ee5329e69bb33ecd89c50
//
// Bindings: tools/closed-model-bindings.json
// sha256=740de1ee9f9db587f28e189fed7f0c16c746633b2232220c6c9660205d897d94

/// Counterpart: `query.schema.json#/$defs/sort_specification`.
/// Counterpart for `spec/v1/artifacts/schemas/query.schema.json#/$defs/sort_specification`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SortSpecification {
    pub field: String,
    pub direction: SortDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub nulls: Option<NullsOrder>,
}
