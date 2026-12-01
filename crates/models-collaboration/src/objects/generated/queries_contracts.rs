// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/query.schema.json
// sha256=853a99dcbd7ec3dcb506fe57a1495da286fe0a21d77a207275fa7b149e8715cc
//
// Bindings: tools/closed-model-bindings.json
// sha256=6eeb52baee523f9fd9c0b6bcae4db1ace981200c8cfb82893965c5178cdeb6f7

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
