// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/current-state.schema.json
// sha256=f389b12b8e6f916658cfc35b01626621a36d253bbd280941e7d5ecd807491aad
//
// Bindings: tools/closed-model-bindings.json
// sha256=57ae3e4f3a559e27fb4dafdb8d7f0d23df40079de1ac5b90853a8e3b4dfaef04

/// Counterpart: `current-state.schema.json#/$defs/consent_value`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
/// Closed `current-state.schema.json#/$defs/consent_value`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentValue {
    pub permissions: Vec<crate::events_payloads::consent::ConsentPermission>,
}
