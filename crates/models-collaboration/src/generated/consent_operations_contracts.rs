// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/current-state.schema.json
// Input: schemas/event-payload.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `current-state.schema.json#/$defs/consent_value`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
/// Closed `current-state.schema.json#/$defs/consent_value`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentValue {
    pub permissions: Vec<arkret_models_kernel::events_payloads::consent::ConsentPermission>,
}
