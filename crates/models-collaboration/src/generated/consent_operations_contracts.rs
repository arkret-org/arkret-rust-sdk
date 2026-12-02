// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/current-state.schema.json
// sha256=055cda547ee8a49f66b737efd1dc70efd0e3ac6de896f772caea86189202c9a7
//
// Bindings: tools/closed-model-bindings.json
// sha256=a81c3d05027e5b5a499bd1ff1b03c9a8e56f47f5e3654a2b67f878a15d98a8e8

/// Counterpart: `current-state.schema.json#/$defs/consent_value`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
/// Closed `current-state.schema.json#/$defs/consent_value`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentValue {
    pub permissions: Vec<crate::events_payloads::consent::ConsentPermission>,
}
