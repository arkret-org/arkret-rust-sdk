// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/current-state.schema.json
// sha256=1db82c6b1405fbb0f860ca74673cbd43999e3d263b409e2652e899688230ee17
//
// Bindings: tools/closed-model-bindings.json
// sha256=6eeb52baee523f9fd9c0b6bcae4db1ace981200c8cfb82893965c5178cdeb6f7

/// Counterpart: `current-state.schema.json#/$defs/consent_value`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
/// Closed `current-state.schema.json#/$defs/consent_value`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentValue {
    pub permissions: Vec<crate::events_payloads::consent::ConsentPermission>,
}
