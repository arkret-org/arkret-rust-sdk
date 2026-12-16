// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/principal-operations.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `principal-operations.schema.json#/$defs/sidecar_stream_head`.
/// Accepted refs of one Sidecar's control stream. Only committed refs from that stream are
/// accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SidecarStreamHead {
    #[serde(rename = "create_event_id")]
    pub create_event_ref: EventId,
    #[serde(rename = "authority_event_ids")]
    pub authority_refs: Vec<EventId>,
}
