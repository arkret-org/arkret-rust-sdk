// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/agent-operations.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/principal-operations.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `principal-operations.schema.json#/$defs/participation_bits`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipationBits {
    pub message_creation_allowed: bool,
    pub reaction_addition_allowed: bool,
    pub reaction_removal_allowed: bool,
    pub third_party_mention_delivery_allowed: bool,
    pub acting_on_behalf_allowed: bool,
}

/// Counterpart: `principal-operations.schema.json#/$defs/participation_scope`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum ParticipationScope {
    #[serde(rename = "realm")]
    Realm {
        realm_id: arkret_wire::RealmId,
    },
    #[serde(rename = "strand")]
    Strand {
        realm_id: arkret_wire::RealmId,
        strand_id: arkret_wire::StrandId,
    },
}
