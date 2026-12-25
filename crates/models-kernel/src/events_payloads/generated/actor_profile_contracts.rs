// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/actor-profile.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/event-payload.schema.json
// Input: schemas/patch.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `event-payload.schema.json#/$defs/actor_profile_create_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/actor_profile_create_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorProfileCreatePayload {
    pub object: ActorProfileDefinition,
}

/// Counterpart: `event-payload.schema.json#/$defs/actor_profile_update_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/actor_profile_update_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorProfileUpdatePayload {
    pub expected_commit_id: arkret_wire::StreamCommitId,
    pub actor_profile_id: ActorProfileId,
    pub patch: Patch,
}
