// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/actor-profile.schema.json
// Input: schemas/applet-install-plan.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/decimal-integers.schema.json
// Input: schemas/realm-actor.schema.json
// Input: schemas/stream-commit.schema.json
// Input: schemas/string-profiles.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `stream-commit.schema.json#/$defs/realm_control_stream_ref/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmActorControlScopeKind {
    #[serde(rename = "realm_control")]
    RealmControl,
}

/// Counterpart: `realm-actor.schema.json#/$defs/control_scope`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmActorControlScope {
    pub kind: RealmActorControlScopeKind,
    pub realm_id: arkret_wire::RealmId,
}

/// Counterpart: `realm-actor.schema.json#/$defs/create_payload/properties/actor_role`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmActorCreatePayloadActorRole {
    #[serde(rename = "bot")]
    Bot,
}

/// Counterpart: `realm-actor.schema.json#/$defs/create_payload`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmActorCreatePayload {
    pub schema: String,
    pub applet_id: arkret_wire::AppletId,
    pub service_id: arkret_wire::DidCoreId,
    pub actor_role: RealmActorCreatePayloadActorRole,
    pub request_id: arkret_wire::RequestId,
    pub creation_scope: arkret_wire::ScopeRef,
    pub registration_ref: arkret_wire::EventId,
    #[serde(rename = "creation_authorization_grant_id")]
    pub creation_authorization_ref: arkret_wire::GrantId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub expected_commit_id: Option<super::NoBotPredecessor>,
    pub active_endpoint_keys: Vec<RealmActorEndpointKey>,
    pub profile: RealmActorProfile,
}

/// Counterpart: `realm-actor.schema.json#/$defs/status_set_payload/properties/gate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmActorStatusSetPayloadGate {
    #[serde(rename = "governance")]
    Governance,
    #[serde(rename = "owner")]
    Owner,
}

/// Counterpart: `realm-actor.schema.json#/$defs/status_set_payload/properties/state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmActorStatusSetPayloadState {
    #[serde(rename = "active")]
    Active,
    #[serde(rename = "paused")]
    Paused,
    #[serde(rename = "retired")]
    Retired,
}

/// Counterpart: `realm-actor.schema.json#/$defs/status_set_payload`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmActorStatusSetPayload {
    pub target_actor_id: arkret_wire::ActorId,
    pub gate: RealmActorStatusSetPayloadGate,
    pub expected_commit_id: arkret_wire::StreamCommitId,
    pub state: RealmActorStatusSetPayloadState,
}

/// Counterpart: `realm-actor.schema.json#/$defs/manager_acceptance_transcript`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmActorManagerAcceptanceTranscript {
    pub expected_commit_id: arkret_wire::StreamCommitId,
    pub bot_id: String,
    pub new_service_id: arkret_wire::DidCoreId,
    #[serde(rename = "new_registration_event_id")]
    pub new_registration_ref: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub next_control_generation: u64,
    pub active_endpoint_keys: Vec<RealmActorEndpointKey>,
}

/// Counterpart: `realm-actor.schema.json#/$defs/resource/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmActorResourceKind {
    #[serde(rename = "realm_actor")]
    RealmActor,
}

/// Counterpart: `realm-actor.schema.json#/$defs/resource`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmActorResource {
    pub kind: RealmActorResourceKind,
    pub actor_id: arkret_wire::ActorId,
}

/// Counterpart: `realm-actor.schema.json#/$defs/endpoint_key`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmActorEndpointKey {
    pub device_id: arkret_wire::DeviceId,
    pub device_public_key_did: arkret_wire::DidKey,
    pub hpke_key: String,
    pub possession_signature: String,
}

/// Counterpart: `realm-actor.schema.json#/$defs/profile`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmActorProfile {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub avatar_blob_ref: Option<arkret_wire::BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub applet_interaction: Option<arkret_models_identity::AppletInteractionIntent>,
}
