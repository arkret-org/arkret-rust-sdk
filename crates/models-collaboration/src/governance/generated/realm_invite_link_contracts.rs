// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/realm-invite-link.schema.json
// sha256=4bccbdd7a32c47075fc9149d869d29849a478f24596443c04efee231175375fb
//
// Input: schemas/time.schema.json
// sha256=7d4e6b177c7028caef664ddbb893c09cef4ffab791f19fbff1d7d710a2104a61
//
// Input: schemas/common-ids.schema.json
// sha256=ae6baf950ed498eca1dd09dead1981d034269b2a6621d17e38826870ecf86bc3
//
// Input: schemas/realm-join-intake.schema.json
// sha256=7d242cde882521a36acbc744af21055708cb47bd4c19b20a6a46e22c69aeffb7
//
// Input: schemas/event-payload.schema.json
// sha256=d1232103456208ca3b21c58cbd7e511b93e3f0f51fd5ae66ee941f0aab9863fe
//
// Bindings: tools/closed-model-bindings.json
// sha256=6d36ef861db2f8d9264f02c80c33ebb1ac0bd77762f89540022b9ec58d4d03c0

/// Counterpart: `realm-invite-link.schema.json#/$defs/proof/properties/signature_algorithm`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmInviteLinkProofAlgorithm {
    #[serde(rename = "Ed25519")]
    Ed25519,
}

/// Counterpart: `realm-invite-link.schema.json#/$defs/proof`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmInviteLinkProof {
    pub signature_algorithm: RealmInviteLinkProofAlgorithm,
    pub transcript_digest: arkret_wire::Hash,
    pub signature: String,
}

/// Counterpart: `realm-invite-link.schema.json#/$defs/limits`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmInviteLinkLimits {
    pub max_lifetime_seconds: u32,
    pub max_use_count_per_link: u32,
}

/// Counterpart: `realm-invite-link.schema.json#/$defs/lifecycle_value`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmInviteLinkLifecycle {
    #[serde(rename = "active")]
    Active,
    #[serde(rename = "revoked")]
    Revoked,
}

/// Counterpart: `realm-invite-link.schema.json#/$defs/status`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RealmInviteLinkStatus {
    #[serde(rename = "active")]
    Active,
    #[serde(rename = "revoked")]
    Revoked,
    #[serde(rename = "expired")]
    Expired,
    #[serde(rename = "exhausted")]
    Exhausted,
}

/// Counterpart: `realm-invite-link.schema.json#/$defs/create_payload`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmInviteLinkCreatePayload {
    pub public_key: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub max_use_count: u32,
}

/// Counterpart: `realm-invite-link.schema.json#/$defs/revoke_payload`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmInviteLinkRevokePayload {
    pub realm_invite_link_id: arkret_wire::RealmInviteLinkId,
}

/// Counterpart: `realm-invite-link.schema.json#/$defs/accept_payload`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmInviteLinkAcceptPayload {
    pub realm_invite_link_id: arkret_wire::RealmInviteLinkId,
    pub subject_account_id: arkret_wire::AccountId,
    pub request_id: arkret_wire::RequestId,
    pub link_proof: RealmInviteLinkProof,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub gate_proofs: Option<Vec<crate::governance::membership_invite::JoinGateProof>>,
}

/// Counterpart: `realm-invite-link.schema.json#/$defs/definition_value`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmInviteLinkDefinitionValue {
    pub public_key: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub max_use_count: u32,
    pub create_event_id: arkret_wire::EventId,
    pub creator_actor_id: arkret_wire::ActorId,
}

/// Counterpart: `realm-invite-link.schema.json#/$defs/use_record`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmInviteLinkUseRecord {
    pub realm_invite_link_id: arkret_wire::RealmInviteLinkId,
    pub subject_account_id: arkret_wire::AccountId,
    pub accept_event_id: arkret_wire::EventId,
}

/// Counterpart: `realm-invite-link.schema.json#/$defs/view`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmInviteLinkView {
    pub realm_invite_link_id: arkret_wire::RealmInviteLinkId,
    pub realm_id: arkret_wire::RealmId,
    pub inviter_account_id: arkret_wire::AccountId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub max_use_count: u32,
    pub use_count: u32,
    pub status: RealmInviteLinkStatus,
    pub create_event_id: arkret_wire::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub evaluated_at: chrono::DateTime<chrono::Utc>,
}
