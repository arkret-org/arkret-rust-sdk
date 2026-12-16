// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/agent-operations.schema.json
// Input: schemas/common-ids.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `agent-operations.schema.json#/$defs/sidecar_participant_authority_preimage`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarParticipantAuthorityPreimage {
    pub domain: String,
    pub realm_id: RealmId,
    pub source_realm_id: RealmId,
    pub controller_account_id: AccountId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "controller_join_event_id")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub controller_join_event_ref: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub desired_agents: Option<Vec<SidecarParticipantAuthorityAgent>>,
    #[serde(rename = "sidecar_kind")]
    pub mode: SidecarAudienceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "solo_intent_event_id")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub solo_intent_event_ref: Option<EventId>,
}
