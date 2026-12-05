// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/event-payload.schema.json
// sha256=4bc67b2b0d609f0bdaa0e5dd6d955c5ca751aec1d058266375d53c36220ccc55
//
// Input: schemas/common-ids.schema.json
// sha256=f562e409be55cfeb8a380557ff3599788788999ecf9862c7f216c6b8fcaad55e
//
// Input: schemas/current-state.schema.json
// sha256=7d52399bc70b7a30f255333d895459b102ff31177e44aa3bf50fd677d2e8676f
//
// Bindings: tools/closed-model-bindings.json
// sha256=d44018b0dbe87bd1d6c79b05146970189d45b7a27bf81217d55502348829af61

/// Counterpart: `event-payload.schema.json#/$defs/agent_interaction_set_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_interaction_set_payload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AgentInteractionSetPayload {
    pub agent_account_id: AccountId,
    pub controller_account_id: AccountId,
    pub interaction_mode: AgentInteractionMode,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub expected_commit_id: Option<RealmCommitId>,
}

/// Counterpart: `current-state.schema.json#/$defs/agent_interaction_value`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/current-state.schema.json#/$defs/agent_interaction_value`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AgentInteractionCurrentValue {
    pub controller_account_id: AccountId,
    pub interaction_mode: AgentInteractionMode,
}

/// Counterpart: `current-state.schema.json#/$defs/current_agent_interaction/properties/selector`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/current-state.schema.json#/$defs/current_agent_interaction/
/// properties/selector`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AgentInteractionExactCurrentSelector {
    pub kind: AgentInteractionSelectorKind,
    pub agent_account_id: AccountId,
}

/// Counterpart: `current-state.schema.json#/$defs/current_agent_interaction`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/current-state.schema.json#/$defs/current_agent_interaction`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct CurrentAgentInteraction {
    pub selector: AgentInteractionExactCurrentSelector,
    pub source_stream_ref: CommitStreamRef,
    pub revision: CurrentRevision,
    pub value: AgentInteractionCurrentValue,
}
