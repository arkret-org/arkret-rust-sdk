// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/event-payload.schema.json
// Input: schemas/string-profiles.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `event-payload.schema.json#/$defs/policy_action_document`.
/// `policy_action_document`: the sole v1 approval-action document family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyActionDocument {
    pub action: arkret_wire::PolicyActionName,
    pub approval_required: bool,
    pub min_approver_count: u64,
    pub policy_scope: String,
}

/// Counterpart: `event-payload.schema.json#/$defs/schema_define_state_payload`.
/// `ak.schema.define` payload (`schema_define_state_payload`). `value` is an
/// open JSON Schema 2020-12 document whose `$id` is the definition subject.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaDefineStatePayload {
    #[serde(with = "schema_document")]
    pub value: Map<String, Value>,
}

/// Counterpart: `event-payload.schema.json#/$defs/policy_action_state_payload`.
/// `ak.policy.action` payload (`policy_action_state_payload`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyActionStatePayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub policy_id: Option<PolicyId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub policy_action_name: Option<arkret_wire::RealmPolicyActionId>,
    pub value: PolicyActionDocument,
}
