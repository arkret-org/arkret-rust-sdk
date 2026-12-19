// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/authority-set-policy.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/event-envelope.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `authority-set-policy.schema.json`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritySetPolicy {
    pub schema: String,
    pub authority_set_id: String,
    pub policy_kind: AuthoritySetPolicyKind,
    pub scope_ref: ScopeRef,
    pub source_commit_id: StreamCommitId,
    pub authorization_rules: Vec<AuthoritySetAuthorizationRule>,
}
