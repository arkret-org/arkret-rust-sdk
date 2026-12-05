// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/realm-join-intake.schema.json
// sha256=7d242cde882521a36acbc744af21055708cb47bd4c19b20a6a46e22c69aeffb7
//
// Input: schemas/realm-commit.schema.json
// sha256=6619ed2e2fa0e9e7c8620a7d0a53426240b5cd3cf82f1fa7f086834a355eea19
//
// Input: schemas/agent-operations.schema.json
// sha256=577c56821c07968a5461908fc7fab586a3da0ff30952b96139e18ca3d96ddb92
//
// Bindings: tools/closed-model-bindings.json
// sha256=6d36ef861db2f8d9264f02c80c33ebb1ac0bd77762f89540022b9ec58d4d03c0

/// Counterpart: `realm-join-intake.schema.json#/$defs/peer_bootstrap_request_body`.
/// A candidate names the authority-signed RealmCommit that admitted its
/// membership. The Commit id alone addresses that admission: the bootstrap
/// answer is derived from the authority's own stream, so the request carries no
/// client-supplied Event coordinates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRealmJoinBootstrapRequestBody {
    pub request_id: RequestId,
    pub realm_id: RealmId,
    pub member_account_id: AccountId,
    pub membership_commit_id: RealmCommitId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub history_stream_ref: Option<CommitStreamRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub content_intent: Option<OwnedAgentContentIntent>,
}

/// Counterpart: `realm-join-intake.schema.json#/$defs/owned_agent_content_intent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedAgentContentIntent {
    pub controller_account_id: AccountId,
    pub controller_membership_commit_id: RealmCommitId,
    pub agent_key_authorization_ref: arkret_wire::EventId,
    pub action: OwnedAgentContentAction,
    pub effective_scope: arkret_wire::ScopeRef,
    pub request_digest: arkret_wire::Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub strand_id: Option<arkret_wire::StrandId>,
}
