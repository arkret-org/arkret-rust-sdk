// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/event-payload.schema.json
// sha256=2ae672e697953f49ccda508aea75e42d129bd4649954e7629fc6bebc39c65f59
//
// Bindings: tools/closed-model-bindings.json
// sha256=a24aff3c54738ead889e2070bd1a6353cf39d202a75370ac7d7832f90ea74c9b

/// Counterpart: `event-payload.schema.json#/$defs/relation_create_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/relation_create_payload`.
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelationCreatePayload {
    pub primary_conflict_domain: RelationPrimaryConflictDomain,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub expected_commit_id: Option<RealmCommitId>,
    pub relation: RelationDefinition,
}

/// Counterpart: `event-payload.schema.json#/$defs/relation_update_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/relation_update_payload`.
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelationUpdatePayload {
    pub primary_conflict_domain: RelationPrimaryConflictDomain,
    pub expected_commit_id: RealmCommitId,
    pub patch: Patch,
    pub relation_id: RelationId,
}

/// Counterpart: `event-payload.schema.json#/$defs/relation_tombstone_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/relation_tombstone_payload`.
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelationTombstonePayload {
    pub primary_conflict_domain: RelationPrimaryConflictDomain,
    pub expected_commit_id: RealmCommitId,
    pub relation_id: RelationId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<NonEmptyString>,
}
