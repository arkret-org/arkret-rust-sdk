// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/actor-profile.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/private-profile-fields.schema.json
// Input: schemas/string-profiles.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `actor-profile.schema.json#/$defs/actor_profile_definition`.
/// The closed author region of `ak.actor_profile.create`
/// (`actor-profile.schema.json#/$defs/actor_profile_definition`).
///
/// `schema`, `realm_id`, `created_at`, `updated_by` and `updated_at` are
/// reducer derivations and `id`/`resolution` are never authored, so none of
/// them is representable here. `principal_id` and `actor_kind` are author
/// input and create-locked afterwards.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorProfileDefinition {
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<DidCoreId>,
    pub actor_kind: ActorKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub agent_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub avatar_blob_ref: Option<BlobRef>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accountable_principal_ids: Option<Vec<DidCoreId>>,
    #[serde(with = "optional_profile_fields")]
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub profile_fields: arkret_canonical::OptionalField<BTreeMap<String, Value>>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<ActorId>,
}

/// Counterpart: `private-profile-fields.schema.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateProfileFields {
    #[serde(with = "private_profile_fields")]
    pub profile_fields: BTreeMap<String, Value>,
}
