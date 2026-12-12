// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/common-ids.schema.json
// Input: schemas/query.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `query.schema.json#/$defs/sort_specification`.
/// Counterpart for `spec/v1/artifacts/schemas/query.schema.json#/$defs/sort_specification`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SortSpecification {
    pub field: String,
    pub direction: SortDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub nulls: Option<NullsOrder>,
}

/// Counterpart: `query.schema.json#/$defs/query_request_body/properties/projection`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum QueryProjection {
    #[serde(rename = "raw")]
    Raw,
    #[serde(rename = "collection")]
    Collection,
    #[serde(rename = "timeline")]
    Timeline,
    #[serde(rename = "graph")]
    Graph,
    #[serde(rename = "document")]
    Document,
    #[serde(rename = "composite")]
    Composite,
}

/// Counterpart: `query.schema.json#/$defs/view_renderer`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum QueryViewRenderer {
    #[serde(rename = "board")]
    Board,
    #[serde(rename = "list")]
    List,
    #[serde(rename = "table")]
    Table,
    #[serde(rename = "calendar")]
    Calendar,
    #[serde(rename = "gantt")]
    Gantt,
    #[serde(rename = "timeline")]
    Timeline,
    #[serde(rename = "thread")]
    Thread,
    #[serde(rename = "chat")]
    Chat,
    #[serde(rename = "forum")]
    Forum,
    #[serde(rename = "graph")]
    Graph,
    #[serde(rename = "tree")]
    Tree,
    #[serde(rename = "document")]
    Document,
    #[serde(rename = "dashboard")]
    Dashboard,
    #[serde(rename = "custom")]
    Custom,
}

/// Counterpart: `query.schema.json#/$defs/query_request_body`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRequestBody {
    #[serde(
        serialize_with = "serialize_query_realms",
        deserialize_with = "deserialize_query_realms"
    )]
    pub realm_ids: Vec<arkret_wire::RealmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub context_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub projection: Option<QueryProjection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub renderer: Option<QueryViewRenderer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub object_kinds: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub facets: Option<Vec<arkret_wire::Facet>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_optional_value_preserving_null"
    )]
    pub relation: Option<Option<RelationQuery>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub filters: Option<Vec<Filter>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub order_by: Option<Vec<SortSpecification>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_optional_value_preserving_null"
    )]
    pub cursor: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub limit: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub wait_for: Option<String>,
}
