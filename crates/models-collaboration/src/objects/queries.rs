//! Query, filter, and sort wire shapes.

use arkret_wire::{
    FilterOperator, NullsOrder, RelationDirection, RelationKind, Result, SortDirection, WireError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::objects::relation::RelationEndpoint;

/// Optional creation-time bounds for search, with a non-empty half-open interval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SearchTimeRangeWire", deny_unknown_fields)]
pub struct SearchTimeRange {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub not_before: Option<arkret_canonical::Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub expires_at: Option<arkret_canonical::Timestamp>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchTimeRangeWire {
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    not_before: Option<arkret_canonical::Timestamp>,
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    expires_at: Option<arkret_canonical::Timestamp>,
}

impl TryFrom<SearchTimeRangeWire> for SearchTimeRange {
    type Error = WireError;

    fn try_from(wire: SearchTimeRangeWire) -> Result<Self> {
        let range = Self {
            not_before: wire.not_before,
            expires_at: wire.expires_at,
        };
        range.validate()?;
        Ok(range)
    }
}

impl SearchTimeRange {
    pub fn validate(&self) -> Result<()> {
        if (self.not_before.is_none() && self.expires_at.is_none())
            || self
                .not_before
                .zip(self.expires_at)
                .is_some_and(|(start, end)| start >= end)
        {
            return Err(WireError::Protocol(
                "search time range must be non-empty and increasing".into(),
            ));
        }
        Ok(())
    }
}

/// Object kinds accepted by `query.schema.json#/$defs/search_request_body/properties/object_kinds`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchObjectKind {
    Space,
    Strand,
    Message,
}

/// Lifecycle states accepted by `query.schema.json#/$defs/search_request_body/properties/states`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchObjectState {
    Active,
    Archived,
}

fn has_unique_items<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(index, item)| !items[..index].contains(item))
}

pub fn is_search_match_object_ref(value: &str) -> bool {
    arkret_wire::SpaceId::new(value).is_ok()
        || arkret_wire::StrandId::new(value).is_ok()
        || arkret_wire::MessageId::new(value).is_ok()
}

/// Closed single-Realm read-only full-text search request body
/// (`query.schema.json#/$defs/search_request_body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchRequestBody {
    pub query: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub space_ids: Option<Vec<arkret_wire::SpaceId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub strand_ids: Option<Vec<arkret_wire::StrandId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub object_kinds: Option<Vec<SearchObjectKind>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub stages: Option<Vec<arkret_wire::ObjectStage>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub states: Option<Vec<SearchObjectState>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub assigned_actor_ids: Option<Vec<arkret_wire::ActorId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub time_range: Option<SearchTimeRange>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub include_committed_events: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cursor: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub limit: Option<u32>,
}

impl SearchRequestBody {
    pub fn validate(&self) -> Result<()> {
        let query_len = self.query.chars().count();
        if query_len == 0
            || query_len > 512
            || self.limit.is_some_and(|limit| !(1..=100).contains(&limit))
        {
            return Err(WireError::Protocol("invalid search query or limit".into()));
        }
        if self
            .space_ids
            .as_deref()
            .is_some_and(|items| !has_unique_items(items))
            || self
                .strand_ids
                .as_deref()
                .is_some_and(|items| !has_unique_items(items))
            || self
                .object_kinds
                .as_deref()
                .is_some_and(|items| !has_unique_items(items))
            || self
                .stages
                .as_deref()
                .is_some_and(|items| !has_unique_items(items))
            || self
                .states
                .as_deref()
                .is_some_and(|items| !has_unique_items(items))
            || self
                .assigned_actor_ids
                .as_deref()
                .is_some_and(|items| !has_unique_items(items))
        {
            return Err(WireError::Protocol(
                "search filter lists require unique items".into(),
            ));
        }
        if let Some(range) = &self.time_range {
            range.validate()?;
        }
        if let Some(cursor) = &self.cursor {
            arkret_wire::cursor::validate_stream_cursor(cursor, "search cursor")?;
        }
        Ok(())
    }
}

/// One caller-authorized plaintext search match anchored to its committed Event and StreamCommit
/// (`query.schema.json#/$defs/search_match_view`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchMatchView {
    pub object_ref: String,
    #[serde(
        serialize_with = "arkret_wire::ScopeRef::serialize_chat",
        deserialize_with = "arkret_wire::ScopeRef::deserialize_chat"
    )]
    pub scope_ref: arkret_wire::ScopeRef,
    pub event_id: arkret_wire::EventId,
    pub commit_id: arkret_wire::StreamCommitId,
    pub stream_position: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub snippet: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub committed_event: Option<Box<arkret_wire::CommittedEventView>>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: arkret_canonical::Timestamp,
}

impl SearchMatchView {
    pub fn validate(&self) -> Result<()> {
        if !is_search_match_object_ref(&self.object_ref) {
            return Err(WireError::Protocol(
                "search match object_ref must be a Space, Strand, or Message ID".into(),
            ));
        }
        self.scope_ref.validate_chat()?;
        if self.stream_position > 9_007_199_254_740_991 {
            return Err(WireError::Protocol(
                "search match stream_position exceeds safe integer range".into(),
            ));
        }
        if let Some(snippet) = &self.snippet {
            arkret_wire::validate_short_text(snippet, 512)?;
        }
        Ok(())
    }
}

/// Paginated read-only search response for `POST /_arkret/self/realms/{realm_id}/search`
/// (`query.schema.json#/$defs/search_response_body`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchResponseBody {
    pub matches: Vec<SearchMatchView>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

impl SearchResponseBody {
    pub fn validate(&self) -> Result<()> {
        if self.matches.len() > 100 {
            return Err(WireError::Protocol(
                "search response matches exceeds maximum page size 100".into(),
            ));
        }
        if self.has_more != self.next_cursor.is_some() {
            return Err(WireError::Protocol(
                "search response next_cursor presence must match has_more".into(),
            ));
        }
        if let Some(cursor) = &self.next_cursor {
            arkret_wire::cursor::validate_stream_cursor(cursor, "search next_cursor")?;
        }
        for entry in &self.matches {
            entry.validate()?;
        }
        Ok(())
    }
}

#[test]
fn search_time_range_rejects_empty_inverted_and_unknown_bounds() {
    use serde_json::json;

    for invalid in [
        json!({}),
        json!({"not_before": null}),
        json!({"not_before": "2026-12-19T00:00:00.000Z", "expires_at": "2026-12-19T00:00:00.000Z"}),
        json!({"not_before": "2026-12-19T00:01:00.000Z", "expires_at": "2026-12-19T00:00:00.000Z"}),
        json!({"not_before": "2026-12-19T00:00:00.000Z", "unregistered": true}),
    ] {
        assert!(serde_json::from_value::<SearchTimeRange>(invalid).is_err());
    }
    let valid =
        json!({"query": "report", "time_range": {"not_before": "2026-12-19T00:00:00.000Z"}});
    let search: SearchRequestBody = serde_json::from_value(valid.clone()).unwrap();
    search.validate().unwrap();
    assert_eq!(serde_json::to_value(search).unwrap(), valid);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
/// Wire boundary: `query.schema.json#/$defs/field_filter`.
#[serde(deny_unknown_fields)]
pub struct FieldFilter {
    #[serde(deserialize_with = "deserialize_filter_field")]
    pub field: String,
    pub operator: FilterOperator,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_optional_value_preserving_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub value: Option<Value>,
}

impl FieldFilter {
    pub fn validate(&self) -> Result<()> {
        validate_filter_field(&self.field)
    }
}

fn validate_filter_field(field: &str) -> Result<()> {
    if field.split('.').any(|part| {
        part.is_empty()
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }) {
        return Err(WireError::Protocol(
            "invalid query filter field path".into(),
        ));
    }
    Ok(())
}

fn deserialize_filter_field<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    let field = String::deserialize(deserializer)?;
    validate_filter_field(&field).map_err(serde::de::Error::custom)?;
    Ok(field)
}

fn deserialize_nonempty_filters<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<Filter>, D::Error> {
    let filters = Vec::<Filter>::deserialize(deserializer)?;
    if filters.is_empty() {
        return Err(serde::de::Error::custom(
            "boolean filter requires at least one operand",
        ));
    }
    Ok(filters)
}

/// Wire boundary: `query.schema.json#/$defs/query_filter`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Filter {
    Predicate(FieldFilter),
    And {
        #[serde(deserialize_with = "deserialize_nonempty_filters")]
        and: Vec<Filter>,
    },
    Or {
        #[serde(deserialize_with = "deserialize_nonempty_filters")]
        or: Vec<Filter>,
    },
    Not {
        not: Box<Filter>,
    },
}

impl Filter {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Predicate(predicate) => predicate.validate(),
            Self::And { and: filters } | Self::Or { or: filters } => {
                if filters.is_empty() {
                    return Err(WireError::Protocol(
                        "boolean filter requires at least one operand".into(),
                    ));
                }
                filters.iter().try_for_each(Self::validate)
            }
            Self::Not { not } => not.validate(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationQuery {
    pub kind: RelationKind,
    pub direction: RelationDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub source_ref: Option<RelationEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_ref: Option<RelationEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub depth: Option<u32>,
}

impl RelationQuery {
    pub fn validate_endpoints(&self) -> Result<()> {
        for endpoint in self.source_ref.iter().chain(self.target_ref.iter()) {
            endpoint.validate()?;
        }
        Ok(())
    }
}

include!("generated/queries_contracts.rs");

fn validate_query_realms(realms: &[arkret_wire::RealmId]) -> std::result::Result<(), &'static str> {
    if realms.is_empty()
        || realms
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != realms.len()
    {
        return Err("query requires a nonempty list of distinct Realms");
    }
    Ok(())
}

fn serialize_query_realms<S: serde::Serializer>(
    realms: &[arkret_wire::RealmId],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    validate_query_realms(realms).map_err(serde::ser::Error::custom)?;
    realms.serialize(serializer)
}
fn deserialize_query_realms<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<arkret_wire::RealmId>, D::Error> {
    let values = Vec::<arkret_wire::RealmId>::deserialize(deserializer)?;
    validate_query_realms(&values).map_err(serde::de::Error::custom)?;
    Ok(values)
}

impl QueryRequestBody {
    pub fn validate(&self) -> Result<()> {
        validate_query_realms(&self.realm_ids)
            .map_err(|error| WireError::Protocol(error.into()))?;
        if self.limit.is_some_and(|limit| !(1..=1000).contains(&limit))
            || self
                .object_kinds
                .as_ref()
                .is_some_and(|kinds| kinds.is_empty() || kinds.iter().any(String::is_empty))
            || self.facets.as_ref().is_some_and(|facets| {
                facets.is_empty()
                    || facets
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        != facets.len()
            })
            || self
                .order_by
                .as_ref()
                .is_some_and(|order| order.iter().any(|entry| entry.field.is_empty()))
        {
            return Err(WireError::Protocol("invalid query bounds or facets".into()));
        }
        if let Some(relation) = &self.relation {
            relation.validate_endpoints()?;
        }
        for filter in self.filters.iter().flatten() {
            filter.validate()?;
        }
        if let Some(cursor) = &self.cursor {
            arkret_wire::cursor::validate_stream_cursor(cursor, "query cursor")?;
        }
        if let Some(wait) = &self.wait_for {
            arkret_wire::cursor::validate_stream_cursor(wait, "query wait_for")?;
        }
        Ok(())
    }
}
