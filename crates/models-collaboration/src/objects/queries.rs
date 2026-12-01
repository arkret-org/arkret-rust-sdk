//! Query, filter, and sort wire shapes.

use arkret_wire::{
    FilterOperator, NullsOrder, RelationDirection, RelationKind, Result, SortDirection, WireError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::objects::relation::RelationEndpoint;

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
    pub source_ref: Option<RelationEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<RelationEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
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
