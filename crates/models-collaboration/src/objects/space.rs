//! Space container model.

use std::collections::{BTreeMap, BTreeSet};

use arkret_canonical::Timestamp;
use arkret_models_crypto::encrypted_envelope::EncryptedEnvelope;
use arkret_wire::{ActorId, BlobRef, RealmId, Result, SchemaId, SpaceId, SpaceState, WireError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Validate a resolved canonical structural target. Callers must establish
/// readability and basis completeness before exposing a Realm mismatch.
pub fn validate_space_target(
    child_realm_id: &str,
    target_realm_id: &str,
    target_is_active: bool,
) -> std::result::Result<(), &'static str> {
    if child_realm_id != target_realm_id {
        return Err("space_realm_mismatch");
    }
    if !target_is_active {
        return Err("space_not_active");
    }
    Ok(())
}

/// Resolved structural facts, independent of presentation filters.
pub struct SpaceStructureNode<'a> {
    pub realm_id: &'a str,
    pub parent_space_id: Option<&'a str>,
    pub active: bool,
}

/// Validate the entire proposed ancestor chain, failing closed on missing facts.
pub fn validate_space_parent_chain<'a>(
    child_id: &str,
    child_realm_id: &str,
    parent_id: Option<&'a str>,
    lookup: impl Fn(&str) -> Option<SpaceStructureNode<'a>>,
) -> std::result::Result<(), &'static str> {
    let mut next = parent_id;
    let mut seen = BTreeSet::new();
    while let Some(id) = next {
        if id == child_id || !seen.insert(id) {
            return Err("space_parent_cycle");
        }
        let node = lookup(id).ok_or("space_parent_unreadable")?;
        validate_space_target(
            child_realm_id,
            node.realm_id,
            next != parent_id || node.active,
        )?;
        next = node.parent_space_id;
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Space {
    /// The object id.
    ///
    /// Absent on the create payload: this kind's registry `id_source` is
    /// `event_derived`, so the id is `from_event_id(&create.event_id)` and a
    /// payload copy would be a second, forgeable truth (spec
    /// `zh/models/common-fields.md` section 6.0). Present on every projected
    /// snapshot, where the receiver has already derived it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub id: Option<SpaceId>,
    pub schema: String,
    pub realm_id: RealmId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub parent_space_id: Option<SpaceId>,
    // Declaration order mirrors `spec/v1/artifacts/schemas/space.schema.json`
    // (common-fields §3.2): the discriminator cluster `kind, rank, schema_refs`
    // precedes `title, summary`.
    pub kind: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub rank: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub schema_refs: arkret_canonical::OptionalField<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub title: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub summary: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub labels: arkret_canonical::OptionalField<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    #[serde(with = "space_fields")]
    pub fields: arkret_canonical::OptionalField<BTreeMap<String, Value>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub avatar_blob_ref: Option<BlobRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub encrypted_metadata: Option<EncryptedEnvelope>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub state: Option<SpaceState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub state_changed_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub created_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub created_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub updated_by: Option<ActorId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
}

impl serde::Serialize for Space {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if !self.valid_lifecycle() {
            return Err(serde::ser::Error::custom("invalid Space lifecycle fields"));
        }
        Self::serialize(self, serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Space {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        if !value.valid_lifecycle() {
            return Err(serde::de::Error::custom("invalid Space lifecycle fields"));
        }
        Ok(value)
    }
}

impl Space {
    /// This shape also requires a matching object-redaction row at the same cut.
    pub fn is_erasure_tombstone(&self) -> bool {
        self.state == Some(SpaceState::Tombstoned)
            && self.id.is_some()
            && self.state_changed_at.is_some()
            && self.title.is_none()
            && self.summary.is_none()
            && self.labels.is_absent()
            && self.avatar_blob_ref.is_none()
            && self.encrypted_metadata.is_none()
    }

    fn valid_lifecycle(&self) -> bool {
        if matches!(
            self.state,
            Some(SpaceState::Archived | SpaceState::Tombstoned)
        ) && self.state_changed_at.is_none()
        {
            return false;
        }
        self.is_erasure_tombstone()
            || (self.created_at.is_some()
                && self.created_by.is_some()
                && self.title.is_some() != self.encrypted_metadata.is_some())
    }

    pub const SCHEMA: &'static str = SchemaId::SPACE_V1;
    pub fn new(
        id: SpaceId,
        realm_id: RealmId,
        kind: impl Into<String>,
        title: impl Into<String>,
        created_by: ActorId,
    ) -> Self {
        Self {
            id: Some(id),
            schema: SchemaId::SPACE_V1.to_owned(),
            realm_id,

            parent_space_id: None,
            kind: kind.into(),
            rank: None,
            schema_refs: Default::default(),
            title: Some(title.into()),
            summary: None,
            labels: Default::default(),
            fields: Default::default(),
            avatar_blob_ref: None,
            encrypted_metadata: None,
            state: Some(SpaceState::Active),
            state_changed_at: None,
            created_by: Some(created_by),
            created_at: Some(arkret_canonical::normalize_timestamp_canonical(
                Timestamp::now(),
            )),
            updated_by: None,
            updated_at: None,
        }
    }

    /// Build the Space body of an `ak.space.create` payload.
    ///
    /// [`Space::new`] takes an id because it also describes a projected Space.
    /// A create payload carries none: `ak.space.create` is
    /// `id_source: event_derived`, so the id is `retype(create.event_id)` and a
    /// payload copy would be a second, forgeable truth (spec
    /// `zh/models/common-fields.md` section 6.0). Use this constructor to author
    /// one instead of minting a placeholder id and clearing it afterwards.
    pub fn create_object(
        realm_id: RealmId,
        kind: impl Into<String>,
        title: impl Into<String>,
        created_by: ActorId,
    ) -> Self {
        Self {
            id: None,
            schema: SchemaId::SPACE_V1.to_owned(),
            realm_id,

            parent_space_id: None,
            kind: kind.into(),
            rank: None,
            schema_refs: Default::default(),
            title: Some(title.into()),
            summary: None,
            labels: Default::default(),
            fields: Default::default(),
            avatar_blob_ref: None,
            encrypted_metadata: None,
            state: Some(SpaceState::Active),
            state_changed_at: None,
            created_by: Some(created_by),
            created_at: Some(arkret_canonical::normalize_timestamp_canonical(
                Timestamp::now(),
            )),
            updated_by: None,
            updated_at: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self
            .schema_refs
            .iter()
            .any(|id| !arkret_wire::CurrentSelector::is_schema_definition_id(id))
        {
            return Err(WireError::Protocol(
                "invalid or reserved space schema_ref".into(),
            ));
        }
        if self.kind.trim().is_empty() {
            return Err(WireError::Protocol(
                "space kind must not be empty".to_owned(),
            ));
        }
        if !self.valid_lifecycle() {
            return Err(WireError::Protocol("invalid Space lifecycle fields".into()));
        }
        if !self.is_erasure_tombstone()
            && self.encrypted_metadata.is_none()
            && self
                .title
                .as_ref()
                .is_none_or(|title| title.trim().is_empty())
        {
            return Err(WireError::Protocol(
                "space title must not be empty".to_owned(),
            ));
        }
        if self.encrypted_metadata.is_some()
            && (self.title.is_some()
                || self.summary.is_some()
                || !self.labels.is_empty()
                || self.avatar_blob_ref.is_some()
                || self.fields.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "max_active_strand_count" | "active_strand_count_enforcement"
                    )
                }))
        {
            return Err(WireError::Protocol(
                "encrypted Space metadata cannot contain a plaintext user metadata mirror"
                    .to_owned(),
            ));
        }
        if self.labels.len() > 64
            || self.labels.iter().any(|label| label.chars().count() > 128)
            || self.labels.iter().collect::<BTreeSet<_>>().len() != self.labels.len()
        {
            return Err(WireError::Protocol(
                "space labels must contain at most 64 entries of at most 128 bytes".to_owned(),
            ));
        }
        let max_active_strand_count = self.fields.get("max_active_strand_count");
        let enforcement = self.fields.get("active_strand_count_enforcement");
        if self.kind != "list" && (max_active_strand_count.is_some() || enforcement.is_some()) {
            return Err(WireError::Protocol(
                "space WIP policy is only valid for kind=list".to_owned(),
            ));
        }
        if let Some(limit) = max_active_strand_count {
            let valid = limit
                .as_u64()
                .is_some_and(|limit| (1..=100_000).contains(&limit));
            if !valid || enforcement.is_none() {
                return Err(WireError::Protocol(
                    "list space max_active_strand_count requires 1..=100000 and active_strand_count_enforcement".to_owned(),
                ));
            }
        }
        if let Some(enforcement) = enforcement
            && (max_active_strand_count.is_none()
                || !matches!(
                    enforcement.as_str(),
                    Some("warn" | "reject" | "require_review")
                ))
        {
            return Err(WireError::Protocol(
                "space active_strand_count_enforcement requires a registered value and max_active_strand_count".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Decrypted Space user metadata, distinct from public structural policy.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceMetadata {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub summary: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub labels: arkret_canonical::OptionalField<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    #[serde(with = "space_metadata_fields")]
    pub fields: arkret_canonical::OptionalField<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub avatar_blob_ref: Option<BlobRef>,
}

impl SpaceMetadata {
    pub fn title(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            summary: None,
            labels: Default::default(),
            fields: Default::default(),
            avatar_blob_ref: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.title.trim().is_empty()
            || self.title.chars().count() > 256
            || self
                .summary
                .as_ref()
                .is_some_and(|value| value.chars().count() > 2048)
            || self.labels.len() > 64
            || self.labels.iter().any(|label| label.chars().count() > 128)
            || self.labels.iter().collect::<BTreeSet<_>>().len() != self.labels.len()
            || self.fields.keys().any(|key| {
                matches!(
                    key.as_str(),
                    "rank" | "max_active_strand_count" | "active_strand_count_enforcement"
                )
            })
        {
            return Err(WireError::Protocol(
                "Space user metadata violates its closed plaintext contract".to_owned(),
            ));
        }
        Ok(())
    }
}

fn validate_space_fields(
    fields: &BTreeMap<String, Value>,
) -> std::result::Result<(), &'static str> {
    if fields.len() > 64
        || arkret_canonical::canonical_json_bytes(fields)
            .map_err(|_| "invalid Space fields")?
            .len()
            > 65536
    {
        return Err("Space fields exceed their bounds");
    }
    if fields.keys().any(|key| {
        key.len() > 64
            || !key.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            || !key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || key.starts_with("encrypted_")
            || key.starts_with("ak_")
            || key.starts_with("x_crit_")
    }) {
        return Err("invalid Space field key");
    }
    if fields.contains_key("rank") {
        return Err("rank belongs to Space");
    }
    let mode = fields.get("active_strand_count_enforcement");
    if mode.is_some_and(|v| !matches!(v.as_str(), Some("warn" | "reject" | "require_review"))) {
        return Err("invalid active_strand_count_enforcement");
    }
    if let Some(max) = fields.get("max_active_strand_count") {
        if mode.is_none() || !matches!(max.as_u64(), Some(1..=100000)) {
            return Err("invalid active strand count or missing enforcement");
        }
    }
    Ok(())
}
arkret_wire::checked_wire_field!(
    space_fields,
    arkret_canonical::OptionalField<std::collections::BTreeMap<String, serde_json::Value>>,
    super::validate_space_fields
);

fn validate_space_metadata_fields(
    fields: &BTreeMap<String, Value>,
) -> std::result::Result<(), &'static str> {
    if fields.contains_key("max_active_strand_count")
        || fields.contains_key("active_strand_count_enforcement")
    {
        return Err("list policy belongs to Space");
    }
    validate_space_fields(fields)
}
arkret_wire::checked_wire_field!(
    space_metadata_fields,
    arkret_canonical::OptionalField<std::collections::BTreeMap<String, serde_json::Value>>,
    super::validate_space_metadata_fields
);
