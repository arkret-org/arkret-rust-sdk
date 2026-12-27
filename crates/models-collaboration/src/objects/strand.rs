//! Strand model and shared object metadata.

use std::collections::{BTreeMap, BTreeSet};

use arkret_canonical::Timestamp;
use arkret_models_crypto::encrypted_envelope::EncryptedEnvelope;
use arkret_models_kernel::governance::agent_participation::AgentParticipationPolicy;
use arkret_wire::{
    ActorId, ObjectStage, ObjectState, RealmId, Result, SchemaId, SpaceId, StrandId, WireError,
};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events_payloads::ContentBlock;
use crate::objects::profiles::{
    STRAND_TRACK_NAME_DISCUSSION, STRAND_TRACK_NAME_SYNTHESIS, StrandTrack, resolve_primary_track,
    validate_strand_track_name,
};

/// The placed branch of the registered `strand_position` current value.
///
/// The unplaced branch is `Option::<StrandPositionCurrent>::None` on the wire.
/// The Board and Strand belong to the result selector, never to this value;
/// `contains` is derived from this value rather than a canonical Relation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrandPositionCurrent {
    pub list_space_id: SpaceId,
    pub rank: String,
}

/// The single Realm-wide Topic classification of a Direct Conversation Chat.
/// This field belongs to Strand current and never creates a Board position.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrandTopic {
    pub space_id: SpaceId,
    #[serde(deserialize_with = "deserialize_topic_rank")]
    pub rank: String,
}

fn deserialize_topic_rank<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    let rank = String::deserialize(deserializer)?;
    if rank.is_empty() || rank.len() > 128 || !rank.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(serde::de::Error::custom("invalid Topic rank"));
    }
    Ok(rank)
}

fn deserialize_chat_rank<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    let rank = String::deserialize(deserializer)?;
    validate_chat_rank(&rank).map_err(serde::de::Error::custom)?;
    Ok(Some(rank))
}

/// Canonical rank encoding shared with Space and Topic ordering.
pub fn validate_chat_rank(rank: &str) -> Result<()> {
    if rank.is_empty() || rank.len() > 128 || !rank.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(WireError::Protocol("invalid Chat rank".into()));
    }
    Ok(())
}

const STRAND_METADATA_FORBIDDEN_KEYS: &[&str] = &[
    "id",
    "schema",
    "realm_id",
    "stage",
    "stage_changed_at",
    "state",
    "state_changed_at",
    "tracks",
    "scope_circle_id",
    "created_by",
    "created_at",
    "updated_by",
    "updated_at",
    "synthesis_revision",
    "content",
    "encrypted_content",
    "encrypted_payload",
    "topic",
    "chat_rank",
];

/// Extensible user-readable Strand metadata.
#[derive(Clone, Debug, Default)]
pub struct StrandMetadata {
    pub title: Option<String>,
    pub summary: Option<String>,
    pub fields: BTreeMap<String, Value>,
    pub extra: CollaborationExtensions,
}

/// Non-critical collaboration extensions use the narrower 64-byte key profile.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "BTreeMap<String, Value>")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct CollaborationExtensions(arkret_wire::XExtensionMap);

impl std::ops::Deref for CollaborationExtensions {
    type Target = BTreeMap<String, Value>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<BTreeMap<String, Value>> for CollaborationExtensions {
    type Error = &'static str;

    fn try_from(map: BTreeMap<String, Value>) -> std::result::Result<Self, Self::Error> {
        if !map.keys().all(|key| is_valid_x_extension_key(key)) {
            return Err("invalid collaboration extension name");
        }
        Ok(Self(map.try_into()?))
    }
}

fn is_valid_x_extension_key(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("x_") else {
        return false;
    };
    if rest.starts_with("crit_") || rest.is_empty() || rest.len() > 62 {
        return false;
    }
    let mut bytes = rest.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_valid_reverse_dns_extension_key(key: &str) -> bool {
    if key.is_empty()
        || key.len() > 128
        || key.starts_with("encrypted_")
        || key.starts_with("ak_")
        || key.starts_with("ak.")
        || key.starts_with("x_crit_")
    {
        return false;
    }
    let mut segs = key.split('.');
    let Some(first) = segs.next() else {
        return false;
    };
    if first.is_empty()
        || first.len() > 32
        || !first.as_bytes()[0].is_ascii_lowercase()
        || !first
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return false;
    }
    let mut count = 0usize;
    for seg in segs {
        count += 1;
        if seg.is_empty()
            || seg.len() > 63
            || !seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        {
            return false;
        }
    }
    count >= 1
}

fn is_valid_strand_metadata_field_key(key: &str) -> bool {
    if key.is_empty()
        || key.starts_with("encrypted_")
        || key.starts_with("ak_")
        || key.starts_with("x_crit_")
    {
        return false;
    }
    if is_valid_x_extension_key(key) || is_valid_reverse_dns_extension_key(key) {
        return true;
    }
    key.len() <= 64
        && key.as_bytes()[0].is_ascii_lowercase()
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_valid_message_metadata_field_key(key: &str) -> bool {
    is_valid_x_extension_key(key) || is_valid_reverse_dns_extension_key(key)
}

fn validate_strand_metadata_bounds(
    title: &Option<String>,
    summary: &Option<String>,
    fields: &BTreeMap<String, Value>,
    extra: &BTreeMap<String, Value>,
) -> std::result::Result<(), String> {
    let top_count = usize::from(title.is_some())
        + usize::from(summary.is_some())
        + usize::from(!fields.is_empty())
        + extra.len();
    if top_count > 32 {
        return Err("Strand metadata exceeds 32 properties".into());
    }
    for key in extra.keys() {
        if matches!(key.as_str(), "title" | "summary" | "fields")
            || STRAND_METADATA_FORBIDDEN_KEYS.contains(&key.as_str())
            || !is_valid_x_extension_key(key)
        {
            return Err(format!("Strand metadata forbids or rejects `{key}`"));
        }
    }
    if fields.len() > 64 {
        return Err("Strand metadata.fields exceeds 64 properties".into());
    }
    for key in fields.keys() {
        if key == "chat_rank" || !is_valid_strand_metadata_field_key(key) {
            return Err(format!("Strand metadata.fields rejects `{key}`"));
        }
    }
    if arkret_canonical::canonical_json_bytes(fields)
        .map_err(|e| e.to_string())?
        .len()
        > 65_536
    {
        return Err("Strand metadata.fields exceeds 65536 canonical JCS bytes".into());
    }
    Ok(())
}

fn validate_metadata_domain(raw: &Value) -> std::result::Result<(), &'static str> {
    arkret_wire::forbidden_wire::validate_event_payload_forbidden_fields(
        &arkret_wire::EventKind::StrandCreate,
        &serde_json::json!({"object":{"metadata":raw}}),
    )
    .map_err(|_| "reserved Strand metadata field")
}

impl StrandMetadata {
    pub fn with_title(title: impl Into<String>) -> Self {
        Self {
            title: Some(title.into()),
            ..Self::default()
        }
    }
}

impl Serialize for StrandMetadata {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut metadata = serde_json::to_value(&self.extra).map_err(serde::ser::Error::custom)?;
        metadata["fields"] =
            serde_json::to_value(&self.fields).map_err(serde::ser::Error::custom)?;
        validate_metadata_domain(&metadata).map_err(serde::ser::Error::custom)?;
        validate_calendar(&self.fields).map_err(serde::ser::Error::custom)?;
        validate_strand_metadata_bounds(&self.title, &self.summary, &self.fields, &self.extra)
            .map_err(serde::ser::Error::custom)?;
        let mut map = serializer.serialize_map(None)?;
        if let Some(title) = &self.title {
            map.serialize_entry("title", title)?;
        }
        if let Some(summary) = &self.summary {
            map.serialize_entry("summary", summary)?;
        }
        if !self.fields.is_empty() {
            map.serialize_entry("fields", &self.fields)?;
        }
        for (key, value) in self.extra.iter() {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for StrandMetadata {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut raw = BTreeMap::<String, Value>::deserialize(deserializer)?;
        if arkret_canonical::canonical_json_bytes(&raw)
            .map_err(serde::de::Error::custom)?
            .len()
            > 65_536
        {
            return Err(serde::de::Error::custom(
                "Strand metadata exceeds 65536 canonical JCS bytes",
            ));
        }
        validate_metadata_domain(&serde_json::to_value(&raw).map_err(serde::de::Error::custom)?)
            .map_err(serde::de::Error::custom)?;
        if let Some(key) = STRAND_METADATA_FORBIDDEN_KEYS
            .iter()
            .find(|key| raw.contains_key(**key))
        {
            return Err(serde::de::Error::custom(format!(
                "Strand metadata forbids `{key}`"
            )));
        }
        let title = raw
            .remove("title")
            .map(serde_json::from_value)
            .transpose()
            .map_err(serde::de::Error::custom)?;
        let summary = raw
            .remove("summary")
            .map(serde_json::from_value)
            .transpose()
            .map_err(serde::de::Error::custom)?;
        let fields: BTreeMap<String, Value> = raw
            .remove("fields")
            .map(serde_json::from_value)
            .transpose()
            .map_err(serde::de::Error::custom)?
            .unwrap_or_default();
        validate_calendar(&fields).map_err(serde::de::Error::custom)?;
        validate_strand_metadata_bounds(&title, &summary, &fields, &raw)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            title,
            summary,
            fields,
            extra: raw.try_into().map_err(serde::de::Error::custom)?,
        })
    }
}

/// Registered `(profile schema id, metadata.fields namespace)` pairs subject to
/// the bidirectional co-presence rule. v1 registers exactly one pair; adding a
/// Strand profile subtree means adding its pair here and in
/// `strand.schema.json` together, never in prose alone.
pub const PROFILE_SUBTREE_ACTIVATION_PAIRS: &[(&str, &str)] =
    &[(SchemaId::CALENDAR_EVENT_V1, "calendar")];

fn deserialize_exchange_binding<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<crate::sidecar::SidecarEventExchangeBinding>, D::Error> {
    let binding = crate::sidecar::SidecarEventExchangeBinding::deserialize(deserializer)?;
    binding.validate_shape().map_err(serde::de::Error::custom)?;
    Ok(Some(binding))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SidecarExchangeRef {
    pub request_event_id: arkret_wire::EventId,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct MessageMetadata {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_exchange_binding"
    )]
    pub sidecar_exchange_binding: Option<crate::sidecar::SidecarEventExchangeBinding>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub sidecar_exchange_ref: Option<SidecarExchangeRef>,
    #[serde(flatten)]
    pub extra: CollaborationExtensions,
}

fn validate_message_metadata_domain(raw: &Value) -> std::result::Result<(), &'static str> {
    if arkret_wire::forbidden_wire::forbidden_wire_violation(
        "schema_instance",
        "message.schema.json#/$defs/message_metadata",
        raw,
    )
    .is_some()
    {
        return Err("misplaced Sidecar binding in Message metadata");
    }
    Ok(())
}

const MESSAGE_METADATA_FORBIDDEN_KEYS: &[&str] = &[
    "id",
    "schema",
    "realm_id",
    "strand_id",
    "track",
    "track_name",
    "state",
    "state_changed_at",
    "revision_root_id",
    "edited_at",
    "redaction_event_id",
    "created_by",
    "created_at",
    "updated_by",
    "updated_at",
    "content",
    "encrypted_content",
    "encrypted_payload",
];

const MESSAGE_METADATA_FIELDS_FORBIDDEN_KEYS: &[&str] = &[
    "revision_root_id",
    "visible_state",
    "redacted",
    "edited_at",
    "redaction_event_id",
    "state",
    "state_changed_at",
    "track",
    "track_name",
];

fn validate_message_metadata_bounds(
    meta: &MessageMetadata,
    raw: &Value,
) -> std::result::Result<(), String> {
    if let Some(obj) = raw.as_object() {
        if obj.len() > 32 {
            return Err("Message metadata exceeds 32 properties".into());
        }
        if meta.sidecar_exchange_binding.is_some() && meta.sidecar_exchange_ref.is_some() {
            return Err("Message metadata forbids carrying both sidecar_exchange_binding and sidecar_exchange_ref".into());
        }
    }
    if arkret_canonical::canonical_json_bytes(raw)
        .map_err(|e| e.to_string())?
        .len()
        > 65_536
    {
        return Err("Message metadata exceeds 65536 canonical JCS bytes".into());
    }
    for key in meta.extra.keys() {
        if MESSAGE_METADATA_FORBIDDEN_KEYS.contains(&key.as_str()) || !is_valid_x_extension_key(key)
        {
            return Err(format!("Message metadata forbids or rejects `{key}`"));
        }
    }
    if meta.fields.len() > 64 {
        return Err("Message metadata.fields exceeds 64 properties".into());
    }
    for key in meta.fields.keys() {
        if MESSAGE_METADATA_FIELDS_FORBIDDEN_KEYS.contains(&key.as_str())
            || !is_valid_message_metadata_field_key(key)
        {
            return Err(format!("Message metadata.fields rejects `{key}`"));
        }
    }
    if arkret_canonical::canonical_json_bytes(&meta.fields)
        .map_err(|e| e.to_string())?
        .len()
        > 65_536
    {
        return Err("Message metadata.fields exceeds 65536 canonical JCS bytes".into());
    }
    Ok(())
}

impl Serialize for MessageMetadata {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if ["fields", "sidecar_exchange_binding", "sidecar_exchange_ref"]
            .iter()
            .any(|key| self.extra.contains_key(*key))
        {
            return Err(serde::ser::Error::custom(
                "duplicate Message metadata member",
            ));
        }
        if let Some(binding) = &self.sidecar_exchange_binding {
            binding
                .validate_shape()
                .map_err(serde::ser::Error::custom)?;
        }
        let raw = Self::serialize(self, serde_json::value::Serializer)
            .map_err(serde::ser::Error::custom)?;
        validate_message_metadata_domain(&raw).map_err(serde::ser::Error::custom)?;
        validate_message_metadata_bounds(self, &raw).map_err(serde::ser::Error::custom)?;
        raw.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for MessageMetadata {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = Value::deserialize(deserializer)?;
        validate_message_metadata_domain(&raw).map_err(serde::de::Error::custom)?;
        let parsed = Self::deserialize(raw.clone()).map_err(serde::de::Error::custom)?;
        validate_message_metadata_bounds(&parsed, &raw).map_err(serde::de::Error::custom)?;
        Ok(parsed)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Strand {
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
    pub id: Option<StrandId>,
    pub schema: String,
    pub realm_id: RealmId,
    /// Authoritative schema set for profile-defined `metadata.fields` subtrees,
    /// and the only profile activation axis: `metadata.fields.profile` and
    /// `profile_refs` are forbidden impostors.
    ///
    /// This field is optional — a plain discussion Strand carries
    /// no profile subtree and omits it rather than filling a placeholder id.
    /// The container self-schema `ak.schema.strand.v1` MUST NOT appear here.
    /// Every listed profile schema and its `metadata.fields` namespace MUST
    /// co-occur in both directions on the post-patch object; writers MUST also
    /// bind the same id in the Event `requirements.schema[]` so replay
    /// validates against the write-time schema.
    ///
    /// Declaration order mirrors `strand.schema.json`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub schema_refs: Option<Vec<String>>,
    /// Optional Agent participation ceiling, wrapped by agent class.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub agent_participation: Option<AgentParticipationPolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub metadata: Option<StrandMetadata>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub encrypted_metadata: Option<EncryptedEnvelope>,
    /// Optional flat Topic classification; whole set/unset requires a digest CAS.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub topic: Option<StrandTopic>,
    /// Shared Realm-wide flat Chat default order, independent of Topic/Board rank.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_chat_rank"
    )]
    pub chat_rank: Option<String>,
    /// Strand base body, rendered as Description. This field is independent
    /// of every track and uses the canonical wire name `content` directly.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub content: Option<ContentBlock>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub encrypted_content: Option<EncryptedEnvelope>,
    /// Strand collaboration surfaces keyed by canonical track name.
    pub tracks: BTreeMap<String, StrandTrack>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub state: Option<ObjectState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub state_changed_at: Option<Timestamp>,
    /// Optional business-progression stage. Orthogonal to lifecycle `state`.
    /// Mutated only via `ak.strand.stage.set`; create payloads omit this field.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub stage: Option<ObjectStage>,
    /// Reducer-derived timestamp of the most recent `stage` transition;
    /// preserved on deserialize, omitted by producers (servers populate it).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub stage_changed_at: Option<Timestamp>,
    /// Last explicit write to either Synthesis body representation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub synthesis_revision: Option<arkret_wire::CurrentRevision>,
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

impl serde::Serialize for Strand {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let value = self;
        if !value.valid_lifecycle() {
            return Err(serde::ser::Error::custom(
                "invalid Strand field combination",
            ));
        }
        Self::serialize(self, serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Strand {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        if !value.valid_lifecycle() {
            return Err(serde::de::Error::custom("invalid Strand field combination"));
        }
        Ok(value)
    }
}

impl Strand {
    fn valid_lifecycle(&self) -> bool {
        if self.stage.is_some() != self.stage_changed_at.is_some() {
            return false;
        }
        if self.state != Some(ObjectState::Redacted) {
            return self.created_by.is_some() && self.created_at.is_some();
        }
        self.id.is_some()
            && self.state_changed_at.is_some()
            && self.agent_participation.is_none()
            && self.chat_rank.is_none()
            && self.content.is_none()
            && self.encrypted_content.is_none()
            && self.encrypted_metadata.is_none()
            && self.topic.is_none()
            && self.metadata.as_ref().is_none_or(|m| {
                m.title.is_none()
                    && m.summary.is_none()
                    && m.extra.is_empty()
                    && !m.fields.is_empty()
            })
            && self.tracks.values().all(|t| {
                t.enabled.is_none()
                    && t.profile.is_none()
                    && t.template.is_none()
                    && t.metadata.is_absent()
                    && t.content.is_none()
                    && t.encrypted_content.is_none()
            })
    }

    pub const SCHEMA: &'static str = SchemaId::STRAND_V1;

    /// Derive the independent body slot from an accepted intent, including
    /// same-valued sets and explicit unsets. Admission checks its CAS separately.
    pub fn accepted_synthesis_revision(
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        previous: Option<&arkret_wire::CurrentRevision>,
    ) -> Result<Option<arkret_wire::CurrentRevision>> {
        if commit.event_ref != event.event_id || commit.stream_ref != event.stream_ref()? {
            return Err(WireError::Protocol(
                "Synthesis revision has no matching accepted source".into(),
            ));
        }
        let writes = match event.kind {
            arkret_wire::EventKind::StrandCreate => {
                let payload: crate::events_payloads::StrandCreatePayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)?)?;
                payload.object.tracks.get("synthesis").is_some_and(|track| {
                    track.content.is_some() || track.encrypted_content.is_some()
                })
            }
            arkret_wire::EventKind::StrandUpdate => {
                let payload: crate::events_payloads::StrandPatchPayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)?)?;
                payload.validate()?;
                payload.writes_synthesis()
            }
            _ => false,
        };
        Ok(if writes {
            Some(arkret_wire::CurrentRevision {
                commit_id: commit.commit_id.clone(),
                stream_position: commit.stream_position,
            })
        } else {
            previous.cloned()
        })
    }

    /// Build the object carried by an `ak.strand.create` payload.
    ///
    /// The id is deliberately absent: the accepted Event's complete 33-byte
    /// identity token is retyped as the projected [`StrandId`]. Producers must
    /// not mint a placeholder UUID or truncate that Event token merely to use
    /// a projected-object constructor.
    pub fn new_create(realm_id: RealmId, title: impl Into<String>, created_by: ActorId) -> Self {
        let mut tracks = BTreeMap::new();
        tracks.insert(
            STRAND_TRACK_NAME_SYNTHESIS.to_owned(),
            StrandTrack::synthesis(),
        );
        Self {
            id: None,
            schema: SchemaId::STRAND_V1.to_owned(),
            realm_id,

            schema_refs: None,
            agent_participation: None,
            metadata: Some(StrandMetadata::with_title(title)),
            encrypted_metadata: None,
            topic: None,
            chat_rank: None,
            content: None,
            encrypted_content: None,
            tracks,
            state: Some(ObjectState::Active),
            state_changed_at: None,
            stage: None,
            stage_changed_at: None,
            created_by: Some(created_by),
            created_at: Some(Timestamp::now()),
            updated_by: None,
            updated_at: None,
            synthesis_revision: None,
        }
    }

    /// Build a materialized Strand snapshot with its already-derived id.
    pub fn new(
        id: StrandId,
        realm_id: RealmId,
        title: impl Into<String>,
        created_by: ActorId,
    ) -> Self {
        let mut strand = Self::new_create(realm_id, title, created_by);
        strand.id = Some(id);
        strand
    }

    pub fn has_schema_ref(&self, schema_id: &str) -> bool {
        self.schema_refs
            .as_ref()
            .is_some_and(|refs| refs.iter().any(|value| value == schema_id))
    }

    /// Checks the bidirectional co-presence rule for every registered profile
    /// pair on the post-patch object. v1 registers exactly one pair:
    /// `ak.schema.calendar_event.v1` and `metadata.fields.calendar`.
    ///
    /// Only decidable when plaintext `metadata` is present; an
    /// `encrypted_metadata` Strand is checked by the producer before encryption
    /// and by authorized clients after decryption.
    pub fn validate_profile_activation(&self) -> Result<()> {
        if let Some(refs) = &self.schema_refs {
            if refs.is_empty() {
                return Err(WireError::Protocol(
                    "strand schema_refs must be omitted rather than empty".to_owned(),
                ));
            }
            if refs.iter().any(|value| {
                value != SchemaId::CALENDAR_EVENT_V1
                    && !arkret_wire::CurrentSelector::is_schema_definition_id(value)
            }) {
                return Err(WireError::Protocol(
                    "invalid or reserved strand schema_ref".to_owned(),
                ));
            }
            let unique = refs.iter().collect::<BTreeSet<_>>().len();
            if unique != refs.len() {
                return Err(WireError::Protocol(
                    "strand schema_refs must not contain duplicates".to_owned(),
                ));
            }
        }
        if self.state == Some(ObjectState::Redacted) {
            if self.encrypted_metadata.is_some()
                || self
                    .metadata_fields()
                    .is_some_and(|fields| fields.contains_key("calendar"))
            {
                return Err(WireError::Protocol(
                    "redacted Strand retains calendar or encrypted metadata".into(),
                ));
            }
            return Ok(());
        }
        let Some(fields) = self.metadata_fields() else {
            // No plaintext metadata object: the co-presence half is not
            // decidable here.
            return Ok(());
        };
        for (schema_id, namespace) in PROFILE_SUBTREE_ACTIVATION_PAIRS {
            let has_ref = self.has_schema_ref(schema_id);
            let has_subtree = fields.contains_key(*namespace);
            if has_ref != has_subtree {
                return Err(WireError::Protocol(format!(
                    "strand schema_refs {schema_id} and metadata.fields.{namespace} must co-occur in both directions"
                )));
            }
        }
        Ok(())
    }

    pub fn with_metadata_title(mut self, title: impl Into<String>) -> Self {
        self.metadata
            .get_or_insert_with(StrandMetadata::default)
            .title = Some(title.into());
        self
    }

    pub fn metadata_title(&self) -> Option<&str> {
        self.metadata
            .as_ref()
            .and_then(|metadata| metadata.title.as_deref())
    }

    /// The authoritative eligibility for Realm flat Chat navigation.
    pub fn is_active_chat(&self) -> bool {
        self.state == Some(ObjectState::Active)
            && self.validate_content_surfaces().is_ok()
            && resolve_primary_track(&self.tracks, None)
                .ok()
                .flatten()
                .is_some_and(|(name, _)| name == STRAND_TRACK_NAME_DISCUSSION)
    }

    /// Shared default key; callers filter visibility and eligibility first.
    pub fn chat_order_key(&self) -> Result<String> {
        if let Some(rank) = &self.chat_rank {
            validate_chat_rank(rank)?;
            return Ok(rank.clone());
        }
        let id = self
            .id
            .as_ref()
            .ok_or_else(|| WireError::Protocol("Chat has no materialized id".into()))?;
        Ok(id
            .as_str()
            .trim_start_matches("ak:strand:")
            .bytes()
            .map(|byte| format!("{byte:02X}"))
            .collect())
    }

    pub fn metadata_summary(&self) -> Option<&str> {
        self.metadata
            .as_ref()
            .and_then(|metadata| metadata.summary.as_deref())
    }

    pub fn metadata_fields(&self) -> Option<&BTreeMap<String, Value>> {
        self.metadata.as_ref().map(|metadata| &metadata.fields)
    }

    /// Construct a Strand whose primary entry point is the `discussion` track.
    pub fn discussion(
        id: StrandId,
        realm_id: RealmId,
        title: impl Into<String>,
        created_by: ActorId,
    ) -> Self {
        let mut strand = Self::new(id, realm_id, title, created_by);
        let mut tracks = BTreeMap::new();
        tracks.insert(
            STRAND_TRACK_NAME_SYNTHESIS.to_owned(),
            StrandTrack::synthesis(),
        );
        tracks.insert(
            STRAND_TRACK_NAME_DISCUSSION.to_owned(),
            StrandTrack::discussion_primary(),
        );
        strand.tracks = tracks;
        strand
    }

    /// Metadata and its title are optional. A present title follows the
    /// canonical display_text_512 profile; absence is not an empty title.
    pub fn validate_title(&self) -> Result<()> {
        if let Some(title) = self.metadata_title() {
            arkret_wire::validate_single_line_display_text(title, 512)?;
        }
        if self.tracks.is_empty() {
            return Err(WireError::Protocol(
                "strand tracks must not be empty".to_owned(),
            ));
        }
        for track_name in self.tracks.keys() {
            validate_strand_track_name(track_name)?;
        }
        Ok(())
    }

    /// Validate the three distinct Strand content surfaces and the closed v1
    /// track registry. Description is the top-level content pair, Synthesis is
    /// the pair inside `tracks.synthesis`, and Discussion content is carried by
    /// Message objects rather than by the track entry.
    pub fn validate_content_surfaces(&self) -> Result<()> {
        if self.content.is_some() && self.encrypted_content.is_some() {
            return Err(WireError::Protocol(
                "Strand Description content and encrypted_content are mutually exclusive"
                    .to_owned(),
            ));
        }
        if self.tracks.is_empty() {
            return Err(WireError::Protocol(
                "strand tracks must not be empty".to_owned(),
            ));
        }
        for (track_name, track) in &self.tracks {
            validate_strand_track_name(track_name)?;
            if track_name != STRAND_TRACK_NAME_SYNTHESIS
                && track_name != STRAND_TRACK_NAME_DISCUSSION
            {
                return Err(WireError::Protocol(format!(
                    "unregistered Strand track name: {track_name}"
                )));
            }
            if track.content.is_some() && track.encrypted_content.is_some() {
                return Err(WireError::Protocol(format!(
                    "tracks.{track_name}.content and encrypted_content are mutually exclusive"
                )));
            }
            if track_name == STRAND_TRACK_NAME_DISCUSSION
                && (track.content.is_some() || track.encrypted_content.is_some())
            {
                return Err(WireError::Protocol(
                    "discussion track content must use Message objects".to_owned(),
                ));
            }
        }
        if self.state == Some(ObjectState::Redacted)
            && (self.content.is_some()
                || self.encrypted_content.is_some()
                || self
                    .tracks
                    .get(STRAND_TRACK_NAME_SYNTHESIS)
                    .is_some_and(|track| {
                        track.content.is_some() || track.encrypted_content.is_some()
                    }))
        {
            return Err(WireError::Protocol(
                "redacted Strand must not retain Description or Synthesis content".to_owned(),
            ));
        }
        resolve_primary_track(&self.tracks, None)?;
        Ok(())
    }
}

#[cfg(test)]
mod position_current_tests {
    use serde_json::json;

    use super::StrandPositionCurrent;

    #[test]
    fn position_current_keeps_null_and_closed_placed_values_distinct() {
        let list = "ak:space:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7";
        let placed = json!({"list_space_id":list,"rank":"a0"});
        let value: Option<StrandPositionCurrent> = serde_json::from_value(placed.clone()).unwrap();
        assert_eq!(serde_json::to_value(value).unwrap(), placed);
        let unplaced: Option<StrandPositionCurrent> = serde_json::from_value(json!(null)).unwrap();
        assert!(unplaced.is_none());
        assert_eq!(serde_json::to_value(unplaced).unwrap(), json!(null));
        for invalid in [
            json!({"list_space_id":list}),
            json!({"rank":"a0"}),
            json!({"space_id":list,"rank":"a0"}),
            json!({"list_space_id":"ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7","rank":"a0"}),
            json!({"list_space_id":list,"rank":null}),
            json!({"list_space_id":list,"rank":"a0","relation_id":"ak:relation:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"}),
        ] {
            assert!(
                serde_json::from_value::<Option<StrandPositionCurrent>>(invalid.clone()).is_err(),
                "{invalid}"
            );
        }
    }
}

fn validate_calendar(fields: &BTreeMap<String, Value>) -> serde_json::Result<()> {
    if let Some(calendar) = fields.get("calendar") {
        let _: super::productivity::CalendarEventFields = serde_json::from_value(calendar.clone())?;
    }
    Ok(())
}

#[cfg(test)]
mod metadata_scope_tests {
    use serde_json::json;

    use super::{MessageMetadata, StrandMetadata};

    #[test]
    fn authenticated_metadata_applies_the_same_reserved_names_as_plaintext() {
        let mut metadata = MessageMetadata::default();
        metadata
            .fields
            .insert("sidecar_exchange_binding".into(), json!({}));
        assert!(serde_json::to_value(&metadata).is_err());
        metadata.fields.clear();
        metadata
            .fields
            .insert("x_jira_status".into(), json!("ready"));
        assert_eq!(
            serde_json::to_value(&metadata).unwrap()["fields"]["x_jira_status"],
            "ready"
        );
        assert!(
            serde_json::from_value::<MessageMetadata>(json!({
                "fields":{"jira_status":"ready"}
            }))
            .is_err(),
            "Message metadata.fields requires namespaced x_* or reverse-DNS keys"
        );
        assert!(
            serde_json::from_value::<MessageMetadata>(json!({
                "fields":{"sidecar_exchange_binding":{}}
            }))
            .is_err()
        );
        for key in [
            "stage_note",
            "stage_reason",
            "stage_comment",
            "stage_explanation",
            "sidecar_exchange_binding",
        ] {
            assert!(
                serde_json::from_value::<StrandMetadata>(json!({"fields":{(key):"x"}})).is_err(),
                "{key}"
            );
        }
        let ordinary = json!({
            "x_vendor_flag": true,
            "fields":{"x_jira_status":"stage_note","com.example.data_type":"text"}
        });
        let metadata: MessageMetadata = serde_json::from_value(ordinary.clone()).unwrap();
        assert_eq!(serde_json::to_value(metadata).unwrap(), ordinary);
        assert!(
            serde_json::from_value::<MessageMetadata>(json!({"x_crit_unknown": true})).is_err(),
            "unknown critical x_crit_* extension must fail closed"
        );
    }
}

#[cfg(test)]
mod profile_erasure_tests {
    use super::*;

    #[test]
    fn calendar_reference_survives_erasure_without_its_schedule() {
        let actor: ActorId=serde_json::from_value(serde_json::json!({
            "kind":"account","account_id":{"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:station.example"}
        })).unwrap();
        let mut strand = Strand::new_create(
            "ak:realm:ATB8eFsjx2SsBFehta_0LQT_Gm9Fe3YTrFRzNi9_ve_v"
                .parse()
                .unwrap(),
            "Title",
            actor,
        );
        strand.schema_refs = Some(vec![
            SchemaId::CALENDAR_EVENT_V1.into(),
            "ak.schema.test_custom.v1".into(),
        ]);
        strand.metadata = Some(StrandMetadata::default());
        strand
            .metadata
            .as_mut()
            .unwrap()
            .fields
            .insert("label".into(), Value::Bool(true));
        assert!(strand.validate_profile_activation().is_err());
        strand.state = Some(ObjectState::Redacted);
        strand.validate_profile_activation().unwrap();
        strand
            .metadata
            .as_mut()
            .unwrap()
            .fields
            .insert("calendar".into(), Value::Bool(true));
        assert!(strand.validate_profile_activation().is_err());
    }
}
