use arkret_models_identity::handle::Handle;
use arkret_wire::{AccountId, ActorId, RealmId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events_payloads::message::{ContentBlockValidationError, ContentBlockValidationResult};

/// Content Block field carrying structured direct mention nodes.
///
/// Spec source: `models/strand-and-message.md §9.4.1` +
/// `models/content-types.md §3`.
pub const MENTION_NODE_FIELD: &str = "mentions";

/// Content Block field carrying structured broadcast mention nodes
/// (`models/strand-and-message.md §9.4.3`).
pub const AUDIENCE_MENTION_NODE_FIELD: &str = "audience_mentions";

/// AST discriminator of a direct mention node.
pub const MENTION_NODE_KIND: &str = "mention";

/// AST discriminator of a broadcast mention node.
pub const AUDIENCE_MENTION_NODE_KIND: &str = "audience_mention";

/// Structured `@mention` node embedded in message body.
///
/// Spec source: `models/strand-and-message.md §9.4` + `identity/identity-handles.md §3.8.1`.
///
/// The authoritative reference field is `subject_account_id`, the complete
/// `AccountId` of the mentioned subject. Equality is byte-for-byte over both
/// components: the same principal hosted by another Station is a different
/// subject and MUST NOT match. The handle / display strings are audit
/// metadata only (`handle_at_time` / `display_name_at_time` /
/// `mention_text_original`) and MUST NOT be used as the current display value
/// or for actor attribution — verifier / reducer / policy engine MUST ignore
/// them and read `subject_account_id` exclusively.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MentionKind {
    #[serde(rename = "mention")]
    Mention,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mention {
    pub kind: MentionKind,
    /// Complete `AccountId` of the mentioned subject, principal and Station
    /// component both. The ONLY field that participates in actor attribution,
    /// authorization, resolution and render lookup, and the comparison MUST
    /// cover both components.
    pub subject_account_id: AccountId,
    /// Snapshot of the subject's display name at compose time. Persistent
    /// snapshot semantics (anti-impersonation guard).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name_at_time: Option<String>,
    /// Snapshot of the canonical `<localpart>:<domain>` handle at compose
    /// time. Audit / search / fallback metadata only; MUST NOT be used as
    /// the current display handle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle_at_time: Option<Handle>,
    /// Complete controller `AccountId` captured when the mention came from a
    /// controller-scoped agent selector. Audit metadata only; MUST NOT
    /// replace `subject_account_id` for routing, authorization or
    /// attribution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_subject_account_id: Option<AccountId>,
    /// Controller handle snapshot from `@<controller-handle>/<agent_slug>`.
    /// Audit / search / fallback metadata only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_handle_at_time: Option<Handle>,
    /// Agent selector slug snapshot from `@<controller-handle>/<agent_slug>`.
    /// Audit / search / fallback metadata only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_slug_at_time: Option<String>,
    /// Original string the user typed (e.g. `@alice:acme.com`). Audit /
    /// search-index use only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mention_text_original: Option<String>,
    /// When the handle was resolved. Audit metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub resolved_at: Option<DateTime<Utc>>,
}

/// Closed set of Realm-local direct mention targets.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RealmMentionSubject {
    Realm {
        realm_actor_id: arkret_wire::RealmActorId,
    },
    Ghost {
        realm_ghost_id: arkret_wire::RealmGhostId,
    },
}

impl RealmMentionSubject {
    pub fn realm_id(&self) -> &RealmId {
        match self {
            Self::Realm { realm_actor_id } => &realm_actor_id.realm_id,
            Self::Ghost { realm_ghost_id } => &realm_ghost_id.realm_id,
        }
    }
}

/// A Realm-local Bot/Ghost mention. Global handles and Agent selector
/// metadata have no meaning for this identity branch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmMention {
    pub kind: MentionKind,
    pub subject_actor_id: RealmMentionSubject,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub display_name_at_time: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub mention_text_original: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_mention_timestamp",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp"
    )]
    pub resolved_at: Option<DateTime<Utc>>,
}

fn deserialize_mention_timestamp<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    arkret_canonical::serde_helpers::canonical_timestamp::deserialize(deserializer).map(Some)
}

impl RealmMention {
    pub fn new(subject_actor_id: ActorId) -> ContentBlockValidationResult<Self> {
        let subject = subject_actor_id.as_realm_actor_id().ok_or_else(|| {
            ContentBlockValidationError::new("mention subject must be a Realm actor")
        })?;
        subject.validate().map_err(|_| {
            ContentBlockValidationError::new("mention subject must be a valid Realm actor")
        })?;
        Ok(Self::from_subject(RealmMentionSubject::Realm {
            realm_actor_id: subject.clone(),
        }))
    }

    pub fn ghost(realm_ghost_id: arkret_wire::RealmGhostId) -> Self {
        Self::from_subject(RealmMentionSubject::Ghost { realm_ghost_id })
    }

    fn from_subject(subject_actor_id: RealmMentionSubject) -> Self {
        Self {
            kind: MentionKind::Mention,
            subject_actor_id,
            display_name_at_time: None,
            mention_text_original: None,
            resolved_at: None,
        }
    }
}

/// Canonical audience variants for an `audience_mention` AST node.
///
/// `StrandEngaged` is the v1 mapping for common UI token `@here`; it means
/// `strand_participants ∪ strand_watchers` and is never presence-filtered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudienceMentionAudience {
    EffectiveScopeMembers,
    StrandParticipants,
    StrandWatchers,
    StrandEngaged,
    AssignedActors,
}

impl AudienceMentionAudience {
    pub fn from_ui_token(token: &str) -> Option<Self> {
        match token
            .trim()
            .trim_start_matches('@')
            .to_ascii_lowercase()
            .as_str()
        {
            "all" => Some(Self::EffectiveScopeMembers),
            "participants" => Some(Self::StrandParticipants),
            "watchers" => Some(Self::StrandWatchers),
            "here" => Some(Self::StrandEngaged),
            "assigned" | "assignees" => Some(Self::AssignedActors),
            _ => None,
        }
    }

    pub fn as_wire(self) -> &'static str {
        match self {
            Self::EffectiveScopeMembers => "effective_scope_members",
            Self::StrandParticipants => "strand_participants",
            Self::StrandWatchers => "strand_watchers",
            Self::StrandEngaged => "strand_engaged",
            Self::AssignedActors => "assigned_actors",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AudienceMentionKind {
    #[serde(rename = "audience_mention")]
    AudienceMention,
}

/// Structured broadcast mention node embedded in a Message content AST.
///
/// This node is not expanded into direct [`Mention`] entries in shared
/// history. Dispatcher-side expansion is gated by
/// `ak.message.mention.broadcast`, Realm audience policy, finite
/// recipient/quota limits, and receiver visibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudienceMention {
    pub kind: AudienceMentionKind,
    pub audience: AudienceMentionAudience,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mention_text_original: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub resolved_at: Option<DateTime<Utc>>,
}

/// Message content AST mention node.
///
/// The v1 wire currently admits direct actor mentions and audience mentions.
/// Entity/object references are modeled separately as links or relation refs,
/// not as `mentions[]` entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum MentionNode {
    Mention(Mention),
    RealmMention(RealmMention),
    AudienceMention(AudienceMention),
}

/// Typed addressing target of one mention AST node.
///
/// A direct mention carries a complete AccountId or Realm ActorId;
/// a broadcast mention addresses a closed audience. These are
/// never interchangeable and neither collapses to a string, so callers cannot
/// accidentally compare a mention subject at principal granularity or use it
/// as an opaque key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MentionTarget<'a> {
    Subject(&'a AccountId),
    RealmSubject(&'a RealmMentionSubject),
    Audience(AudienceMentionAudience),
}

impl AudienceMention {
    pub fn new(audience: AudienceMentionAudience) -> Self {
        Self {
            kind: AudienceMentionKind::AudienceMention,
            audience,
            mention_text_original: None,
            resolved_at: None,
        }
    }

    pub fn from_ui_token(token: &str) -> Option<Self> {
        AudienceMentionAudience::from_ui_token(token).map(|audience| {
            Self::new(audience)
                .with_mention_text_original(format!("@{}", token.trim().trim_start_matches('@')))
        })
    }

    pub fn with_mention_text_original(mut self, text: impl Into<String>) -> Self {
        self.mention_text_original = Some(text.into());
        self
    }

    pub fn with_resolved_at(mut self, at: DateTime<Utc>) -> Self {
        self.resolved_at = Some(at);
        self
    }

    pub fn is_strand_engaged_here(&self) -> bool {
        self.audience == AudienceMentionAudience::StrandEngaged
    }

    /// Enforce the `strand-and-message.md §9.4.3` UI-token bindings that the
    /// closed `audience` enum alone cannot express: `@here` MUST map to
    /// `strand_engaged`, and a presence-filtered `@online` audience is only
    /// admissible under a separately declared profile.
    pub fn validate(&self) -> ContentBlockValidationResult<()> {
        let token = self
            .mention_text_original
            .as_deref()
            .map(str::trim)
            .unwrap_or_default();
        if token.eq_ignore_ascii_case("@online") {
            return Err(ContentBlockValidationError::new(
                "presence-filtered audience mention requires an explicit profile",
            ));
        }
        if token.eq_ignore_ascii_case("@here") && !self.is_strand_engaged_here() {
            return Err(ContentBlockValidationError::new(
                "@here MUST map to audience strand_engaged",
            ));
        }
        Ok(())
    }
}

/// Parse one canonical mention AST node.
///
/// Only the current wire shapes are admitted: `{"kind":"mention",...}` with a
/// complete `AccountId` `subject_account_id` or Realm `subject_actor_id`, and
/// `{"kind":"audience_mention",...}` with a closed `audience`. Both node types
/// are `deny_unknown_fields`.
pub fn parse_mention_node(value: &Value) -> ContentBlockValidationResult<MentionNode> {
    match value.get("kind").and_then(Value::as_str) {
        Some(MENTION_NODE_KIND) if value.get("subject_actor_id").is_some() => {
            serde_json::from_value::<RealmMention>(value.clone())
                .map(MentionNode::RealmMention)
                .map_err(|_| ContentBlockValidationError::new("mention node is invalid"))
        }
        Some(MENTION_NODE_KIND) => serde_json::from_value::<Mention>(value.clone())
            .map(MentionNode::Mention)
            .map_err(|_| ContentBlockValidationError::new("mention node is invalid")),
        Some(AUDIENCE_MENTION_NODE_KIND) => {
            let node = serde_json::from_value::<AudienceMention>(value.clone()).map_err(|_| {
                ContentBlockValidationError::new("audience mention node is invalid")
            })?;
            node.validate()?;
            Ok(MentionNode::AudienceMention(node))
        }
        _ => Err(ContentBlockValidationError::new(
            "mention node kind must be mention or audience_mention",
        )),
    }
}

/// Collect every mention AST node reachable from a Content Block tree.
///
/// `mentions[]` / `audience_mentions[]` are the canonical carriers, and every
/// entry in them MUST be a canonical node. Nodes discriminated by `kind`
/// elsewhere in the tree are collected as well so a nested part cannot smuggle
/// an unvalidated mention past the carrier check.
pub fn collect_mention_nodes(content: &Value) -> ContentBlockValidationResult<Vec<MentionNode>> {
    let mut nodes = Vec::new();
    collect_mention_nodes_into(content, &mut nodes)?;
    Ok(nodes)
}

/// Collect the complete `AccountId` of every direct mention node in a Content
/// Block tree, in wire order. Realm subjects and broadcast nodes are omitted.
///
/// Callers MUST compare the returned ids as whole accounts: a bare
/// `principal_id` comparison would match the same principal hosted by another
/// Station.
pub fn collect_mention_subject_account_ids(
    content: &Value,
) -> ContentBlockValidationResult<Vec<AccountId>> {
    Ok(collect_mention_nodes(content)?
        .into_iter()
        .filter_map(|node| match node {
            MentionNode::Mention(mention) => Some(mention.subject_account_id),
            MentionNode::RealmMention(_) | MentionNode::AudienceMention(_) => None,
        })
        .collect())
}

/// Collect principal-bearing mentions in contexts that cannot address Ghosts.
/// Use collect_mention_nodes for complete targets, including keyless identities.
pub fn collect_mention_subject_actor_ids(
    content: &Value,
) -> ContentBlockValidationResult<Vec<ActorId>> {
    collect_mention_nodes(content)?
        .into_iter()
        .filter_map(|node| match node {
            MentionNode::Mention(mention) => Some(Ok(ActorId::account(mention.subject_account_id))),
            MentionNode::RealmMention(mention) => Some(match mention.subject_actor_id {
                RealmMentionSubject::Realm { realm_actor_id } => Ok(ActorId::realm(realm_actor_id)),
                RealmMentionSubject::Ghost { .. } => Err(ContentBlockValidationError::new(
                    "Ghost has no signing principal",
                )),
            }),
            MentionNode::AudienceMention(_) => None,
        })
        .collect()
}

/// Apply the message context after decryption or before plaintext admission.
/// A mention is a reference and never confers membership or notification rights.
pub fn validate_mentions_in_realm(
    content: &Value,
    realm_id: &RealmId,
) -> ContentBlockValidationResult<()> {
    for node in collect_mention_nodes(content)? {
        if let MentionNode::RealmMention(mention) = node
            && mention.subject_actor_id.realm_id() != realm_id
        {
            return Err(ContentBlockValidationError::new(
                "mention subject belongs to another Realm",
            ));
        }
    }
    Ok(())
}

/// Collect only the broadcast mention nodes of a Content Block tree.
pub fn collect_audience_mention_nodes(
    content: &Value,
) -> ContentBlockValidationResult<Vec<AudienceMention>> {
    Ok(collect_mention_nodes(content)?
        .into_iter()
        .filter_map(|node| match node {
            MentionNode::AudienceMention(node) => Some(node),
            MentionNode::Mention(_) | MentionNode::RealmMention(_) => None,
        })
        .collect())
}

/// Validate the mention carriers declared directly on one Content Block
/// object, without descending into `parts`.
pub(crate) fn validate_mention_carriers(
    object: &serde_json::Map<String, Value>,
) -> ContentBlockValidationResult<()> {
    for field in [MENTION_NODE_FIELD, AUDIENCE_MENTION_NODE_FIELD] {
        let Some(value) = object.get(field) else {
            continue;
        };
        let Some(entries) = value.as_array() else {
            return Err(ContentBlockValidationError::new(
                "mention carrier must be an array",
            ));
        };
        for entry in entries {
            parse_mention_node(entry)?;
        }
    }
    Ok(())
}

fn collect_mention_nodes_into(
    value: &Value,
    nodes: &mut Vec<MentionNode>,
) -> ContentBlockValidationResult<()> {
    match value {
        Value::Object(object) => {
            if matches!(
                object.get("kind").and_then(Value::as_str),
                Some(MENTION_NODE_KIND | AUDIENCE_MENTION_NODE_KIND)
            ) {
                nodes.push(parse_mention_node(value)?);
                return Ok(());
            }
            for (key, child) in object {
                if key == MENTION_NODE_FIELD || key == AUDIENCE_MENTION_NODE_FIELD {
                    let Some(entries) = child.as_array() else {
                        return Err(ContentBlockValidationError::new(
                            "mention carrier must be an array",
                        ));
                    };
                    for entry in entries {
                        nodes.push(parse_mention_node(entry)?);
                    }
                    continue;
                }
                collect_mention_nodes_into(child, nodes)?;
            }
        }
        Value::Array(entries) => {
            for entry in entries {
                collect_mention_nodes_into(entry, nodes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

impl Mention {
    /// Construct a mention from its authoritative `subject_account_id`. Audit
    /// metadata is attached via the builder setters.
    pub fn new(subject_account_id: AccountId) -> Self {
        Self {
            kind: MentionKind::Mention,
            subject_account_id,
            display_name_at_time: None,
            handle_at_time: None,
            controller_subject_account_id: None,
            controller_handle_at_time: None,
            agent_slug_at_time: None,
            mention_text_original: None,
            resolved_at: None,
        }
    }

    pub fn with_handle_at_time(mut self, handle: Handle) -> Self {
        self.handle_at_time = Some(handle);
        self
    }

    pub fn with_display_name_at_time(mut self, name: impl Into<String>) -> Self {
        self.display_name_at_time = Some(name.into());
        self
    }

    pub fn with_agent_selector_metadata(
        mut self,
        controller_subject_account_id: AccountId,
        controller_handle_at_time: Handle,
        agent_slug_at_time: impl Into<String>,
    ) -> Self {
        self.controller_subject_account_id = Some(controller_subject_account_id);
        self.controller_handle_at_time = Some(controller_handle_at_time);
        self.agent_slug_at_time = Some(agent_slug_at_time.into());
        self
    }

    pub fn with_mention_text_original(mut self, text: impl Into<String>) -> Self {
        self.mention_text_original = Some(text.into());
        self
    }

    pub fn with_resolved_at(mut self, at: DateTime<Utc>) -> Self {
        self.resolved_at = Some(at);
        self
    }
}

impl MentionNode {
    pub fn mention(mention: Mention) -> Self {
        Self::Mention(mention)
    }

    pub fn audience_mention(audience_mention: AudienceMention) -> Self {
        Self::AudienceMention(audience_mention)
    }

    pub fn as_realm_mention(&self) -> Option<&RealmMention> {
        match self {
            Self::RealmMention(mention) => Some(mention),
            _ => None,
        }
    }

    pub fn as_mention(&self) -> Option<&Mention> {
        match self {
            Self::Mention(mention) => Some(mention),
            Self::RealmMention(_) | Self::AudienceMention(_) => None,
        }
    }

    pub fn as_audience_mention(&self) -> Option<&AudienceMention> {
        match self {
            Self::Mention(_) | Self::RealmMention(_) => None,
            Self::AudienceMention(mention) => Some(mention),
        }
    }

    /// Typed addressing target of this node.
    ///
    /// Direct mentions expose the complete account or Realm identity; there is deliberately
    /// no string form, so ordering, de-duplication and equality all run over
    /// both account components.
    pub fn target(&self) -> MentionTarget<'_> {
        match self {
            Self::Mention(mention) => MentionTarget::Subject(&mention.subject_account_id),
            Self::RealmMention(mention) => MentionTarget::RealmSubject(&mention.subject_actor_id),
            Self::AudienceMention(mention) => MentionTarget::Audience(mention.audience),
        }
    }

    pub fn mention_text_original(&self) -> Option<&str> {
        match self {
            Self::Mention(mention) => mention.mention_text_original.as_deref(),
            Self::RealmMention(mention) => mention.mention_text_original.as_deref(),
            Self::AudienceMention(mention) => mention.mention_text_original.as_deref(),
        }
    }
}
