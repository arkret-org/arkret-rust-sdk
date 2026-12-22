//! Message and content-block event payloads.

mod media;

use std::collections::BTreeMap;

use arkret_models_crypto::{
    EncryptedAttachment, EncryptedEnvelope, MlsEncryptedPayload, MlsPayloadType, PlainPayload,
    ProtectedPayload,
};
use arkret_wire::{EventId, Result, StrandId, WireError, forbidden_wire};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events_payloads::mention::{AudienceMention, Mention, MentionNode};
use crate::events_payloads::poll::{PollBlock, PollResponseBlock};
use crate::internal_prelude::*;
use crate::objects::strand::MessageMetadata;

/// Canonical decrypted media type for an MLS-protected message ContentBlock.
pub const MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE: &str = "application/vnd.arkret.message+json";

/// Canonical decrypted media type for MLS-protected Message metadata.
pub const MESSAGE_METADATA_MLS_CONTENT_TYPE: &str = "application/vnd.arkret.message-metadata+json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageTrackName {
    Discussion,
}

pub use arkret_wire::MessageCreationContext;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageRevisePayloadWire {
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    participant_authority_digest: Option<Hash>,
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::optional_uint64_decimal"
    )]
    audience_revision: Option<u64>,
    message_id: MessageId,
    creation_context: MessageCreationContext,
    #[serde(default)]
    track_name: Option<MessageTrackName>,
    #[serde(default)]
    content: Option<ContentBlock>,
    #[serde(default)]
    encrypted_content: Option<EncryptedEnvelope>,
    #[serde(default)]
    metadata: Option<MessageMetadata>,
    #[serde(default)]
    encrypted_metadata: Option<EncryptedEnvelope>,
    #[serde(default)]
    reason: Option<String>,
}

impl<'de> Deserialize<'de> for MessageRevisePayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = MessageRevisePayloadWire::deserialize(deserializer)?;
        if wire
            .content
            .as_ref()
            .is_some_and(ContentBlock::contains_verification)
        {
            return Err(serde::de::Error::custom(
                "Direct controls cannot be revised",
            ));
        }
        if let Some(block) = &wire.content {
            block
                .validate_media_carrier(false)
                .map_err(serde::de::Error::custom)?;
        }
        if wire.content.is_some() == wire.encrypted_content.is_some() {
            return Err(serde::de::Error::custom(
                "message_revise_payload requires exactly one content carrier",
            ));
        }
        if wire.audience_revision.is_some() != wire.participant_authority_digest.is_some()
            || (wire.encrypted_content.is_some() && wire.audience_revision.is_some())
        {
            return Err(serde::de::Error::custom(
                "invalid plaintext audience evidence",
            ));
        }
        if wire.metadata.is_some() && wire.encrypted_metadata.is_some() {
            return Err(serde::de::Error::custom(
                "message_revise_payload cannot contain both metadata forms",
            ));
        }
        Ok(Self {
            participant_authority_digest: wire.participant_authority_digest,
            audience_revision: wire.audience_revision,
            message_id: wire.message_id,
            creation_context: wire.creation_context,
            track_name: wire.track_name,
            content: wire.content,
            encrypted_content: wire.encrypted_content,
            metadata: wire.metadata,
            encrypted_metadata: wire.encrypted_metadata,
            reason: wire.reason,
        })
    }
}

pub const CONTENT_KIND_COMPOSITE: &str = "ak.content.composite";
pub const CONTENT_KIND_TEXT: &str = "ak.content.text";
pub const CONTENT_KIND_LONG_TEXT: &str = "ak.content.long_text";
pub const CONTENT_KIND_CODE: &str = "ak.content.code";
pub const CONTENT_KIND_IMAGE: &str = "ak.content.image";
pub const CONTENT_KIND_VIDEO: &str = "ak.content.video";
pub const CONTENT_KIND_AUDIO: &str = "ak.content.audio";
pub const CONTENT_KIND_FILE: &str = "ak.content.file";
pub const CONTENT_KIND_LOCATION: &str = "ak.content.location";
pub const CONTENT_KIND_POLL: &str = "ak.content.poll";
pub const CONTENT_KIND_POLL_RESPONSE: &str = "ak.content.poll.response";

/// Extensible ContentBlock used by message, and Strand content fields.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ContentBlock {
    pub kind: ContentBlockKind,
    pub body: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<ContentBlock>,
    #[serde(flatten, serialize_with = "serialize_block_extensions")]
    pub extra: BTreeMap<String, Value>,
}

fn validate_block_extensions(
    extra: &BTreeMap<String, Value>,
) -> std::result::Result<(), &'static str> {
    if extra.is_empty() {
        return Ok(());
    }
    let raw = serde_json::to_value(extra).map_err(|_| "invalid content block extensions")?;
    if forbidden_wire::forbidden_wire_violation(
        "schema_instance",
        "message.schema.json#/$defs/content_block",
        &raw,
    )
    .is_some()
    {
        return Err("reserved binding in content block");
    }
    Ok(())
}

fn serialize_block_extensions<S: serde::Serializer>(
    extra: &BTreeMap<String, Value>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    validate_block_extensions(extra).map_err(serde::ser::Error::custom)?;
    extra.serialize(serializer)
}

impl<'de> Deserialize<'de> for ContentBlock {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct WireBlock {
            kind: ContentBlockKind,
            body: String,
            #[serde(
                default,
                deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
            )]
            parts: Option<Vec<ContentBlock>>,
            #[serde(flatten)]
            extra: BTreeMap<String, Value>,
        }
        let wire = WireBlock::deserialize(deserializer)?;
        validate_block_extensions(&wire.extra).map_err(serde::de::Error::custom)?;
        if wire.parts.is_some() != (wire.kind == ContentBlockKind::Composite) {
            return Err(serde::de::Error::custom(
                "only composite content requires parts",
            ));
        }
        let block = Self {
            kind: wire.kind,
            body: wire.body,
            parts: wire.parts.unwrap_or_default(),
            extra: wire.extra,
        };
        if block.is_media()
            || matches!(
                block.kind,
                ContentBlockKind::Composite | ContentBlockKind::Forwarded | ContentBlockKind::Poll
            )
        {
            block.resources(None).map_err(serde::de::Error::custom)?;
        }
        Ok(block)
    }
}

impl MlsPayloadType for ContentBlock {
    const MLS_CONTENT_TYPE: &'static str = MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE;
}

impl MlsPayloadType for MessageMetadata {
    const MLS_CONTENT_TYPE: &'static str = MESSAGE_METADATA_MLS_CONTENT_TYPE;
}

impl ContentBlock {
    pub fn contains_verification(&self) -> bool {
        self.kind == ContentBlockKind::ContactVerification
            || self.parts.iter().any(Self::contains_verification)
    }

    /// Resolve the descriptor bound to the main resource, never a hint or preview.
    pub fn rendered_encrypted_attachment(&self) -> Result<Option<EncryptedAttachment>> {
        if !self.is_media() && self.kind != ContentBlockKind::LongText {
            return Ok(None);
        }
        Ok(self
            .resources(None)?
            .slots
            .into_iter()
            .find(|(path, _)| path == "/attachment")
            .map(|(_, item)| item))
    }

    pub fn referenced_blobs(&self) -> Result<Vec<String>> {
        Ok(self.resources(None)?.references.into_iter().collect())
    }

    pub fn encrypted_attachments(&self) -> Result<Vec<EncryptedAttachment>> {
        Ok(self.resources(None)?.unique.into_values().collect())
    }

    /// Ordered paths relative to this block. Do not collapse repeated slots.
    pub fn attachment_slots(&self) -> Result<Vec<(String, EncryptedAttachment)>> {
        Ok(self.resources(None)?.slots)
    }

    /// Validate the authenticated carrier and every registered nested media role.
    pub fn validate_media_carrier(&self, encrypted: bool) -> Result<()> {
        self.resources(Some(encrypted)).map(|_| ())
    }

    fn resources(&self, encrypted: Option<bool>) -> Result<media::Resources> {
        media::resources(&self.to_value()?, encrypted)
    }

    /// Build the sole E2EE long-text carrier with an existing typed descriptor.
    pub fn encrypted_long_text(full_body: &str, attachment: EncryptedAttachment) -> Result<Self> {
        let EncryptedAttachment::Stream(ref stream) = attachment else {
            return Err(WireError::Protocol(
                "E2EE long text requires stream AEAD".into(),
            ));
        };
        let normalized = normalize_long_text(full_body)?;
        if stream.size_bytes != normalized.len() as u64 {
            return Err(WireError::Protocol(
                "long-text plaintext size differs from descriptor".into(),
            ));
        }
        Self::encrypted_long_text_summary(
            long_text_prefix(&normalized),
            long_text_line_count(&normalized),
            attachment,
        )
    }

    /// Build from a summary frozen with the normalized source commitment.
    /// The streaming caller authenticates the complete body; no full-body copy
    /// is needed to construct its private long-text wire carrier.
    pub fn encrypted_long_text_summary(
        prefix: &str,
        line_count: u64,
        attachment: EncryptedAttachment,
    ) -> Result<Self> {
        let block = Self::new(ContentBlockKind::LongText, prefix)
            .with_field("body_kind", Value::String("prefix".into()))
            .with_field("line_count", Value::from(line_count))
            .with_field(
                "attachment",
                serde_json::to_value(attachment)
                    .map_err(|error| WireError::Protocol(error.to_string()))?,
            );
        block.validate_long_text()?;
        Ok(block)
    }

    pub fn new(kind: ContentBlockKind, body: impl Into<String>) -> Self {
        Self {
            kind,
            body: body.into(),
            parts: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    pub fn text(body: impl Into<String>) -> Self {
        Self::text_with_format(body, TextFormat::Plain)
    }

    /// Build an `ak.content.text` block with an explicit, closed-set format.
    pub fn text_with_format(body: impl Into<String>, format: TextFormat) -> Self {
        Self::new(ContentBlockKind::Text, body)
            .with_field("format", Value::String(format.as_str().to_owned()))
    }

    /// Build an `ak.content.text` block whose body is Markdown source.
    pub fn markdown_text(body: impl Into<String>) -> Self {
        Self::text_with_format(body, TextFormat::Markdown)
    }

    /// Read the declared format of an `ak.content.text` block.
    ///
    /// `None` covers both non-text blocks and valid remote text blocks that
    /// omit the protocol's SHOULD-level discriminator.
    pub fn text_format(&self) -> Option<TextFormat> {
        (self.kind == ContentBlockKind::Text)
            .then(|| self.extra_str("format").and_then(TextFormat::parse))
            .flatten()
    }

    pub fn formatted_body(&self) -> Option<&Value> {
        self.extra.get("formatted_body")
    }

    pub fn from_value(value: Value) -> Result<Self> {
        serde_json::from_value(value)
            .map_err(|err| WireError::Protocol(format!("content block decode: {err}")))
    }

    pub fn with_field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.extra.insert(key.into(), value);
        self
    }

    pub fn with_mentions(mut self, mentions: Vec<Mention>) -> Result<Self> {
        let value = serde_json::to_value(mentions)
            .map_err(|err| WireError::Protocol(format!("content mentions serialize: {err}")))?;
        self.extra.insert("mentions".to_owned(), value);
        Ok(self)
    }

    /// Direct Account and Realm mentions share the canonical `mentions` carrier.
    pub fn with_direct_mention_nodes(mut self, mentions: Vec<MentionNode>) -> Result<Self> {
        if mentions
            .iter()
            .any(|node| matches!(node, MentionNode::AudienceMention(_)))
        {
            return Err(WireError::Protocol(
                "broadcast nodes belong in audience_mentions".into(),
            ));
        }
        let value = serde_json::to_value(mentions)
            .map_err(|err| WireError::Protocol(format!("content mentions serialize: {err}")))?;
        for node in value.as_array().expect("serialized mention list") {
            crate::events_payloads::mention::parse_mention_node(node)
                .map_err(|err| WireError::Protocol(err.to_string()))?;
        }
        self.extra.insert("mentions".to_owned(), value);
        Ok(self)
    }

    pub fn with_audience_mentions(
        mut self,
        audience_mentions: Vec<AudienceMention>,
    ) -> Result<Self> {
        let value = serde_json::to_value(audience_mentions).map_err(|err| {
            WireError::Protocol(format!("content audience_mentions serialize: {err}"))
        })?;
        self.extra.insert("audience_mentions".to_owned(), value);
        Ok(self)
    }

    pub fn with_part(mut self, part: ContentBlock) -> Self {
        self.parts.push(part);
        self
    }

    pub fn to_value(&self) -> Result<Value> {
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("content block serialize: {err}")))
    }

    pub fn parsed_kind(&self) -> ContentBlockKind {
        self.kind.clone()
    }

    pub fn is_media(&self) -> bool {
        self.kind.is_media()
    }

    pub fn first_media_block(&self) -> Option<&ContentBlock> {
        if self.is_media() {
            return Some(self);
        }
        if self.kind != ContentBlockKind::Composite {
            return None;
        }
        self.parts.iter().find_map(Self::first_media_block)
    }

    pub fn extra_str(&self, key: &str) -> Option<&str> {
        self.extra.get(key).and_then(Value::as_str)
    }

    pub fn extra_u64(&self, key: &str) -> Option<u64> {
        self.extra.get(key).and_then(Value::as_u64)
    }

    pub fn blob_ref(&self) -> Option<&str> {
        if !self.is_media() && self.kind != ContentBlockKind::LongText {
            return None;
        }
        self.extra_str("blob_ref")
            .or_else(|| self.extra.get("attachment")?.get("blob_ref")?.as_str())
    }

    pub fn media_type(&self) -> Option<&str> {
        self.extra_str("media_type")
            .or_else(|| self.extra.get("attachment")?.get("media_type")?.as_str())
    }

    pub fn filename(&self) -> Option<&str> {
        self.extra_str("filename")
    }

    pub fn size_bytes(&self) -> Option<u64> {
        self.extra_u64("size_bytes")
            .or_else(|| self.extra.get("attachment")?.get("size_bytes")?.as_u64())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentBlockKind {
    Forwarded,
    Extension(String),
    Composite,
    Text,
    LongText,
    Code,
    Image,
    Video,
    Audio,
    File,
    Location,
    Poll,
    PollResponse,
    ContactVerification,
}

impl std::fmt::Display for ContentBlockKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl ContentBlockKind {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ak.content.forwarded" => Some(Self::Forwarded),
            CONTENT_KIND_COMPOSITE => Some(Self::Composite),
            CONTENT_KIND_TEXT => Some(Self::Text),
            CONTENT_KIND_LONG_TEXT => Some(Self::LongText),
            CONTENT_KIND_CODE => Some(Self::Code),
            CONTENT_KIND_IMAGE => Some(Self::Image),
            CONTENT_KIND_VIDEO => Some(Self::Video),
            CONTENT_KIND_AUDIO => Some(Self::Audio),
            CONTENT_KIND_FILE => Some(Self::File),
            CONTENT_KIND_LOCATION => Some(Self::Location),
            CONTENT_KIND_POLL => Some(Self::Poll),
            CONTENT_KIND_POLL_RESPONSE => Some(Self::PollResponse),
            "ak.content.contact_verification" => Some(Self::ContactVerification),
            _ if !value.starts_with("ak.")
                && value.contains('.')
                && value.split('.').all(|part| {
                    part.as_bytes()
                        .first()
                        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                        && part.bytes().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_')
                        })
                }) =>
            {
                Some(Self::Extension(value.to_owned()))
            }
            _ => None,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Forwarded => "ak.content.forwarded",
            Self::Extension(kind) => kind,
            Self::Composite => CONTENT_KIND_COMPOSITE,
            Self::Text => CONTENT_KIND_TEXT,
            Self::LongText => CONTENT_KIND_LONG_TEXT,
            Self::Code => CONTENT_KIND_CODE,
            Self::Image => CONTENT_KIND_IMAGE,
            Self::Video => CONTENT_KIND_VIDEO,
            Self::Audio => CONTENT_KIND_AUDIO,
            Self::File => CONTENT_KIND_FILE,
            Self::Location => CONTENT_KIND_LOCATION,
            Self::Poll => CONTENT_KIND_POLL,
            Self::PollResponse => CONTENT_KIND_POLL_RESPONSE,
            Self::ContactVerification => "ak.content.contact_verification",
        }
    }

    pub fn is_media(&self) -> bool {
        matches!(self, Self::Image | Self::Video | Self::Audio | Self::File)
    }
}

impl Serialize for ContentBlockKind {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ContentBlockKind {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value)
            .ok_or_else(|| serde::de::Error::custom("unsupported content block kind"))
    }
}

/// Inline / long-text boundary for `ak.content.text.body`, measured in normalized UTF-8 bytes.
///
/// See `zh/models/content-types.md` section 4.1.4 and
/// `zh/conformance/scalability-constraints.md` section 5.
pub const CONTENT_TEXT_INLINE_MAX_BYTES: usize = 262_144;

/// Fallback `body` bound for `ak.content.long_text`, measured in normalized UTF-8 bytes.
pub const LONG_TEXT_FALLBACK_MAX_BYTES: usize = 4_096;

/// Closed `body_kind` set for `ak.content.long_text`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LongTextBodyKind {
    Prefix,
    Summary,
}

impl LongTextBodyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prefix => "prefix",
            Self::Summary => "summary",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "prefix" => Some(Self::Prefix),
            "summary" => Some(Self::Summary),
            _ => None,
        }
    }
}

/// Closed `format` set for `ak.content.text`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextFormat {
    Plain,
    Markdown,
    ProsemirrorJson,
}

impl TextFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Markdown => "markdown",
            Self::ProsemirrorJson => "prosemirror_json",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "plain" => Some(Self::Plain),
            "markdown" => Some(Self::Markdown),
            "prosemirror_json" => Some(Self::ProsemirrorJson),
            _ => None,
        }
    }
}

/// Closed full-body media types for `ak.content.long_text`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LongTextMediaType {
    #[serde(rename = "text/plain")]
    Plain,
    #[serde(rename = "text/markdown")]
    Markdown,
}

impl LongTextMediaType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "text/plain",
            Self::Markdown => "text/markdown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "text/plain" => Some(Self::Plain),
            "text/markdown" => Some(Self::Markdown),
            _ => None,
        }
    }

    /// Local rendering choice; never serialized as a long-text `format` field.
    pub fn text_format(self) -> TextFormat {
        match self {
            Self::Plain => TextFormat::Plain,
            Self::Markdown => TextFormat::Markdown,
        }
    }
}

/// Normalize a long-text body per `zh/models/content-types.md` section 4.1.2.
///
/// Rejects a BOM and every C0 control character other than LF and TAB, and rewrites CRLF / CR to
/// LF. The result is what `size_bytes` (plaintext form) or `attachment.size_bytes` (E2EE form),
/// the Blob digest and `line_count` are computed over; producers MUST normalize before deriving a
/// prefix or a summary.
pub fn normalize_long_text(input: &str) -> Result<String> {
    if input.starts_with('\u{feff}') {
        return Err(WireError::Protocol(
            "long_text body must not start with a BOM".to_owned(),
        ));
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' | '\t' => out.push(ch),
            '\u{0}'..='\u{1f}' | '\u{7f}' => {
                return Err(WireError::Protocol(format!(
                    "long_text body must not contain control character U+{:04X}",
                    ch as u32
                )));
            }
            _ => out.push(ch),
        }
    }
    Ok(out)
}

/// `line_count` for an already normalized long-text body.
pub fn long_text_line_count(normalized: &str) -> u64 {
    if normalized.is_empty() {
        return 0;
    }
    let newlines = normalized.matches('\n').count() as u64;
    if normalized.ends_with('\n') {
        newlines
    } else {
        newlines + 1
    }
}

include!("generated/message_contracts.rs");

impl MessageRevisePayload {
    /// Match the exact original on admission, or a previously verified projection on replay.
    /// Authorization, track availability and the latest visible carrier are independent gates.
    pub fn validate_creation(
        &self,
        scope: &ScopeRef,
        original: &super::event_wire::Message,
    ) -> Result<()> {
        if self.message_id != original.id
            || scope != &original.effective_scope
            || !matches!(scope, ScopeRef::Realm { .. })
            || original.state != super::event_wire::MessageLifecycleState::Active
            || original.strand_id.as_ref() != Some(&self.creation_context.strand_id)
            || self.creation_context.created_by != original.created_by
            || self.creation_context.created_at != original.created_at
        {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::FailedPrecondition,
                message: "message revision differs from the active creation".into(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod attribution_tests;

mod content;
pub use content::*;
