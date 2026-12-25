use super::*;

/// Return the longest UTF-8 scalar-safe prefix within the normative fallback bound.
pub fn long_text_prefix(normalized: &str) -> &str {
    if normalized.len() <= LONG_TEXT_FALLBACK_MAX_BYTES {
        return normalized;
    }
    let mut end = LONG_TEXT_FALLBACK_MAX_BYTES;
    while !normalized.is_char_boundary(end) {
        end -= 1;
    }
    &normalized[..end]
}

pub(super) fn is_valid_blob_ref(blob_ref: &str) -> bool {
    arkret_wire::BlobRef::new(blob_ref).is_ok()
}

impl ContentBlock {
    /// Read the full-body media type from the sole carrier for the selected branch.
    pub fn long_text_media_type(&self) -> Option<LongTextMediaType> {
        if self.kind != ContentBlockKind::LongText {
            return None;
        }
        match (
            self.extra.contains_key("blob_ref"),
            self.extra.get("attachment"),
        ) {
            (true, None) => self
                .extra_str("media_type")
                .and_then(LongTextMediaType::parse),
            (false, Some(attachment)) => attachment
                .get("media_type")
                .and_then(Value::as_str)
                .and_then(LongTextMediaType::parse),
            _ => None,
        }
    }

    /// Build the plaintext branch of `ak.content.long_text` from the complete
    /// source body and the hash-addressed Blob ref returned by its upload.
    ///
    /// The body is normalized before all derived fields are computed. Prefix
    /// mode derives the longest scalar-safe 4 KiB prefix; summary mode requires
    /// an explicit summary and normalizes it independently.
    pub fn plaintext_long_text(
        full_body: &str,
        media_type: LongTextMediaType,
        blob_ref: impl Into<String>,
        body_kind: LongTextBodyKind,
        summary: Option<&str>,
    ) -> Result<Self> {
        let normalized = normalize_long_text(full_body)?;
        let fallback = match body_kind {
            LongTextBodyKind::Prefix => long_text_prefix(&normalized).to_owned(),
            LongTextBodyKind::Summary => {
                let summary = summary.ok_or_else(|| {
                    WireError::Protocol(
                        "long_text body_kind=summary requires an explicit summary".to_owned(),
                    )
                })?;
                let summary = normalize_long_text(summary)?;
                if summary.len() > LONG_TEXT_FALLBACK_MAX_BYTES {
                    return Err(WireError::Protocol(format!(
                        "long_text summary is {} UTF-8 bytes, limit is \
                         {LONG_TEXT_FALLBACK_MAX_BYTES}",
                        summary.len()
                    )));
                }
                summary
            }
        };
        let block = Self::new(ContentBlockKind::LongText, fallback)
            .with_field("body_kind", Value::String(body_kind.as_str().to_owned()))
            .with_field("blob_ref", Value::String(blob_ref.into()))
            .with_field("size_bytes", Value::from(normalized.len() as u64))
            .with_field("line_count", Value::from(long_text_line_count(&normalized)))
            .with_field("media_type", Value::String(media_type.as_str().to_owned()));
        block.validate_long_text()?;
        Ok(block)
    }

    /// Validate an `ak.content.long_text` block against the normative rules that JSON Schema
    /// cannot express: UTF-8 byte bounds, normalization,
    /// hash-only Blob refs, the streaming descriptor shape and the
    /// mandatory streaming AEAD scheme for the E2EE branch.
    ///
    /// The `>256 KiB` rule itself is not enforced here: section 4.1.4 allows a shorter body when
    /// the full Event would otherwise exceed the 1 MiB envelope limit, and only a full-Event size
    /// validator can prove that exception.
    pub fn validate_long_text(&self) -> Result<()> {
        if self.kind != ContentBlockKind::LongText {
            return Err(WireError::Protocol(format!(
                "expected {CONTENT_KIND_LONG_TEXT}, got {}",
                self.kind.as_str()
            )));
        }
        if !self.parts.is_empty() {
            return Err(WireError::Protocol(
                "long_text must not carry composite parts".to_owned(),
            ));
        }

        self.extra_str("body_kind")
            .and_then(LongTextBodyKind::parse)
            .ok_or_else(|| {
                WireError::Protocol("long_text requires body_kind = prefix | summary".to_owned())
            })?;

        if normalize_long_text(&self.body)? != self.body {
            return Err(WireError::Protocol(
                "long_text fallback body is not normalized (BOM, CR or forbidden control character)"
                    .to_owned(),
            ));
        }
        if self.body.len() > LONG_TEXT_FALLBACK_MAX_BYTES {
            return Err(WireError::Protocol(format!(
                "long_text fallback body is {} UTF-8 bytes, limit is {LONG_TEXT_FALLBACK_MAX_BYTES}",
                self.body.len()
            )));
        }

        let plaintext_branch = self.extra.contains_key("blob_ref");
        let e2ee_branch = self.extra.contains_key("attachment");
        if plaintext_branch == e2ee_branch {
            return Err(WireError::Protocol(
                "long_text requires exactly one of blob_ref (plaintext) and attachment (E2EE)"
                    .to_owned(),
            ));
        }

        // The wire shape is additionalProperties=false, so the branch's field set is closed.
        let allowed: &[&str] = if plaintext_branch {
            &[
                "body_kind",
                "blob_ref",
                "size_bytes",
                "line_count",
                "media_type",
            ]
        } else {
            &["body_kind", "line_count", "attachment"]
        };
        if let Some(unknown) = self
            .extra
            .keys()
            .find(|key| !allowed.contains(&key.as_str()))
        {
            return Err(WireError::Protocol(format!(
                "long_text does not allow field {unknown:?}"
            )));
        }

        self.long_text_media_type().ok_or_else(|| {
            WireError::Protocol(
                "long_text requires media_type = text/plain | text/markdown in its body descriptor"
                    .to_owned(),
            )
        })?;

        if plaintext_branch {
            let blob_ref = self.extra_str("blob_ref").unwrap_or_default();
            if !is_valid_blob_ref(blob_ref) {
                return Err(WireError::Protocol(
                    "long_text blob_ref must be content-addressed ak:blob:<44-char>".to_owned(),
                ));
            }
            if self.extra_u64("size_bytes").is_none() {
                return Err(WireError::Protocol(
                    "plaintext long_text requires size_bytes".to_owned(),
                ));
            }
        } else {
            let typed: EncryptedAttachment =
                serde_json::from_value(self.extra["attachment"].clone()).map_err(|error| {
                    WireError::Protocol(format!("long-text attachment: {error}"))
                })?;
            let EncryptedAttachment::Stream(stream) = typed else {
                return Err(WireError::Protocol(
                    "E2EE long_text requires stream AEAD".into(),
                ));
            };
            if !is_valid_blob_ref(stream.blob_ref.as_str()) {
                return Err(WireError::Protocol(
                    "E2EE long_text requires content-addressed blob_ref".into(),
                ));
            }
        }

        if let Some(declared) = self.extra_u64("line_count")
            && declared == 0
            && !self.body.is_empty()
        {
            return Err(WireError::Protocol(
                "long_text line_count of 0 requires an empty body".to_owned(),
            ));
        }

        Ok(())
    }

    /// Validate that an `ak.content.text` block stays inside the inline boundary.
    pub fn validate_inline_text(&self) -> Result<()> {
        if self.kind != ContentBlockKind::Text {
            return Err(WireError::Protocol(format!(
                "expected {CONTENT_KIND_TEXT}, got {}",
                self.kind.as_str()
            )));
        }
        if self.body.len() > CONTENT_TEXT_INLINE_MAX_BYTES {
            return Err(WireError::Protocol(format!(
                "ak.content.text body is {} UTF-8 bytes, limit is {CONTENT_TEXT_INLINE_MAX_BYTES}; \
                 use {CONTENT_KIND_LONG_TEXT}",
                self.body.len()
            )));
        }
        if let Some(raw_format) = self.extra_str("format")
            && TextFormat::parse(raw_format).is_none()
        {
            return Err(WireError::Protocol(
                "ak.content.text format must be plain | markdown | prosemirror_json".to_owned(),
            ));
        }
        if self.text_format() == Some(TextFormat::Plain) && self.formatted_body().is_some() {
            return Err(WireError::Protocol(
                "ak.content.text format=plain must not carry formatted_body".to_owned(),
            ));
        }
        if self
            .formatted_body()
            .is_some_and(|value| !value.is_string() && !value.is_object())
        {
            return Err(WireError::Protocol(
                "ak.content.text formatted_body must be a string or object".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentBlockMediaAttachment {
    pub blob_ref: String,
    pub media_type: Option<String>,
    pub filename: Option<String>,
    pub size_bytes: Option<u64>,
    pub caption: String,
}

/// A producer-visible replacement declaration for one accepted poll response.
/// The governance Station verifies both Event refs against the same poll,
/// actor and effective scope; this pair is not a vote-winner selector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollResponseHead {
    #[serde(rename = "poll_event_id")]
    pub poll_event_ref: EventId,
    #[serde(rename = "response_event_id")]
    pub response_event_ref: EventId,
}

/// Payload for `ak.message.create`; attribution belongs to the Event envelope.
/// Producers must choose exactly one of `content` or `encrypted_content`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageCreatePayload {
    pub strand_id: StrandId,
    #[serde(
        deserialize_with = "deserialize_discussion_track",
        serialize_with = "serialize_discussion_track"
    )]
    pub track_name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_plain_content",
        deserialize_with = "deserialize_plain_content"
    )]
    pub content: Option<ContentBlock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub encrypted_content: Option<EncryptedEnvelope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub metadata: Option<MessageMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub encrypted_metadata: Option<EncryptedEnvelope>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub blob_refs: arkret_canonical::OptionalField<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub reply_to_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_poll_response_heads"
    )]
    pub poll_response_heads: Vec<PollResponseHead>,
}

pub(super) fn deserialize_discussion_track<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<String, D::Error> {
    MessageTrackName::deserialize(d)?;
    Ok("discussion".to_owned())
}

pub(super) fn serialize_discussion_track<S: serde::Serializer>(
    track: &str,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    if track != "discussion" {
        return Err(serde::ser::Error::custom(
            "v1 messages require the discussion track",
        ));
    }
    s.serialize_str(track)
}

pub(super) fn serialize_plain_content<S: serde::Serializer>(
    content: &Option<ContentBlock>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if content
        .as_ref()
        .is_some_and(ContentBlock::contains_verification)
    {
        return Err(serde::ser::Error::custom(
            "Direct controls require encrypted content",
        ));
    }
    content.serialize(serializer)
}

pub(super) fn deserialize_plain_content<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<ContentBlock>, D::Error> {
    let value = ContentBlock::deserialize(deserializer)?;
    value
        .validate_media_carrier(false)
        .map_err(serde::de::Error::custom)?;
    if value.contains_verification() {
        return Err(serde::de::Error::custom(
            "Direct controls require encrypted content",
        ));
    }
    Ok(Some(value))
}

pub(super) fn poll_response_heads_valid(heads: &[PollResponseHead]) -> bool {
    !heads.is_empty()
        && heads.len() <= 64
        && !heads
            .iter()
            .enumerate()
            .any(|(index, head)| heads[..index].contains(head))
}

pub(super) fn deserialize_poll_response_heads<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<PollResponseHead>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let heads = Vec::<PollResponseHead>::deserialize(deserializer)?;
    if !poll_response_heads_valid(&heads) {
        return Err(serde::de::Error::custom(
            "poll_response_heads must contain 1..64 unique entries when present",
        ));
    }
    Ok(heads)
}

impl MessageCreatePayload {
    pub fn with_content(
        strand_id: StrandId,
        track_name: impl Into<String>,
        content: ContentBlock,
    ) -> Self {
        Self {
            strand_id,
            track_name: track_name.into(),
            content: Some(content),
            encrypted_content: None,
            metadata: None,
            encrypted_metadata: None,
            blob_refs: Default::default(),
            reply_to_id: None,
            poll_response_heads: Vec::new(),
        }
    }

    pub fn with_encrypted_content(
        strand_id: StrandId,
        track_name: impl Into<String>,
        encrypted_content: MlsEncryptedPayload<ContentBlock>,
    ) -> Self {
        Self::with_encrypted_content_envelope(
            strand_id,
            track_name,
            encrypted_content.into_envelope(),
        )
    }

    pub(super) fn with_encrypted_content_envelope(
        strand_id: StrandId,
        track_name: impl Into<String>,
        encrypted_content: EncryptedEnvelope,
    ) -> Self {
        Self {
            strand_id,
            track_name: track_name.into(),
            content: None,
            encrypted_content: Some(encrypted_content),
            metadata: None,
            encrypted_metadata: None,
            blob_refs: Default::default(),
            reply_to_id: None,
            poll_response_heads: Vec::new(),
        }
    }

    /// Bind the exact accepted response Events this message supersedes.
    /// An empty declaration is represented by omission on the wire.
    pub fn with_poll_response_heads(mut self, heads: Vec<PollResponseHead>) -> Result<Self> {
        if self.encrypted_content.is_some() && !heads.is_empty() {
            return Err(WireError::Protocol(
                "encrypted messages cannot carry poll_response_heads in v1".to_owned(),
            ));
        }
        if !heads.is_empty() && !poll_response_heads_valid(&heads) {
            return Err(WireError::Protocol(
                "poll_response_heads must be unique and contain at most 64 entries".to_owned(),
            ));
        }
        self.poll_response_heads = heads;
        Ok(self)
    }

    pub fn validate_poll_response_heads(&self) -> Result<()> {
        if self.encrypted_content.is_some() && !self.poll_response_heads.is_empty() {
            return Err(WireError::Protocol(
                "encrypted messages cannot carry poll_response_heads in v1".to_owned(),
            ));
        }
        if self.poll_response_heads.is_empty()
            || poll_response_heads_valid(&self.poll_response_heads)
        {
            Ok(())
        } else {
            Err(WireError::Protocol(
                "poll_response_heads must be unique and contain at most 64 entries".to_owned(),
            ))
        }
    }

    pub fn with_mls_encrypted_content(
        strand_id: StrandId,
        track_name: impl Into<String>,
        encrypted_content: MlsEncryptedPayload<ContentBlock>,
    ) -> Self {
        Self::with_encrypted_content(strand_id, track_name, encrypted_content)
    }

    pub fn protected_content(&self) -> Result<ProtectedPayload<ContentBlock>> {
        match (&self.content, &self.encrypted_content) {
            (Some(content), None) => Ok(PlainPayload::new(content.clone()).into()),
            (None, Some(content)) => Ok(MlsEncryptedPayload::new(content.clone())?.into()),
            (None, None) => Err(WireError::Protocol(
                "message create payload requires content or encrypted_content".to_owned(),
            )),
            (Some(_), Some(_)) => Err(WireError::Protocol(
                "message create payload must not carry both content and encrypted_content"
                    .to_owned(),
            )),
        }
    }

    pub fn with_protected_metadata(
        mut self,
        protected_metadata: ProtectedPayload<MessageMetadata>,
    ) -> Self {
        match protected_metadata {
            ProtectedPayload::Plain(metadata) => {
                self.metadata = Some(metadata.into_value());
                self.encrypted_metadata = None;
            }
            ProtectedPayload::Mls(metadata) => {
                self.metadata = None;
                self.encrypted_metadata = Some(metadata.into_envelope());
            }
        }
        self
    }

    pub fn with_mls_encrypted_metadata(
        self,
        encrypted_metadata: MlsEncryptedPayload<MessageMetadata>,
    ) -> Self {
        self.with_protected_metadata(encrypted_metadata.into())
    }

    pub fn protected_metadata(&self) -> Result<Option<ProtectedPayload<MessageMetadata>>> {
        match (&self.metadata, &self.encrypted_metadata) {
            (Some(metadata), None) => Ok(Some(PlainPayload::new(metadata.clone()).into())),
            (None, Some(metadata)) => Ok(Some(MlsEncryptedPayload::new(metadata.clone())?.into())),
            (None, None) => Ok(None),
            (Some(_), Some(_)) => Err(WireError::Protocol(
                "message create payload must not carry both metadata and encrypted_metadata"
                    .to_owned(),
            )),
        }
    }

    pub fn with_reply_to_id(mut self, reply_to_id: impl Into<String>) -> Self {
        self.reply_to_id = Some(reply_to_id.into());
        self
    }

    pub fn content_block(&self) -> Result<Option<ContentBlock>> {
        Ok(self.content.clone())
    }

    pub fn plain_body(&self) -> Result<String> {
        Ok(self
            .content_block()?
            .map(|content| content.body)
            .unwrap_or_default())
    }

    pub fn first_media_attachment(&self) -> Result<Option<ContentBlockMediaAttachment>> {
        let Some(content) = self.content_block()? else {
            return Ok(None);
        };
        let Some(block) = content.first_media_block() else {
            return Ok(None);
        };
        let Some(blob_ref) = block.blob_ref().map(str::to_owned) else {
            return Ok(None);
        };
        let media_type = block.media_type().map(str::to_owned);
        let filename = block.filename().map(str::to_owned);
        let size_bytes = block.size_bytes();
        let caption = content.body;
        Ok(Some(ContentBlockMediaAttachment {
            blob_ref,
            media_type,
            filename,
            size_bytes,
            caption,
        }))
    }

    pub fn to_value(&self) -> Result<Value> {
        if let Some(content) = &self.content {
            content.validate_media_carrier(false)?;
        }
        if let Some(meta) = &self.metadata
            && meta.sidecar_exchange_ref.is_some()
            && (meta.sidecar_exchange_binding.is_some() || self.reply_to_id.is_some())
        {
            return Err(WireError::Protocol(
                "conflicting Sidecar exchange references".into(),
            ));
        }
        self.validate_poll_response_heads()?;
        if self.metadata.is_some() && self.encrypted_metadata.is_some() {
            return Err(WireError::Protocol(
                "message create payload must not carry both metadata and encrypted_metadata"
                    .to_owned(),
            ));
        }
        match (self.content.is_some(), self.encrypted_content.is_some()) {
            (true, false) | (false, true) => serde_json::to_value(self).map_err(|err| {
                WireError::Protocol(format!("message create payload serialize: {err}"))
            }),
            (false, false) => Err(WireError::Protocol(
                "message create payload requires content or encrypted_content".to_owned(),
            )),
            (true, true) => Err(WireError::Protocol(
                "message create payload must not carry both content and encrypted_content"
                    .to_owned(),
            )),
        }
    }
}

/// Structural error surfaced by the content-block validators.
///
/// A distinct, allocation-free error type so the validators do not couple to
/// the shared [`arkret_wire::WireError`]; callers that need to bridge into a facade map it
/// explicitly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentBlockValidationError {
    pub(super) message: &'static str,
}

impl ContentBlockValidationError {
    pub fn new(message: &'static str) -> Self {
        Self { message }
    }

    pub fn message(self) -> &'static str {
        self.message
    }
}

impl std::fmt::Display for ContentBlockValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for ContentBlockValidationError {}

pub type ContentBlockValidationResult<T> = std::result::Result<T, ContentBlockValidationError>;

pub fn validate_content_block(block: &Value) -> ContentBlockValidationResult<()> {
    let Some(object) = block.as_object() else {
        return Err(ContentBlockValidationError::new(
            "content block must be a JSON object",
        ));
    };
    if object.contains_key("blocks") {
        return Err(ContentBlockValidationError::new(
            "content.blocks is not permitted; use content.parts",
        ));
    }
    let parsed = ContentBlock::from_value(block.clone())
        .map_err(|_| ContentBlockValidationError::new("content block is invalid"))?;
    crate::events_payloads::mention::validate_mention_carriers(object)?;
    media::resources(block, None)
        .map_err(|_| ContentBlockValidationError::new("invalid content tree or attachment"))?;
    match parsed.kind {
        ContentBlockKind::Forwarded => Ok(()),
        ContentBlockKind::Extension(ref ext_kind) => {
            validate_extension_content_block(block, ext_kind)
        }
        ContentBlockKind::Composite => validate_composite_content_block(block),
        ContentBlockKind::Text => validate_text_content_block(block),
        ContentBlockKind::LongText => ContentBlock::from_value(block.clone())
            .and_then(|parsed| parsed.validate_long_text())
            .map_err(|_| ContentBlockValidationError::new("long text content block is invalid")),
        ContentBlockKind::Code => validate_code_content_block(block),
        ContentBlockKind::Image
        | ContentBlockKind::Video
        | ContentBlockKind::Audio
        | ContentBlockKind::File => Ok(()),
        ContentBlockKind::Location => validate_location_content_block(block),
        ContentBlockKind::Poll => validate_poll_content_block(block),
        ContentBlockKind::PollResponse => validate_poll_response_content_block(block),
        ContentBlockKind::ContactVerification => serde_json::from_value::<
            crate::contact_trust::ContactVerificationBlock,
        >(block.clone())
        .ok()
        .and_then(|body| body.validate().ok())
        .ok_or_else(|| ContentBlockValidationError::new("invalid Direct verification control")),
    }
}

const COMMON_MESSAGE_CONTENT_FIELDS: &[&str] = &[
    "kind",
    "body",
    "format",
    "formatted_body",
    "mentions",
    "audience_mentions",
    "attachments",
    "reply_context",
];

fn is_valid_extension_slot_key(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 128
        || name.starts_with("encrypted_")
        || name.starts_with("ak_")
        || name.starts_with("ak.")
        || name.starts_with("x_crit_")
    {
        return false;
    }
    if let Some(rest) = name.strip_prefix("x_") {
        let mut bytes = rest.bytes();
        return rest.len() <= 62
            && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
            && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    }
    let mut segs = name.split('.');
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

fn validate_extension_content_block(
    block: &Value,
    ext_kind: &str,
) -> ContentBlockValidationResult<()> {
    if ext_kind.starts_with("ak.") {
        return Err(ContentBlockValidationError::new(
            "unregistered ak.content.* kind is forbidden",
        ));
    }
    let Some(object) = block.as_object() else {
        return Err(ContentBlockValidationError::new(
            "content block must be a JSON object",
        ));
    };
    if object.len() > 64 {
        return Err(ContentBlockValidationError::new(
            "extension content block exceeds 64 properties",
        ));
    }
    for key in object.keys() {
        if !COMMON_MESSAGE_CONTENT_FIELDS.contains(&key.as_str())
            && !is_valid_extension_slot_key(key)
        {
            return Err(ContentBlockValidationError::new(
                "extension content block carries an undeclared or reserved key",
            ));
        }
    }
    let jcs_len = arkret_canonical::canonical_json_bytes(block)
        .map_err(|_| {
            ContentBlockValidationError::new("extension content block is not canonical JSON")
        })?
        .len();
    if jcs_len > 65_536 {
        return Err(ContentBlockValidationError::new(
            "extension content block exceeds 65536 canonical JCS bytes",
        ));
    }
    Ok(())
}

pub(super) fn validate_text_content_block(block: &Value) -> ContentBlockValidationResult<()> {
    media::fields(block, COMMON_MESSAGE_CONTENT_FIELDS, false).map_err(|_| {
        ContentBlockValidationError::new("text content block carries unexpected field")
    })?;
    if !content_block_has_text(block) {
        return Err(ContentBlockValidationError::new(
            "text content block requires text",
        ));
    }
    ContentBlock::from_value(block.clone())
        .and_then(|parsed| parsed.validate_inline_text())
        .map_err(|_| ContentBlockValidationError::new("text content block is invalid"))
}

pub(super) fn validate_code_content_block(block: &Value) -> ContentBlockValidationResult<()> {
    const ALLOWED: &[&str] = &[
        "kind",
        "body",
        "language",
        "format",
        "formatted_body",
        "mentions",
        "audience_mentions",
        "attachments",
        "reply_context",
    ];
    media::fields(block, ALLOWED, false).map_err(|_| {
        ContentBlockValidationError::new("code content block carries unexpected field")
    })?;
    if block
        .get("body")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err(ContentBlockValidationError::new(
            "code content block requires text",
        ));
    }
    if let Some(lang) = block.get("language")
        && !lang
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 64)
    {
        return Err(ContentBlockValidationError::new(
            "code content block language must be a non-empty bounded string",
        ));
    }
    Ok(())
}

pub(in super::super) fn validate_nested_content_block(
    block: &Value,
) -> ContentBlockValidationResult<()> {
    if matches!(
        block.get("kind").and_then(Value::as_str),
        Some(CONTENT_KIND_POLL | CONTENT_KIND_POLL_RESPONSE | "ak.content.contact_verification")
    ) {
        return Err(ContentBlockValidationError::new(
            "interactive controls require a top-level Message",
        ));
    }
    validate_content_block(block)
}

pub(super) fn validate_composite_content_block(block: &Value) -> ContentBlockValidationResult<()> {
    const ALLOWED: &[&str] = &[
        "kind",
        "body",
        "parts",
        "format",
        "formatted_body",
        "mentions",
        "audience_mentions",
        "attachments",
        "reply_context",
    ];
    media::fields(block, ALLOWED, false).map_err(|_| {
        ContentBlockValidationError::new("composite content block carries unexpected field")
    })?;
    let Some(parts) = block.get("parts").and_then(Value::as_array) else {
        return Err(ContentBlockValidationError::new(
            "composite content block requires parts",
        ));
    };
    if parts.is_empty() {
        return Err(ContentBlockValidationError::new(
            "content.parts must not be empty",
        ));
    }
    for part in parts {
        validate_nested_content_block(part)?;
    }
    Ok(())
}

pub(super) fn validate_location_content_block(block: &Value) -> ContentBlockValidationResult<()> {
    const ALLOWED: &[&str] = &[
        "kind",
        "body",
        "latitude",
        "longitude",
        "accuracy_meters",
        "label",
        "description",
        "geo_uri",
        "mentions",
        "audience_mentions",
        "attachments",
        "reply_context",
    ];
    media::fields(block, ALLOWED, false).map_err(|_| {
        ContentBlockValidationError::new("location content block carries unexpected field")
    })?;
    if !block.get("latitude").is_some_and(json_integer)
        || !block.get("longitude").is_some_and(json_integer)
    {
        return Err(ContentBlockValidationError::new(
            "location content block requires latitude and longitude",
        ));
    }
    Ok(())
}

pub(super) fn validate_poll_content_block(block: &Value) -> ContentBlockValidationResult<()> {
    let poll = serde_json::from_value::<PollBlock>(block.clone())
        .map_err(|_| ContentBlockValidationError::new("invalid Poll content block"))?;
    poll.validate()
}

pub(super) fn validate_poll_response_content_block(
    block: &Value,
) -> ContentBlockValidationResult<()> {
    let response = serde_json::from_value::<PollResponseBlock>(block.clone())
        .map_err(|_| ContentBlockValidationError::new("invalid Poll response block"))?;
    response.validate()
}

pub(super) fn content_block_has_text(block: &Value) -> bool {
    block.as_str().is_some_and(|value| !value.trim().is_empty())
        || block
            .get("body")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
}

pub(super) fn json_integer(value: &Value) -> bool {
    value.is_i64() || value.is_u64()
}
