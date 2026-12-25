//! Resolve only registered application content edges. Profile hints and
//! extension JSON must never become a source of historical attachment keys.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use arkret_models_crypto::EncryptedAttachment;
use arkret_wire::{Result, WireError};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

use super::{BlobRef, ContentBlockKind};

static MIME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9.+-]+/[a-z0-9.+-]+$").unwrap());
static PROFILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^ak\.profile\.[a-z0-9][a-z0-9_.-]*\.v[0-9]+$").unwrap());
static EXTENSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^x_[a-z][a-z0-9_]{0,63}$").unwrap());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceHint {
    realm_id: arkret_wire::RealmId,
    strand_id: arkret_wire::StrandId,
    message_id: arkret_wire::MessageId,
    event_id: arkret_wire::EventId,
}

pub(super) fn fields(value: &Value, allowed: &[&str], extensions: bool) -> Result<()> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid("expected an object"))?;
    for (name, item) in object {
        if extensions && EXTENSION.is_match(name) {
            continue;
        }
        if !allowed.contains(&name.as_str()) || item.is_null() {
            return Err(invalid("unexpected or null content field"));
        }
    }
    Ok(())
}

fn validate_label(label: Option<&Value>) -> Result<()> {
    if let Some(value) = label
        && !value
            .as_str()
            .is_some_and(|s| (1..=256).contains(&s.chars().count()))
    {
        return Err(invalid("invalid forwarded label"));
    }
    Ok(())
}

fn forwarded_entries(block: &Value) -> Result<&[Value]> {
    fields(block, &["kind", "body", "comment", "forwarded"], false)?;
    if let Some(comment) = block.get("comment") {
        fields(comment, &["kind", "body", "format"], false)?;
        if comment["kind"] != "ak.content.text"
            || !comment["body"].is_string()
            || comment
                .get("format")
                .is_some_and(|v| !matches!(v.as_str(), Some("plain" | "markdown")))
        {
            return Err(invalid("forwarded comment must be a text block"));
        }
        super::validate_text_content_block(comment).map_err(|e| invalid(e.message()))?;
    }
    let bundle = &block["forwarded"];
    fields(bundle, &["forwarded_messages", "origin_label"], false)?;
    validate_label(bundle.get("origin_label"))?;
    let entries = bundle["forwarded_messages"]
        .as_array()
        .filter(|v| (1..=100).contains(&v.len()))
        .ok_or_else(|| invalid("forwarded message count out of bounds"))?;
    for entry in entries {
        fields(
            entry,
            &[
                "claimed_sender_label",
                "claimed_sender_actor_id",
                "claimed_sent_at",
                "snapshot_content",
                "source_hint",
            ],
            false,
        )?;
        validate_label(entry.get("claimed_sender_label"))?;
        if let Some(actor) = entry.get("claimed_sender_actor_id") {
            serde_json::from_value::<arkret_wire::ActorId>(actor.clone())?;
        }
        if let Some(time) = entry.get("claimed_sent_at") {
            arkret_canonical::canonical::validate_timestamp_canonical(
                time.as_str().unwrap_or_default(),
            )
            .map_err(|_| invalid("invalid forwarded timestamp"))?;
        }
        if let Some(hint) = entry.get("source_hint") {
            let SourceHint {
                realm_id,
                strand_id,
                message_id,
                event_id,
            } = serde_json::from_value(hint.clone())?;
            // These are coordinates only, never a grant or an authenticated identity.
            let _ = (realm_id, strand_id, message_id, event_id);
        }
    }
    Ok(entries)
}

fn safe(value: &Value) -> bool {
    value.as_u64().is_some_and(|n| n <= 9_007_199_254_740_991)
}

fn check_type(value: &Value, prefix: &str) -> Result<()> {
    if !value
        .as_str()
        .is_some_and(|s| s.starts_with(prefix) && MIME.is_match(s))
    {
        return Err(invalid("invalid media type for role"));
    }
    Ok(())
}

fn validate_media(block: &Value, kind: &ContentBlockKind, protected: bool) -> Result<()> {
    let mut allowed = vec![
        "kind",
        "body",
        "mentions",
        "audience_mentions",
        "reply_context",
    ];
    if protected {
        allowed.push("attachment")
    } else {
        allowed.extend(["blob_ref", "media_type", "size_bytes"]);
    }
    let prefix = match kind {
        ContentBlockKind::Image => {
            allowed.extend(["width", "height", "alt_text", "thumbnails"]);
            "image/"
        }
        ContentBlockKind::Video => {
            allowed.extend(["width", "height", "duration_ms", "thumbnails"]);
            "video/"
        }
        ContentBlockKind::Audio => {
            allowed.extend(["duration_ms", "waveform"]);
            "audio/"
        }
        ContentBlockKind::File => {
            allowed.push("filename");
            if !block["filename"]
                .as_str()
                .is_some_and(|name| !name.is_empty())
            {
                return Err(invalid("file requires filename"));
            }
            ""
        }
        _ => return Err(invalid("not a media role")),
    };
    fields(block, &allowed, false)?;
    if let Some(context) = block.get("reply_context") {
        if context.get("type").is_some() {
            return Err(invalid("invalid media reply context"));
        }
        serde_json::from_value::<crate::events_payloads::poll::PollReplyContext>(context.clone())?;
    }
    for key in ["size_bytes", "width", "height", "duration_ms"] {
        if block.get(key).is_some_and(|v| !safe(v)) {
            return Err(invalid("unsafe media dimension"));
        }
    }
    if block.get("alt_text").is_some_and(|v| !v.is_string())
        || block.get("waveform").is_some_and(|v| {
            !v.as_array()
                .is_some_and(|items| items.iter().all(|x| x.as_u64().is_some_and(|n| n <= 100)))
        })
    {
        return Err(invalid("invalid media preview"));
    }
    check_type(
        if protected {
            &block["attachment"]["media_type"]
        } else {
            &block["media_type"]
        },
        prefix,
    )?;
    if let Some(items) = block.get("thumbnails") {
        let previews = items
            .as_array()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid("empty thumbnail collection"))?;
        let mut unique = BTreeSet::new();
        for preview in previews {
            if !unique.insert(serde_json::to_string(preview)?) {
                return Err(invalid("duplicate thumbnail"));
            }
            let mut keys = vec![
                "source_blob_ref",
                "width",
                "height",
                "visibility",
                "derivation_profile",
                "generated_by",
            ];
            if protected {
                keys.push("attachment")
            } else {
                keys.extend(["thumbnail_blob_ref", "media_type"])
            }
            fields(preview, &keys, !protected)?;
            if !safe(&preview["width"])
                || !safe(&preview["height"])
                || !matches!(
                    preview["visibility"].as_str(),
                    Some("public" | "realm_bound" | "actor_private" | "device_bound")
                )
                || !preview["derivation_profile"]
                    .as_str()
                    .is_some_and(|s| PROFILE.is_match(s))
            {
                return Err(invalid("invalid thumbnail binding"));
            }
            if let Some(generator) = preview.get("generated_by") {
                serde_json::from_value::<arkret_wire::DidCoreId>(generator.clone())?;
            }
            check_type(
                if protected {
                    &preview["attachment"]["media_type"]
                } else {
                    &preview["media_type"]
                },
                "image/",
            )?;
        }
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Resources {
    pub references: BTreeSet<String>,
    pub slots: Vec<(String, EncryptedAttachment)>,
    pub unique: BTreeMap<BlobRef, EncryptedAttachment>,
    salts: BTreeMap<String, BlobRef>,
}

fn invalid(reason: &str) -> WireError {
    WireError::Protocol(reason.to_owned())
}

pub(super) fn resources(block: &Value, encrypted: Option<bool>) -> Result<Resources> {
    let mut output = Resources::default();
    output.visit(block, "", encrypted, true)?;
    Ok(output)
}

impl Resources {
    fn descriptor(&mut self, value: &Value, path: String) -> Result<()> {
        let descriptor: EncryptedAttachment = serde_json::from_value(value.clone())?;
        if !safe(&value["size_bytes"])
            || value
                .get("segment_bytes")
                .is_some_and(|n| !n.as_u64().is_some_and(|n| (1024..=8_388_608).contains(&n)))
        {
            return Err(invalid("invalid attachment size or segment bound"));
        }
        let reference = descriptor.blob_ref().clone();
        let salt = value["content_key_salt"]
            .as_str()
            .ok_or_else(|| invalid("missing attachment salt"))?;
        if let Some(previous) = self.salts.insert(salt.to_owned(), reference.clone())
            && previous != reference
        {
            return Err(invalid("different attachment resources reuse a salt"));
        }
        if let Some(previous) = self.unique.insert(reference.clone(), descriptor.clone())
            && previous != descriptor
        {
            return Err(invalid("content has conflicting attachment descriptors"));
        }
        self.references.insert(reference.as_str().to_owned());
        self.slots.push((path, descriptor));
        Ok(())
    }

    fn visit(
        &mut self,
        block: &Value,
        path: &str,
        encrypted: Option<bool>,
        allow_forward: bool,
    ) -> Result<()> {
        let kind = block["kind"]
            .as_str()
            .and_then(ContentBlockKind::parse)
            .ok_or_else(|| invalid("invalid content kind"))?;
        if block.get("blocks").is_some() {
            return Err(invalid("obsolete block child field"));
        }
        if block.get("parts").is_some() && kind != ContentBlockKind::Composite {
            return Err(invalid("parts require composite content"));
        }
        if !block["body"].is_string()
            || (!path.is_empty()
                && matches!(
                    kind,
                    ContentBlockKind::ContactVerification
                        | ContentBlockKind::Poll
                        | ContentBlockKind::PollResponse
                ))
        {
            return Err(invalid("missing body or nested interactive control"));
        }
        super::super::mention::validate_mention_carriers(
            block
                .as_object()
                .ok_or_else(|| invalid("missing content"))?,
        )
        .map_err(|e| invalid(e.message()))?;
        match kind {
            ContentBlockKind::Text if !allow_forward => {
                super::validate_text_content_block(block).map_err(|e| invalid(e.message()))?
            }
            ContentBlockKind::Code if !allow_forward => {
                super::validate_code_content_block(block).map_err(|e| invalid(e.message()))?
            }
            ContentBlockKind::Location if !allow_forward => {
                super::validate_location_content_block(block).map_err(|e| invalid(e.message()))?
            }
            ContentBlockKind::Composite => {
                let parts = block["parts"]
                    .as_array()
                    .filter(|items| !items.is_empty())
                    .ok_or_else(|| invalid("missing parts"))?;
                for (i, part) in parts.iter().enumerate() {
                    self.visit(part, &format!("{path}/parts/{i}"), encrypted, allow_forward)?;
                }
            }
            ContentBlockKind::Forwarded => {
                if !allow_forward {
                    return Err(invalid("nested forwarded content"));
                }
                let entries = forwarded_entries(block)?;
                for (i, entry) in entries.iter().enumerate() {
                    self.visit(
                        &entry["snapshot_content"],
                        &format!("{path}/forwarded/forwarded_messages/{i}/snapshot_content"),
                        encrypted,
                        false,
                    )?;
                }
            }
            ContentBlockKind::Poll => {
                if let Some(question) = block["poll"].get("question") {
                    self.visit(question, &format!("{path}/poll/question"), encrypted, false)?;
                }
                if let Some(answers) = block["poll"]["answers"].as_array() {
                    for (i, answer) in answers.iter().enumerate() {
                        self.visit(
                            &answer["text"],
                            &format!("{path}/poll/answers/{i}/text"),
                            encrypted,
                            false,
                        )?;
                    }
                }
            }
            kind if kind.is_media() || kind == ContentBlockKind::LongText => {
                let protected = block.get("attachment").is_some();
                if encrypted.is_some_and(|expected| expected != protected) {
                    return Err(invalid("media protection differs from its carrier"));
                }
                if kind.is_media() {
                    validate_media(block, &kind, protected)?;
                } else {
                    super::ContentBlock::from_value(block.clone())?.validate_long_text()?;
                }
                let main = if protected {
                    &block["attachment"]
                } else {
                    block
                };
                let source = main["blob_ref"]
                    .as_str()
                    .ok_or_else(|| invalid("missing media source"))?;
                if protected {
                    self.descriptor(main, format!("{path}/attachment"))?;
                } else {
                    BlobRef::new(source.to_owned())?;
                    self.references.insert(source.to_owned());
                }
                if let Some(previews) = block["thumbnails"].as_array() {
                    for (i, preview) in previews.iter().enumerate() {
                        if preview["source_blob_ref"] != source {
                            return Err(invalid("thumbnail refers to another media source"));
                        }
                        if protected {
                            if preview["attachment"]["blob_ref"] == source {
                                return Err(invalid("thumbnail must have independent protection"));
                            }
                            self.descriptor(
                                &preview["attachment"],
                                format!("{path}/thumbnails/{i}/attachment"),
                            )?;
                        } else {
                            let reference = preview["thumbnail_blob_ref"]
                                .as_str()
                                .ok_or_else(|| invalid("missing thumbnail"))?;
                            BlobRef::new(reference.to_owned())?;
                            self.references.insert(reference.to_owned());
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}
