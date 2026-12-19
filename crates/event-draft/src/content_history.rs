//! Registered historical key slots, rooted at the immutable original Event.

use arkret_models_collaboration::events_payloads::ContentBlock;
use arkret_models_crypto::{EncryptedAttachment, HistoryKeySelector};
use arkret_wire::{Event, Result, WireError};

use crate::{EventContentEnvelope, EventContentEnvelopesExt, content_block_plaintext};

fn attachment_suffix(remaining: &[String]) -> Result<()> {
    fn descend(tokens: &[String], allow_forward: bool, root: bool) -> Result<()> {
        match tokens {
            [field, position, rest @ ..] if field == "parts" => {
                index(position)?;
                descend(rest, allow_forward, false)
            }
            [field, entries, position, snapshot, rest @ ..]
                if allow_forward
                    && field == "forwarded"
                    && entries == "forwarded_messages"
                    && snapshot == "snapshot_content" =>
            {
                if index(position)? >= 100 {
                    return Err(invalid("invalid forwarded entry index"));
                }
                descend(rest, false, false)
            }
            [poll, question, rest @ ..] if root && poll == "poll" && question == "question" => {
                descend(rest, false, false)
            }
            [poll, answers, position, text, rest @ ..]
                if root && poll == "poll" && answers == "answers" && text == "text" =>
            {
                index(position)?;
                descend(rest, false, false)
            }
            [field] if field == "attachment" => Ok(()),
            [field, position, attachment]
                if field == "thumbnails" && attachment == "attachment" =>
            {
                index(position)?;
                Ok(())
            }
            _ => Err(invalid(
                "history pointer does not select a registered complete attachment",
            )),
        }
    }
    descend(remaining, true, true)
}

/// Public structural admission only. Descendants of ciphertext still require
/// independent parent authentication and exact descriptor validation at both
/// key-producing and receiving endpoints.
pub fn history_content_key_width(original: &Event, content_path: &str) -> Result<usize> {
    HistoryKeySelector::ContentKey {
        source_event_ref: original.event_id.clone(),
        content_path: content_path.into(),
    }
    .validate()?;
    let target = tokens(content_path)?;
    for slot in original.event_content_envelopes()? {
        if slot.content_path == content_path {
            return Ok(16);
        }
        if content_path.starts_with(&(slot.content_path.clone() + "/")) {
            if slot.envelope.content_type
                != <ContentBlock as arkret_models_crypto::MlsPayloadType>::MLS_CONTENT_TYPE
            {
                return Err(invalid(
                    "history parent content type is not registered ContentBlock",
                ));
            }
            attachment_suffix(&target[tokens(&slot.content_path)?.len()..])?;
            return Ok(32);
        }
    }
    match select_history_content(original, content_path, |_| {
        Err(invalid("history parent key is absent"))
    })? {
        HistoryContentSelection::Envelope(_) => Ok(16),
        HistoryContentSelection::Attachment { .. } => Ok(32),
    }
}

/// A local selection, not a replacement for the original or its authority.
#[derive(Clone, Debug, PartialEq)]
pub enum HistoryContentSelection {
    Envelope(EventContentEnvelope),
    Attachment {
        content_path: String,
        descriptor: EncryptedAttachment,
        parent: Option<Box<EventContentEnvelope>>,
    },
}

fn invalid(message: impl Into<String>) -> WireError {
    WireError::Protocol(message.into())
}

fn tokens(path: &str) -> Result<Vec<String>> {
    let raw = path
        .strip_prefix('/')
        .ok_or_else(|| invalid("history selection requires a JSON pointer"))?;
    raw.split('/')
        .map(|segment| {
            let mut output = String::new();
            let mut chars = segment.chars();
            while let Some(value) = chars.next() {
                output.push(match value {
                    '~' => match chars.next() {
                        Some('0') => '~',
                        Some('1') => '/',
                        _ => return Err(invalid("history pointer escape is invalid")),
                    },
                    other => other,
                });
            }
            Ok(output)
        })
        .collect()
}

fn index(value: &str) -> Result<usize> {
    let index: usize = value
        .parse()
        .map_err(|_| invalid("history array index is invalid"))?;
    if value != index.to_string() {
        return Err(invalid("history array index is not canonical"));
    }
    Ok(index)
}

fn attachment_in_block(block: &ContentBlock, remaining: &[String]) -> Result<EncryptedAttachment> {
    attachment_suffix(remaining)?;
    let expected = format!("/{}", remaining.join("/"));
    block
        .attachment_slots()?
        .into_iter()
        .find(|(path, _)| *path == expected)
        .map(|(_, descriptor)| descriptor)
        .ok_or_else(|| invalid("history attachment slot is absent"))
}

fn original_plain_block(
    original: &Event,
    path: &str,
    value: &serde_json::Value,
) -> Result<Option<ContentBlock>> {
    let segments = tokens(path)?;
    if let [payload, patch, field] = segments.as_slice()
        && payload == "payload"
        && patch == "patch"
        && let Some(raw) = original.payload.get("patch")
    {
        let operations: arkret_wire::patch::Patch = serde_json::from_value(raw.clone())?;
        if operations.iter().any(|(name, operation)| {
            name == field && matches!(operation, arkret_wire::patch::PatchOp::Explicit { .. })
        }) {
            return Ok(None);
        }
    }
    content_block_plaintext(
        &original.kind,
        path,
        &arkret_canonical::canonical_json_bytes(value)?,
    )
}

/// Resolve a selector against an already authenticated immutable original.
/// `open_parent` must independently authenticate Context, commitment and AEAD
/// with a separately authorized parent key. A child selector grants no parent.
pub fn select_history_content(
    original: &Event,
    content_path: &str,
    mut open_parent: impl FnMut(&EventContentEnvelope) -> Result<Vec<u8>>,
) -> Result<HistoryContentSelection> {
    HistoryKeySelector::ContentKey {
        source_event_ref: original.event_id.clone(),
        content_path: content_path.to_owned(),
    }
    .validate()?;
    let target = tokens(content_path)?;
    for slot in original.event_content_envelopes()? {
        if content_path == slot.content_path {
            return Ok(HistoryContentSelection::Envelope(slot));
        }
        if content_path.starts_with(&(slot.content_path.clone() + "/")) {
            if slot.envelope.content_type
                != <ContentBlock as arkret_models_crypto::MlsPayloadType>::MLS_CONTENT_TYPE
            {
                return Err(invalid(
                    "history parent content type is not registered ContentBlock",
                ));
            }
            attachment_suffix(&target[tokens(&slot.content_path)?.len()..])?;
            let plaintext = open_parent(&slot)?;
            let value =
                arkret_canonical::canonical::parse_json_rejecting_duplicate_keys(&plaintext)?;
            let canonical = arkret_canonical::canonical_json_bytes(&value)?;
            let block = content_block_plaintext(&original.kind, &slot.content_path, &canonical)?
                .ok_or_else(|| invalid("history parent is not a registered ContentBlock"))?;
            let parent_tokens = tokens(&slot.content_path)?;
            let descriptor = attachment_in_block(&block, &target[parent_tokens.len()..])?;
            return Ok(HistoryContentSelection::Attachment {
                content_path: content_path.to_owned(),
                descriptor,
                parent: Some(Box::new(slot)),
            });
        }
    }
    // A plaintext ContentBlock is authenticated by the original Event itself.
    // Only registered carrier paths are considered, never extension-shaped JSON.
    let raw = serde_json::to_value(original)?;
    let mut prefix = String::new();
    for (offset, token) in target.iter().enumerate() {
        prefix.push('/');
        prefix.push_str(&token.replace('~', "~0").replace('/', "~1"));
        let Some(value) = raw.pointer(&prefix) else {
            break;
        };
        if let Some(block) = original_plain_block(original, &prefix, value)? {
            let descriptor = attachment_in_block(&block, &target[offset + 1..])?;
            return Ok(HistoryContentSelection::Attachment {
                content_path: content_path.to_owned(),
                descriptor,
                parent: None,
            });
        }
    }
    Err(invalid("history source has no registered selected content"))
}

/// Enumerate descriptor positions without changing the authenticated view.
pub fn history_attachment_slots(
    block: &ContentBlock,
    content_path: &str,
) -> Result<Vec<(String, EncryptedAttachment)>> {
    Ok(block
        .attachment_slots()?
        .into_iter()
        .map(|(path, descriptor)| (format!("{content_path}{path}"), descriptor))
        .collect())
}

/// Original plaintext ContentBlocks at registered Event carrier paths only.
pub fn event_plain_content_blocks(original: &Event) -> Result<Vec<(String, ContentBlock)>> {
    let encrypted = original.event_content_envelopes()?;
    let raw = serde_json::to_value(original)?;
    let mut pending = vec![(String::new(), &raw)];
    let mut output = Vec::new();
    while let Some((path, value)) = pending.pop() {
        if encrypted.iter().any(|slot| slot.content_path == path) {
            continue;
        }
        if path.starts_with("/payload")
            && let Some(block) = original_plain_block(original, &path, value)?
        {
            output.push((path, block));
            continue;
        }
        match value {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    pending.push((
                        format!("{path}/{}", key.replace('~', "~0").replace('/', "~1")),
                        value,
                    ));
                }
            }
            serde_json::Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    pending.push((format!("{path}/{index}"), value));
                }
            }
            _ => {}
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests;
