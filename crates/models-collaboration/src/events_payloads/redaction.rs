//! Per-message redaction tombstone wire shape.
//!
//! The `arkret` umbrella re-exports these owner-defined helpers at its root.
//!
//! Spec `models/strand-and-message.md §9` (Message lifecycle): a redacted
//! `ak.message.create` keeps its slot and audit metadata (`event_id`,
//! `created_at`, `sender`, `kind`) while its `content` is cleared and replaced
//! with a redaction tombstone. The message-level `state` flips to `redacted`
//! and `redaction_ref` points at the triggering `ak.message.redact` event.
//!
//! The server message stream (sync timeline / backfill projection) surfaces the
//! tombstone instead of either dropping the row or leaking the original body, so
//! a reader that reloads after a redaction renders a tombstone marker rather
//! than the plaintext.

use arkret_canonical::Timestamp;
use arkret_models_kernel::exact_current_state::CanonicalEventDot;
use arkret_wire::{MessageId, ObjectRef, Result, WireError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::message::{ContentBlock, MessageRedactPayload};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CrossObjectRedactionPayloadWire {
    target_ref: ObjectRef,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    preserve: Option<Vec<String>>,
}

impl CrossObjectRedactionPayload {
    /// Reject a Message target: it belongs to `ak.message.redact`.
    pub fn validate(&self) -> Result<()> {
        if MessageId::new(self.target_ref.as_str()).is_ok() {
            return Err(WireError::Protocol(
                "cross_object_redaction_payload target_ref MUST NOT name a Message".to_owned(),
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for CrossObjectRedactionPayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = CrossObjectRedactionPayloadWire::deserialize(deserializer)?;
        let payload = Self {
            target_ref: wire.target_ref,
            reason: wire.reason,
            preserve: wire.preserve,
        };
        payload.validate().map_err(serde::de::Error::custom)?;
        Ok(payload)
    }
}

/// The complete redact payload one `object_redaction` assertion carries
/// (`current-state.schema.json#/$defs/object_redaction_entry`): the
/// Message redact payload for an `ak:message:` subject, the cross-object
/// payload for every other subject.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ObjectRedactionAssertionValue {
    Message(MessageRedactPayload),
    CrossObject(CrossObjectRedactionPayload),
}

impl ObjectRedactionAssertionValue {
    fn paths(&self) -> Result<&[String]> {
        let (paths, reason) = match self {
            Self::Message(p) => (p.preserve.as_deref(), p.reason.as_deref()),
            Self::CrossObject(p) => (p.preserve.as_deref(), p.reason.as_deref()),
        };
        let paths = paths.unwrap_or_default();
        if paths.len() > 64
            || paths.windows(2).any(|p| p[0] >= p[1])
            || paths
                .iter()
                .any(|p| p.is_empty() || p.chars().count() > 128)
            || reason.is_some_and(|r| r.chars().count() > 1024)
        {
            return Err(WireError::Protocol(
                "invalid redaction paths or reason".into(),
            ));
        }
        Ok(paths)
    }

    /// The verbatim target spelling this assertion redacts.
    pub fn target_ref(&self) -> &str {
        match self {
            Self::Message(payload) => payload.message_id.as_str(),
            Self::CrossObject(payload) => payload.target_ref.as_str(),
        }
    }
}

impl ObjectRedactionCurrentValue {
    pub fn tighten(&mut self, entry: ObjectRedactionEntry) -> Result<()> {
        let next = entry.value.paths()?;
        let mut prior = self.assertions.iter();
        if let Some(first) = prior.next() {
            let mut effective = first.value.paths()?.to_vec();
            for row in prior {
                let paths = row.value.paths()?;
                effective.retain(|p| paths.binary_search(p).is_ok());
            }
            if effective.iter().all(|p| next.binary_search(p).is_ok()) {
                return Err(WireError::Protocol(
                    "redaction does not narrow the effective preserve set".into(),
                ));
            }
        }
        let index = self
            .assertions
            .binary_search_by(|r| r.tag_id.cmp(&entry.tag_id))
            .err()
            .ok_or_else(|| WireError::Protocol("duplicate redaction dot".into()))?;
        self.assertions.insert(index, entry);
        Ok(())
    }

    /// Every assertion redacts exactly `target_ref`, the set is non-empty and
    /// its dots are strictly ascending in canonical string order.
    pub fn validate_for_subject(&self, target_ref: &str) -> Result<()> {
        for row in &self.assertions {
            row.value.paths()?;
        }
        if self.assertions.is_empty() {
            return Err(WireError::Protocol(
                "object_redaction value has no assertion".to_owned(),
            ));
        }
        if self
            .assertions
            .iter()
            .any(|entry| entry.value.target_ref() != target_ref)
        {
            return Err(WireError::Protocol(
                "object_redaction assertion redacts another subject".to_owned(),
            ));
        }
        if self
            .assertions
            .windows(2)
            .any(|pair| pair[0].tag_id >= pair[1].tag_id)
        {
            return Err(WireError::Protocol(
                "object_redaction dots are not a canonically sorted set".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Placeholder body for a redacted message tombstone. Mirrors the
/// erasure / retention placeholder style so renderers can fall back to a
/// human label when they do not special-case the structured marker.
pub const REDACTED_MESSAGE_PLACEHOLDER: &str = "[redacted]";

/// Wire field set on a redacted message tombstone marking the row redacted.
/// Aligns with the Message `state` enum (`active` / `redacted`).
pub const REDACTED_MESSAGE_STATE: &str = "redacted";

/// Replace a message-create timeline value with its redaction tombstone form.
///
/// Preserves audit metadata (`event_id`, `message_id`, `kind`, `created_at`,
/// `sender`, routing ids) and removes every plaintext / derived surface so the
/// original body cannot be recovered from the stream. Adds the structured
/// markers a client folds onto an existing message: `redacted: true`,
/// `state: "redacted"`, `redacted_at`, and (when known) `redaction_ref`.
pub fn redaction_tombstone_message_value(
    event: &mut Value,
    redacted_at: Timestamp,
    redaction_ref: Option<&str>,
) {
    let Some(object) = event.as_object_mut() else {
        return;
    };
    strip_redaction_derived_fields(object);
    object.insert("redacted".to_owned(), json!(true));
    object.insert("state".to_owned(), json!(REDACTED_MESSAGE_STATE));
    object.insert(
        "redacted_at".to_owned(),
        json!(arkret_canonical::format_timestamp_canonical(redacted_at)),
    );
    if let Some(redaction_ref) = redaction_ref
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        object.insert(
            "redaction_event_id".to_owned(),
            Value::String(redaction_ref.to_owned()),
        );
    }
    object.insert(
        "content".to_owned(),
        serde_json::to_value(ContentBlock::text(REDACTED_MESSAGE_PLACEHOLDER))
            .expect("typed content block serialization is infallible"),
    );
    object.insert("encrypted".to_owned(), json!(false));
    object.insert("decryption_state".to_owned(), json!("plaintext"));
}

/// Derived / plaintext-bearing fields that MUST NOT survive a message
/// redaction tombstone. Reaction / reply / mention surfaces are dropped so the
/// default view stops exposing them once the target is redacted.
const REDACTION_DERIVED_FIELD_KEYS: &[&str] = &[
    "attachments",
    "blob_refs",
    "encrypted_content",
    "media",
    "mentions",
    "poll",
    "preview",
    "push_snippet",
    "reaction_summary",
    "reactions",
    "relations",
    "reply_to_id",
    "search_terms",
    "search_tokens",
    "snippet",
    "thumbnails",
];

fn strip_redaction_derived_fields(object: &mut Map<String, Value>) {
    for key in REDACTION_DERIVED_FIELD_KEYS {
        object.remove(*key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message_id(seed: &[u8]) -> MessageId {
        MessageId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            arkret_canonical::sha256_bytes(seed),
        ))
    }

    fn dot(seed: &[u8]) -> String {
        let event_id = arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            arkret_canonical::sha256_bytes(seed),
        );
        format!("{event_id}:0")
    }

    #[test]
    fn preserve_intersection_can_shrink_all_the_way_to_empty() {
        let target = message_id(b"subject");
        let mut value = ObjectRedactionCurrentValue { assertions: vec![] };
        let entry = |count: u8| {
            serde_json::from_value(json!({"tag_id":dot(&[count]),"value":{"message_id":target,
            "preserve":(0..count).map(|n|format!("field_{n:02}")).collect::<Vec<_>>()}}))
            .unwrap()
        };
        for n in (0..=64).rev() {
            value.tighten(entry(n)).unwrap();
        }
        assert_eq!(value.assertions.len(), 65);
        assert!(value.tighten(entry(65)).is_err());
        let mut duplicate = entry(0);
        duplicate.tag_id = serde_json::from_value(json!(dot(b"duplicate"))).unwrap();
        assert!(value.tighten(duplicate).is_err());
    }

    #[test]
    fn object_redaction_value_is_a_closed_sorted_set_of_one_subject() {
        let target = message_id(b"redacted message");
        let mut tags = [dot(b"first redact"), dot(b"second redact")];
        tags.sort();
        let wire = json!({"assertions": [
            {"tag_id": tags[0], "value": {"message_id": target, "reason": "spam"}},
            {"tag_id": tags[1], "value": {"message_id": target}},
        ]});
        let value: ObjectRedactionCurrentValue = serde_json::from_value(wire.clone()).unwrap();
        value.validate_for_subject(target.as_str()).unwrap();
        assert!(matches!(
            value.assertions[0].value,
            ObjectRedactionAssertionValue::Message(_)
        ));
        assert_eq!(serde_json::to_value(&value).unwrap(), wire);
        assert!(
            value
                .validate_for_subject(message_id(b"another message").as_str())
                .is_err()
        );

        let mut unsorted = value;
        unsorted.assertions.reverse();
        assert!(unsorted.validate_for_subject(target.as_str()).is_err());
        assert!(
            ObjectRedactionCurrentValue { assertions: vec![] }
                .validate_for_subject(target.as_str())
                .is_err()
        );

        let event_target = dot(b"event target");
        let event_target = event_target.trim_end_matches(":0");
        let cross: ObjectRedactionCurrentValue = serde_json::from_value(json!({"assertions": [
            {"tag_id": tags[0], "value": {"target_ref": event_target, "preserve": ["kind"]}},
        ]}))
        .unwrap();
        cross.validate_for_subject(event_target).unwrap();
        for invalid in [
            json!({"assertions": [{"tag_id": tags[0], "value": {"target_ref": target}}]}),
            json!({"assertions": [{"tag_id": tags[0].trim_end_matches(":0"), "value": {"message_id": target}}]}),
            json!({"assertions": [{"tag_id": tags[0], "value": {"message_id": target}, "extra": 1}]}),
            json!({"assertions": [], "subject": target}),
        ] {
            assert!(
                serde_json::from_value::<ObjectRedactionCurrentValue>(invalid.clone()).is_err(),
                "{invalid}"
            );
        }
    }
}

include!("generated/redaction_contracts.rs");
