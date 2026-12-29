//! Registered encrypted slots in an original Event payload. The forwarding
//! candidate and the validated Event projection share this exact path table.
use arkret_models_crypto::EncryptedEnvelope;
use arkret_wire::patch::{Patch, PatchOp, PatchOpKind, parse_object_path};
use arkret_wire::{Event, EventKind, Result, WireError};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CalendarLocationShape {
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    title: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    address: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    geo_uri: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    uri: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CalendarLocationProbe {
    Plaintext(CalendarLocationShape),
    Encrypted(Box<EncryptedEnvelope>),
}

/// SDK-local projection; `content_path` addresses the original signed Event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventContentEnvelope {
    pub content_path: String,
    pub envelope: EncryptedEnvelope,
}

fn invalid(detail: impl Into<String>) -> WireError {
    WireError::Protocol(detail.into())
}

fn escape(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn envelope(value: &Value, path: String, out: &mut Vec<EventContentEnvelope>) -> Result<()> {
    let envelope: EncryptedEnvelope = EncryptedEnvelope::deserialize(value)?;
    envelope.validate()?;
    out.push(EventContentEnvelope {
        content_path: path,
        envelope,
    });
    Ok(())
}

fn read_slot(value: Option<&Value>) -> Result<Option<Box<EncryptedEnvelope>>> {
    value
        .map(|raw| {
            let slot: EncryptedEnvelope = EncryptedEnvelope::deserialize(raw)?;
            slot.validate()?;
            Ok(Box::new(slot))
        })
        .transpose()
}

fn calendar_location(
    value: &Value,
    path: String,
    out: &mut Vec<EventContentEnvelope>,
) -> Result<()> {
    let location = CalendarLocationProbe::deserialize(value)?;
    match location {
        CalendarLocationProbe::Plaintext(shape) => {
            if shape.title.is_none()
                && shape.address.is_none()
                && shape.geo_uri.is_none()
                && shape.uri.is_none()
            {
                return Err(invalid("calendar location must contain at least one field"));
            }
        }
        CalendarLocationProbe::Encrypted(value) => {
            value.validate()?;
            out.push(EventContentEnvelope {
                content_path: path,
                envelope: *value,
            });
        }
    }
    Ok(())
}

fn strand_metadata(value: &Value, path: &str, out: &mut Vec<EventContentEnvelope>) -> Result<()> {
    if let Some(location) = value.pointer("/fields/calendar/location") {
        calendar_location(location, format!("{path}/fields/calendar/location"), out)?;
    }
    if let Some(overrides) = value
        .pointer("/fields/calendar/occurrence_overrides")
        .and_then(Value::as_array)
    {
        for (index, occurrence) in overrides.iter().enumerate() {
            if let Some(location) = occurrence.get("location") {
                calendar_location(
                    location,
                    format!("{path}/fields/calendar/occurrence_overrides/{index}/location"),
                    out,
                )?;
            }
        }
    }
    Ok(())
}

// This is the closed projection needed by the kernel before the full EventSpec
// layer can validate application payloads. A patch owns its target variant;
// neither arbitrary JSON nor a separately supplied kind crosses this boundary.
type Slot = Option<Box<EncryptedEnvelope>>;

enum RegisteredContent {
    Message {
        content: Slot,
        metadata: Slot,
    },
    Poll(Slot),
    Payload(Slot),
    Pin(Slot),
    Rsvp(Slot),
    MemberIdentity(Slot),
    Space {
        metadata: Slot,
    },
    Relation {
        fields: Slot,
        reason: Slot,
    },
    Strand {
        metadata: Slot,
        content: Slot,
        nested: Vec<EventContentEnvelope>,
    },
    Update(RegisteredPatch),
    None,
}

enum RegisteredPatch {
    Space(Patch),
    Strand(Patch),
    Tracks(Patch),
    Relation(Patch),
}

fn strand_slots(object: &Value) -> Result<RegisteredContent> {
    let mut nested = Vec::new();
    if let Some(tracks) = object.get("tracks").and_then(Value::as_object) {
        for (name, track) in tracks {
            if let Some(value) = track.get("encrypted_content") {
                envelope(
                    value,
                    format!("/payload/object/tracks/{}/encrypted_content", escape(name)),
                    &mut nested,
                )?;
            }
        }
    }
    strand_metadata(&object["metadata"], "/payload/object/metadata", &mut nested)?;
    Ok(RegisteredContent::Strand {
        metadata: read_slot(object.get("encrypted_metadata"))?,
        content: read_slot(object.get("encrypted_content"))?,
        nested,
    })
}

impl TryFrom<&Event> for RegisteredContent {
    type Error = WireError;

    fn try_from(event: &Event) -> Result<Self> {
        let body = &event.payload;
        let patch = |target: fn(Patch) -> RegisteredPatch| -> Result<Self> {
            let Some(raw) = body.get("patch") else {
                return Ok(Self::None);
            };
            let patch = Patch::deserialize(raw)?;
            patch.validate()?;
            Ok(Self::Update(target(patch)))
        };
        Ok(match event.kind {
            EventKind::MessageCreate | EventKind::MessageRevise => Self::Message {
                content: read_slot(body.get("encrypted_content"))?,
                metadata: read_slot(body.get("encrypted_metadata"))?,
            },
            EventKind::PollClose => Self::Poll(read_slot(body.get("encrypted_content"))?),
            EventKind::ReactionAdd
            | EventKind::ReactionRemove
            | EventKind::SidecarExchangeControl => {
                Self::Payload(read_slot(body.get("encrypted_payload"))?)
            }
            EventKind::PinAdd => {
                let note = read_slot(body.get("encrypted_note"))?;
                if let Some(value) = &note {
                    value.validate_pin_note()?;
                }
                Self::Pin(note)
            }
            EventKind::RsvpSet => Self::Rsvp(read_slot(
                body.get("entry").and_then(|v| v.get("encrypted_response")),
            )?),
            EventKind::MemberIdentityUpdate => Self::MemberIdentity(read_slot(
                body.get("identity_payload")
                    .and_then(|v| v.get("encrypted_payload")),
            )?),
            EventKind::SpaceCreate => Self::Space {
                metadata: read_slot(body.get("object").and_then(|v| v.get("encrypted_metadata")))?,
            },
            EventKind::RelationCreate => Self::Relation {
                fields: read_slot(body.get("relation").and_then(|v| v.get("encrypted_fields")))?,
                reason: Option::None,
            },
            EventKind::RelationReplace => Self::Relation {
                fields: read_slot(body.get("relation").and_then(|v| v.get("encrypted_fields")))?,
                reason: read_slot(body.get("encrypted_reason"))?,
            },
            EventKind::RelationTombstone => Self::Relation {
                fields: Option::None,
                reason: read_slot(body.get("encrypted_reason"))?,
            },
            EventKind::StrandCreate => strand_slots(body.get("object").unwrap_or(&Value::Null))?,
            EventKind::SpaceUpdate => patch(RegisteredPatch::Space)?,
            EventKind::StrandUpdate => patch(RegisteredPatch::Strand)?,
            EventKind::StrandTracksUpdate => patch(RegisteredPatch::Tracks)?,
            EventKind::RelationUpdate => patch(RegisteredPatch::Relation)?,
            _ => Self::None,
        })
    }
}

/// Extract only registered slots of the original signed Event. Callers still
/// validate its full typed payload and producer before authorizing any action.
pub fn registered_content_slots(event: &Event) -> Result<Vec<EventContentEnvelope>> {
    use RegisteredContent::*;
    let slots = RegisteredContent::try_from(event)?;
    let mut out = Vec::new();
    let mut push = |path: &str, value: Slot| {
        if let Some(value) = value {
            out.push(EventContentEnvelope {
                content_path: path.into(),
                envelope: *value,
            });
        }
    };
    match slots {
        Message { content, metadata } => {
            push("/payload/encrypted_content", content);
            push("/payload/encrypted_metadata", metadata);
        }
        Poll(slot) => push("/payload/encrypted_content", slot),
        Payload(slot) => push("/payload/encrypted_payload", slot),
        Pin(slot) => push("/payload/encrypted_note", slot),
        Rsvp(slot) => push("/payload/entry/encrypted_response", slot),
        MemberIdentity(slot) => push("/payload/identity_payload/encrypted_payload", slot),
        Space { metadata } => push("/payload/object/encrypted_metadata", metadata),
        Relation { fields, reason } => {
            push("/payload/relation/encrypted_fields", fields);
            push("/payload/encrypted_reason", reason);
        }
        Strand {
            metadata,
            content,
            nested,
        } => {
            push("/payload/object/encrypted_metadata", metadata);
            push("/payload/object/encrypted_content", content);
            out.extend(nested);
        }
        Update(update) => project_patch(&update, &mut out)?,
        None => {}
    }
    Ok(out)
}

fn project_patch(update: &RegisteredPatch, out: &mut Vec<EventContentEnvelope>) -> Result<()> {
    use RegisteredPatch::*;
    let patch = match update {
        Space(patch) | Strand(patch) | Tracks(patch) | Relation(patch) => patch,
    };
    for (path, operation) in patch.iter() {
        let segments = parse_object_path(path)?;
        let fields = segments.iter().map(String::as_str).collect::<Vec<_>>();
        let slot = match fields.as_slice() {
            ["encrypted_metadata"] => !matches!(update, Relation(_)),
            ["encrypted_content"] => !matches!(update, Space(_) | Relation(_)),
            ["tracks", "synthesis", "encrypted_content"] => matches!(update, Strand(_)),
            ["encrypted_fields"] => matches!(update, Relation(_)),
            _ => false,
        };
        // Patching inside an envelope is never a new complete content intent.
        let partial = matches!(
            fields.as_slice(),
            [
                "encrypted_content" | "encrypted_metadata" | "encrypted_fields",
                _,
                ..
            ] | ["tracks", "synthesis", "encrypted_content", _, ..]
        );
        if partial {
            return Err(invalid(
                "encrypted carrier requires a whole-envelope replacement",
            ));
        }
        let base = format!(
            "/payload/patch/{}{}",
            escape(path),
            if matches!(operation, PatchOp::Explicit { .. }) {
                "/value"
            } else {
                ""
            }
        );
        if slot {
            if operation.op() != PatchOpKind::Set {
                return Err(invalid("encrypted carrier requires a whole-envelope set"));
            }
            envelope(
                operation
                    .value()
                    .ok_or_else(|| invalid("encrypted carrier has no value"))?,
                base,
                out,
            )?;
        } else if matches!(update, Strand(_)) && operation.op() == PatchOpKind::Set {
            let value = operation
                .value()
                .ok_or_else(|| invalid("patch has no set value"))?;
            match fields.as_slice() {
                ["metadata"] => strand_metadata(value, &base, out)?,
                ["metadata", "fields"] => {
                    if let Some(location) = value.pointer("/calendar/location") {
                        calendar_location(location, format!("{base}/calendar/location"), out)?;
                    }
                }
                ["metadata", "fields", "calendar"] => {
                    if let Some(location) = value.get("location") {
                        calendar_location(location, format!("{base}/location"), out)?;
                    }
                }
                ["metadata", "fields", "calendar", "location"] => {
                    calendar_location(value, base, out)?
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn original() -> Event {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
                .unwrap();
        serde_json::from_value(fixture["attachment_key_receive"]["original"].clone()).unwrap()
    }

    #[test]
    fn content_slots_follow_only_the_original_event_carrier() {
        let mut event = original();
        let encrypted = event.payload["encrypted_content"].clone();
        event
            .payload
            .insert("metadata".into(), json!({"encrypted_content": encrypted}));
        let slots = registered_content_slots(&event).unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].content_path, "/payload/encrypted_content");
        assert_eq!(serde_json::to_value(&slots[0].envelope).unwrap(), encrypted);
        event.kind = EventKind::PinAdd;
        assert!(registered_content_slots(&event).unwrap().is_empty());
        event.payload.insert("encrypted_note".into(), Value::Null);
        assert!(registered_content_slots(&event).is_err());
    }

    #[test]
    fn content_slots_preserve_paths_and_reject_partial_replacement() {
        let mut event = original();
        let encrypted = event.payload["encrypted_content"].clone();
        event.kind = EventKind::StrandCreate;
        event.payload.clear();
        event.payload.insert(
            "object".into(),
            json!({
                "tracks": {"a/b~c": {"encrypted_content": encrypted}},
                "metadata": {"fields": {"calendar": {"location": {"title": "Room"},
                    "occurrence_overrides": [{"location": encrypted}]}}}
            }),
        );
        let slots = registered_content_slots(&event).unwrap();
        assert_eq!(slots.len(), 2);
        assert_eq!(
            slots[0].content_path,
            "/payload/object/tracks/a~1b~0c/encrypted_content"
        );
        assert_eq!(
            slots[1].content_path,
            "/payload/object/metadata/fields/calendar/occurrence_overrides/0/location"
        );
        event.kind = EventKind::StrandUpdate;
        event.payload.clear();
        event.payload.insert(
            "patch".into(),
            json!({"encrypted_content": {"$op":"set", "value": encrypted}}),
        );
        let slots = registered_content_slots(&event).unwrap();
        assert_eq!(
            slots[0].content_path,
            "/payload/patch/encrypted_content/value"
        );
        event.payload.insert(
            "patch".into(),
            json!({"encrypted_content.ciphertext":"partial"}),
        );
        assert!(registered_content_slots(&event).is_err());
    }
}
