//! Registered encrypted slots in an original Event payload. The forwarding
//! candidate and the validated Event projection share this exact path table.
use arkret_models_crypto::EncryptedEnvelope;
use arkret_wire::patch::{Patch, PatchOp, PatchOpKind, parse_object_path};
use arkret_wire::{EventKind, Result, WireError};
use serde_json::Value;

use crate::objects::productivity::CalendarEventLocation;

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
    let envelope: EncryptedEnvelope = serde_json::from_value(value.clone())?;
    envelope.validate()?;
    out.push(EventContentEnvelope {
        content_path: path,
        envelope,
    });
    Ok(())
}

fn optional(
    value: &Value,
    key: &str,
    path: &str,
    out: &mut Vec<EventContentEnvelope>,
) -> Result<()> {
    if let Some(value) = value.get(key) {
        envelope(value, format!("{path}/{}", escape(key)), out)?;
    }
    Ok(())
}

fn calendar_location(
    value: &Value,
    path: String,
    out: &mut Vec<EventContentEnvelope>,
) -> Result<()> {
    let location: CalendarEventLocation = serde_json::from_value(value.clone())?;
    if let CalendarEventLocation::Encrypted(value) = location {
        envelope(&serde_json::to_value(value)?, path, out)?;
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

/// Extract only registered slots. Callers still validate the typed Event
/// payload and qualify its original producer before authorizing any action.
pub fn registered_content_slots(
    kind: &EventKind,
    payload: &Value,
) -> Result<Vec<EventContentEnvelope>> {
    let mut out = Vec::new();
    match kind {
        EventKind::MessageCreate | EventKind::MessageRevise => {
            optional(payload, "encrypted_content", "/payload", &mut out)?;
            optional(payload, "encrypted_metadata", "/payload", &mut out)?;
        }
        EventKind::PollClose => optional(payload, "encrypted_content", "/payload", &mut out)?,
        EventKind::ReactionAdd | EventKind::ReactionRemove | EventKind::SidecarExchangeControl => {
            optional(payload, "encrypted_payload", "/payload", &mut out)?;
        }
        EventKind::PinAdd => optional(payload, "encrypted_note", "/payload", &mut out)?,
        EventKind::RsvpSet => optional(
            &payload["entry"],
            "encrypted_response",
            "/payload/entry",
            &mut out,
        )?,
        EventKind::MemberIdentityUpdate => optional(
            &payload["identity_payload"],
            "encrypted_payload",
            "/payload/identity_payload",
            &mut out,
        )?,
        EventKind::ProfileCreate => optional(
            &payload["object"],
            "encrypted_private_fields",
            "/payload/object",
            &mut out,
        )?,
        EventKind::SpaceCreate | EventKind::StrandCreate => {
            let object = &payload["object"];
            optional(object, "encrypted_metadata", "/payload/object", &mut out)?;
            if *kind != EventKind::SpaceCreate {
                optional(object, "encrypted_content", "/payload/object", &mut out)?;
            }
            if *kind == EventKind::StrandCreate {
                if let Some(tracks) = object.get("tracks").and_then(Value::as_object) {
                    for (name, track) in tracks {
                        optional(
                            track,
                            "encrypted_content",
                            &format!("/payload/object/tracks/{}", escape(name)),
                            &mut out,
                        )?;
                    }
                }
                strand_metadata(&object["metadata"], "/payload/object/metadata", &mut out)?;
            }
        }
        EventKind::SpaceUpdate
        | EventKind::StrandUpdate
        | EventKind::StrandTracksUpdate
        | EventKind::ProfileUpdate => {
            if let Some(patch) = payload.get("patch") {
                project_patch(kind, patch, &mut out)?;
            }
        }
        _ => {}
    }
    Ok(out)
}

fn project_patch(kind: &EventKind, raw: &Value, out: &mut Vec<EventContentEnvelope>) -> Result<()> {
    let patch: Patch = serde_json::from_value(raw.clone())?;
    patch.validate()?;
    for (path, operation) in patch.iter() {
        let segments = parse_object_path(path)?;
        let fields = segments.iter().map(String::as_str).collect::<Vec<_>>();
        let slot = match fields.as_slice() {
            ["encrypted_private_fields"] => *kind == EventKind::ProfileUpdate,
            _ if *kind == EventKind::ProfileUpdate => false,
            ["encrypted_metadata"] => true,
            ["encrypted_content"] => *kind != EventKind::SpaceUpdate,
            ["tracks", "synthesis", "encrypted_content"] => *kind == EventKind::StrandUpdate,
            _ => false,
        };
        // Patching inside an envelope is never a new complete content intent.
        let partial = (*kind == EventKind::ProfileUpdate
            && matches!(fields.as_slice(), ["encrypted_private_fields", _, ..]))
            || matches!(
                fields.as_slice(),
                ["encrypted_content" | "encrypted_metadata", _, ..]
                    | ["tracks", "synthesis", "encrypted_content", _, ..]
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
        } else if *kind == EventKind::StrandUpdate && operation.op() == PatchOpKind::Set {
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
