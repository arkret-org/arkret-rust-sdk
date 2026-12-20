//! Registered encrypted application carriers at their original JSON pointers.
//!
//! This projection never searches arbitrary plaintext, extension maps or opaque
//! account-data ciphertext for envelope-shaped objects. The Event is typed and
//! validated first; only the registered carrier slots are then inspected.

pub use arkret_models_kernel::content_slots::EventContentEnvelope;
use arkret_models_kernel::content_slots::registered_content_slots as project;
#[cfg(feature = "extension")]
use arkret_wire::patch::parse_object_path;
use arkret_wire::{Event, EventKind, Result, WireError};

pub trait EventContentEnvelopesExt {
    fn event_content_envelopes(&self) -> Result<Vec<EventContentEnvelope>>;
    fn event_content_protections_digest(&self) -> Result<arkret_wire::Hash>;
    fn validate_content_backup_source_binding(
        &self,
        source: &arkret_models_crypto::ContentBackupSourceAttestation,
        actual_producer: &arkret_models_crypto::ContentEndpoint,
        destination: &arkret_wire::DidCoreId,
    ) -> Result<()>;
}

impl EventContentEnvelopesExt for Event {
    fn event_content_protections_digest(&self) -> Result<arkret_wire::Hash> {
        let mut slots = self.event_content_envelopes()?;
        if slots.is_empty() {
            return Err(invalid(
                "backup source requires registered encrypted content",
            ));
        }
        slots.sort_by(|a, b| a.content_path.as_bytes().cmp(b.content_path.as_bytes()));
        let rows: Result<Vec<_>> = slots.into_iter().map(|slot| {
            let context = serde_json::to_value(slot.envelope.encryption_context)?;
            Ok(serde_json::json!({"content_path":slot.content_path,"protection":context["protection"]}))
        }).collect();
        Ok(arkret_wire::Hash::new(arkret_canonical::canonical_sha256(
            &rows?,
        )?)?)
    }

    fn validate_content_backup_source_binding(
        &self,
        source: &arkret_models_crypto::ContentBackupSourceAttestation,
        actual_producer: &arkret_models_crypto::ContentEndpoint,
        destination: &arkret_wire::DidCoreId,
    ) -> Result<()> {
        source.validate_original_binding(
            self,
            actual_producer,
            destination,
            &self.event_content_protections_digest()?,
        )
    }

    fn event_content_envelopes(&self) -> Result<Vec<EventContentEnvelope>> {
        if !matches!(
            self.kind,
            EventKind::MessageCreate
                | EventKind::MessageRevise
                | EventKind::PollClose
                | EventKind::ReactionAdd
                | EventKind::ReactionRemove
                | EventKind::SidecarExchangeControl
                | EventKind::PinAdd
                | EventKind::RsvpSet
                | EventKind::MemberIdentityUpdate
                | EventKind::SpaceCreate
                | EventKind::StrandCreate
                | EventKind::SpaceUpdate
                | EventKind::StrandUpdate
                | EventKind::StrandTracksUpdate
                | EventKind::RelationCreate
                | EventKind::RelationUpdate
                | EventKind::RelationReplace
                | EventKind::RelationTombstone
        ) {
            return Ok(Vec::new());
        }
        let payload = serde_json::to_value(&self.payload)?;
        crate::validate_event_payload(&self.kind, &payload)?;
        project(self)
    }
}

fn invalid(detail: impl Into<String>) -> WireError {
    WireError::Protocol(detail.into())
}

/// Decode only a registered ContentBlock plaintext slot before encryption.
/// Metadata and arbitrary extension-shaped objects are not dependency sources.
#[cfg(feature = "extension")]
pub fn content_block_plaintext(
    kind: &EventKind,
    content_path: &str,
    plaintext: &[u8],
) -> Result<Option<arkret_models_collaboration::events_payloads::ContentBlock>> {
    let whole = match kind {
        EventKind::MessageCreate | EventKind::MessageRevise => {
            matches!(
                content_path,
                "/payload/encrypted_content" | "/payload/content"
            )
        }
        EventKind::StrandCreate => {
            matches!(
                content_path,
                "/payload/object/encrypted_content" | "/payload/object/content"
            )
        }
        _ => false,
    };
    let track = *kind == EventKind::StrandCreate
        && content_path
            .strip_prefix("/payload/object/tracks/")
            .and_then(|value| {
                value
                    .strip_suffix("/encrypted_content")
                    .or_else(|| value.strip_suffix("/content"))
            })
            .is_some_and(|name| !name.is_empty() && unescape_segment(name).is_some());
    let patch = if matches!(
        kind,
        EventKind::StrandUpdate | EventKind::StrandTracksUpdate
    ) {
        if let Some(raw) = content_path.strip_prefix("/payload/patch/") {
            let raw = raw.strip_suffix("/value").unwrap_or(raw);
            if let Some(decoded) = unescape_segment(raw) {
                let fields = parse_object_path(&decoded)?;
                (fields == ["encrypted_content"] || fields == ["content"])
                    || (*kind == EventKind::StrandUpdate
                        && (fields == ["tracks", "synthesis", "encrypted_content"]
                            || fields == ["tracks", "synthesis", "content"]))
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };
    if whole || track || patch {
        let block: arkret_models_collaboration::events_payloads::ContentBlock =
            serde_json::from_slice(plaintext)?;
        let field = content_path.strip_suffix("/value").unwrap_or(content_path);
        block.validate_media_carrier(field.ends_with("encrypted_content"))?;
        Ok(Some(block))
    } else {
        Ok(None)
    }
}

/// Complete cross-Station byte binding before native acceptance. The caller
/// independently qualifies every actual producer and verifies each source's
/// Service history/signature and retained storage. Local root checks are not
/// replaced by this cross-Station operation.
pub fn validate_cross_station_content_backup_sources(
    events: &[&Event],
    sources: Option<&[arkret_models_kernel::content_history::ContentBackupSource]>,
    resolutions: &[arkret_models_identity::AuthenticatedServiceResolution],
    actual_producers: &[arkret_models_crypto::ContentEndpoint],
    destination: &arkret_wire::DidCoreId,
    now: arkret_canonical::Timestamp,
) -> Result<()> {
    if events.is_empty() || events.len() != actual_producers.len() || events.len() > 2 {
        return Err(invalid(
            "backup sources require exact original producer coordinates",
        ));
    }
    let mut required = Vec::new();
    for (event, producer) in events.iter().zip(actual_producers) {
        let slots = event.event_content_envelopes()?;
        if !slots.is_empty() {
            producer.validate()?;
            if &producer.actor_id != event.executed_by.as_ref().unwrap_or(&event.actor_id) {
                return Err(invalid(
                    "cross-Station content producer differs from the original signer",
                ));
            }
            event.scope_ref.require_realm_id()?;
            for slot in &slots {
                let arkret_models_crypto::EncryptedEnvelopeEncryptionContext::EpochContent {
                    protection,
                    ..
                } = &slot.envelope.encryption_context;
                protection.validate_for_producer(producer, &event.scope_ref)?;
            }
            let account = producer.actor_id.as_account_id().ok_or_else(|| {
                invalid("cross-Station backup source requires an Account producer")
            })?;
            if &account.station_id == destination {
                return Err(invalid(
                    "same-Station content requires native local root dependency checks",
                ));
            }
            if matches!(producer.endpoint, arkret_wire::EndpointId::Device { .. }) {
                required.push((*event, producer));
            }
        }
    }
    match (required.is_empty(), sources) {
        (true, None | Some([])) => return Ok(()),
        (false, Some(sources)) if sources.len() == required.len() => {
            for (source, (event, producer)) in sources.iter().zip(required) {
                source.attestation.validate_at(now)?;
                source.validate_submission_binding(
                    event,
                    producer,
                    destination,
                    &event.event_content_protections_digest()?,
                    resolutions,
                )?;
            }
            return Ok(());
        }
        _ => {}
    }
    Err(invalid(
        "missing, extra, duplicate or unordered original backup sources",
    ))
}

#[cfg(feature = "extension")]
fn unescape_segment(raw: &str) -> Option<String> {
    let mut decoded = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        decoded.push(match ch {
            '/' => return None,
            '~' => match chars.next()? {
                '0' => '~',
                '1' => '/',
                _ => return None,
            },
            ch => ch,
        });
    }
    Some(decoded)
}

#[cfg(all(test, feature = "extension"))]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn fixture() -> Value {
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap()
    }

    fn project_fixture(kind: &EventKind, payload: &Value) -> Result<Vec<EventContentEnvelope>> {
        let mut event: Event =
            serde_json::from_value(fixture()["attachment_key_receive"]["original"].clone())?;
        event.kind = kind.clone();
        event.payload = serde_json::from_value(payload.clone())?;
        project(&event)
    }

    fn encrypted() -> Value {
        fixture()["kat"]["envelope"].clone()
    }

    #[test]
    fn registered_slots_include_non_message_carriers_and_original_paths() {
        let mut note = encrypted();
        assert!(project_fixture(&EventKind::PinAdd, &json!({"encrypted_note": note})).is_err());
        note["content_type"] = json!("text/plain");
        for (kind, payload, path) in [
            (
                EventKind::PinAdd,
                json!({"encrypted_note": note}),
                "/payload/encrypted_note",
            ),
            (
                EventKind::RsvpSet,
                json!({"entry":{"encrypted_response": encrypted()}}),
                "/payload/entry/encrypted_response",
            ),
            (
                EventKind::MemberIdentityUpdate,
                json!({"identity_payload":{"encrypted_payload": encrypted()}}),
                "/payload/identity_payload/encrypted_payload",
            ),
            (
                EventKind::SidecarExchangeControl,
                json!({"encrypted_payload":encrypted()}),
                "/payload/encrypted_payload",
            ),
        ] {
            let result = project_fixture(&kind, &payload).unwrap();
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].content_path, path);
        }
    }

    #[test]
    fn private_profile_deletion_uses_the_holder_account_data_register() {
        let deletion = json!({
            "key":arkret_wire::AccountDataKey::PROFILE_PRIVATE_FIELDS,
            "expected_server_revision":"1",
            "tombstone":true,
        });
        crate::validate_event_payload(&EventKind::AccountDataSet, &deletion).unwrap();
        assert!(
            project_fixture(&EventKind::AccountDataSet, &deletion)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn plaintext_and_opaque_maps_are_never_recursively_treated_as_envelopes() {
        for kind in [
            EventKind::MessageCreate,
            EventKind::AccountDataSet,
            EventKind::StrandUpdate,
        ] {
            let payload = json!({"content": encrypted(), "encrypted_payload": encrypted(), "x_test": {"encrypted_content": encrypted()}});
            assert!(project_fixture(&kind, &payload).unwrap().is_empty());
        }
    }

    #[test]
    fn whole_envelope_patch_paths_point_into_signed_ops() {
        let payload = json!({"patch": {
            "encrypted_content": {"$op":"set", "value":encrypted()},
            "tracks.synthesis.encrypted_content": encrypted()
        }});
        let result = project_fixture(&EventKind::StrandUpdate, &payload).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(
            result[0].content_path,
            "/payload/patch/encrypted_content/value"
        );
        assert_eq!(
            result[1].content_path,
            "/payload/patch/tracks.synthesis.encrypted_content"
        );
        for item in result {
            assert_eq!(
                payload
                    .pointer(item.content_path.strip_prefix("/payload").unwrap())
                    .unwrap(),
                &serde_json::to_value(item.envelope).unwrap()
            );
        }
    }

    #[test]
    fn partial_quoted_null_and_non_set_envelopes_fail_closed() {
        for patch in [
            json!({"encrypted_content.ciphertext":"AA"}),
            json!({"`encrypted_content`.ciphertext":"AA"}),
            json!({"encrypted_content":null}),
            json!({"encrypted_content":{"$op":"add","value":encrypted()}}),
            json!({"encrypted_content":{"$op":"unset"}}),
        ] {
            assert!(project_fixture(&EventKind::StrandUpdate, &json!({"patch":patch})).is_err());
        }
        assert!(project_fixture(&EventKind::PinAdd, &json!({"encrypted_note":null})).is_err());
    }

    #[test]
    fn track_and_calendar_nested_carriers_have_exact_escaped_pointers() {
        let payload = json!({"object":{
            "tracks":{"synthesis":{"encrypted_content": encrypted()}},
            "metadata":{"fields":{"calendar":{"location": encrypted()}}}
        }});
        let result = project_fixture(&EventKind::StrandCreate, &payload).unwrap();
        assert_eq!(result.len(), 2);
        for item in result {
            assert_eq!(
                payload
                    .pointer(item.content_path.strip_prefix("/payload").unwrap())
                    .unwrap(),
                &serde_json::to_value(item.envelope).unwrap()
            );
        }
        let payload = json!({"patch":{"`metadata`.fields.calendar.location":{"$op":"set","value":encrypted()}}});
        let item = project_fixture(&EventKind::StrandUpdate, &payload)
            .unwrap()
            .remove(0);
        assert_eq!(
            item.content_path,
            "/payload/patch/`metadata`.fields.calendar.location/value"
        );
    }
    #[test]
    fn plaintext_dependency_source_is_a_registered_content_block_slot() {
        let body = br#"{"kind":"ak.content.text","body":"original"}"#;
        for (kind, path) in [
            (EventKind::MessageCreate, "/payload/encrypted_content"),
            (EventKind::MessageRevise, "/payload/encrypted_content"),
            (EventKind::StrandCreate, "/payload/object/encrypted_content"),
            (
                EventKind::StrandCreate,
                "/payload/object/tracks/synthesis/encrypted_content",
            ),
            (
                EventKind::StrandCreate,
                "/payload/object/tracks/a~1b~0c/encrypted_content",
            ),
            (
                EventKind::StrandUpdate,
                "/payload/patch/encrypted_content/value",
            ),
            (
                EventKind::StrandUpdate,
                "/payload/patch/tracks.synthesis.encrypted_content/value",
            ),
        ] {
            assert_eq!(
                content_block_plaintext(&kind, path, body)
                    .unwrap()
                    .unwrap()
                    .body,
                "original"
            );
            assert!(content_block_plaintext(&kind, path, b"not-json").is_err());
        }
        for (kind, path) in [
            (EventKind::MessageCreate, "/payload/encrypted_metadata"),
            (
                EventKind::SpaceUpdate,
                "/payload/patch/encrypted_content/value",
            ),
            (
                EventKind::StrandUpdate,
                "/payload/patch/encrypted_metadata/value",
            ),
            (
                EventKind::StrandUpdate,
                "/payload/patch/encrypted_content/ciphertext/value",
            ),
            (
                EventKind::MessageCreate,
                "/payload/x_extension/encrypted_content",
            ),
            (
                EventKind::StrandCreate,
                "/payload/object/tracks/a~2b/encrypted_content",
            ),
            (
                EventKind::StrandCreate,
                "/payload/object/tracks/a~/encrypted_content",
            ),
            (
                EventKind::StrandUpdate,
                "/payload/patch/encrypted~2_content/value",
            ),
        ] {
            assert!(
                content_block_plaintext(&kind, path, body)
                    .unwrap()
                    .is_none()
            );
        }
    }
    #[test]
    fn plaintext_pin_note_is_not_an_encrypted_slot() {
        assert!(
            project_fixture(&EventKind::PinAdd, &json!({"note":"A readable note"}))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn instance_override_location_preserves_its_original_index() {
        let metadata = json!({"fields":{"calendar":{"occurrence_overrides":[{"location":{"title":"Plain"}},{"location":encrypted()}]}}});
        let slots = project_fixture(
            &EventKind::StrandCreate,
            &json!({"object":{"metadata":metadata}}),
        )
        .unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(
            slots[0].content_path,
            "/payload/object/metadata/fields/calendar/occurrence_overrides/1/location"
        );
    }
}
