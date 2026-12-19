//! Selection tests only; the caller's native original/Commit authority is separate.
use super::*;

fn fixture() -> (Event, serde_json::Value) {
    let f = arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
        .unwrap();
    let receive = &f["attachment_key_receive"];
    let mut original = receive["original"].clone();
    let event_id: arkret_wire::EventId =
        serde_json::from_value(original["event_id"].clone()).unwrap();
    original["payload"]["strand_id"] =
        serde_json::to_value(arkret_wire::StrandId::from_event_id(&event_id)).unwrap();
    original["payload"]["track_name"] = serde_json::json!("discussion");
    let parent_plaintext = receive["parent_plaintext"].clone();
    (serde_json::from_value(original).unwrap(), parent_plaintext)
}

#[test]
fn whole_envelope_requires_no_parent_key_but_attachment_does() {
    let (event, plaintext) = fixture();
    let path = "/payload/encrypted_content";
    assert_eq!(history_content_key_width(&event, path).unwrap(), 16);
    assert!(matches!(
        select_history_content(&event, path, |_| panic!(
            "a whole envelope must not be opened to select it"
        ))
        .unwrap(),
        HistoryContentSelection::Envelope(_)
    ));
    let child = format!("{path}/parts/0/attachment");
    assert_eq!(history_content_key_width(&event, &child).unwrap(), 32);
    assert!(
        select_history_content(&event, &child, |_| Err(invalid(
            "independent parent key absent"
        )))
        .is_err()
    );
    let selected = select_history_content(&event, &child, |_| {
        Ok(arkret_canonical::canonical_json_bytes(&plaintext)?)
    })
    .unwrap();
    let HistoryContentSelection::Attachment {
        descriptor, parent, ..
    } = selected
    else {
        panic!("expected exact attachment")
    };
    assert!(parent.is_some());
    assert_eq!(
        serde_json::to_value(descriptor).unwrap(),
        plaintext["parts"][0]["attachment"]
    );
}

#[test]
fn containers_extension_fields_noncanonical_indices_and_missing_slots_fail_closed() {
    let (event, plaintext) = fixture();
    for suffix in [
        "",
        "/attachments",
        "/attachments/0",
        "/parts/00/attachment",
        "/parts/0/attachment/key_commitment",
        "/parts/0/thumbnails/00/attachment",
        "/attachments/00",
        "/attachments/-",
        "/attachments/-1",
        "/attachments/999",
        "/attachments/0/key_commitment",
        "/unknown/attachments/0",
        "/parts/00/attachments/0",
    ] {
        let path = format!("/payload/encrypted_content{suffix}");
        if suffix.is_empty() {
            continue;
        }
        assert!(
            select_history_content(&event, &path, |_| Ok(
                arkret_canonical::canonical_json_bytes(&plaintext)?
            ))
            .is_err(),
            "{path}"
        );
    }
    assert!(select_history_content(&event, "/payload", |_| unreachable!()).is_err());
    assert!(
        select_history_content(
            &event,
            "/payload/encrypted_content/parts/0/attachment",
            |_| Ok(
                br#"{"kind":"ak.content.text","body":"a","body":"b","attachments":[]}"#.to_vec()
            )
        )
        .is_err()
    );
}

#[test]
fn forwarded_content_blocks_keep_original_array_positions() {
    let (event, plaintext) = fixture();
    let nested = serde_json::json!({"kind":"ak.content.forwarded","body":"", "forwarded":{"forwarded_messages":[{"snapshot_content":plaintext}]}});
    let path = "/payload/encrypted_content/forwarded/forwarded_messages/0/snapshot_content/parts/0/attachment";
    assert_eq!(history_content_key_width(&event, path).unwrap(), 32);
    assert!(matches!(
        select_history_content(&event, path, |_| Ok(
            arkret_canonical::canonical_json_bytes(&nested)?
        ))
        .unwrap(),
        HistoryContentSelection::Attachment {
            parent: Some(_),
            ..
        }
    ));
    let mut raw = serde_json::to_value(event).unwrap();
    raw["payload"]
        .as_object_mut()
        .unwrap()
        .remove("encrypted_content");
    raw["payload"]["content"] = nested;
    let plain: Event = serde_json::from_value(raw).unwrap();
    assert!(
        select_history_content(
            &plain,
            &path.replace("encrypted_content", "content"),
            |_| unreachable!()
        )
        .is_err()
    );
    assert!(event_plain_content_blocks(&plain).is_err());
}

#[test]
fn public_admission_only_recognizes_registered_content_edges() {
    let (event, _) = fixture();
    for path in [
        "/attachment",
        "/parts/0/thumbnails/1/attachment",
        "/poll/question/parts/0/attachment",
        "/poll/answers/0/text/attachment",
        "/parts/3/forwarded/forwarded_messages/0/snapshot_content/thumbnails/0/attachment",
    ] {
        assert_eq!(
            history_content_key_width(&event, &format!("/payload/encrypted_content{path}"))
                .unwrap(),
            32
        );
    }
    for path in [
        "/attachments/0",
        "/parts/00/attachment",
        "/thumbnails/01/attachment",
        "/thumbnails/0/attachment/blob_ref",
        "/forwarded/forwarded_messages/100/snapshot_content/attachment",
        "/poll/question/forwarded/forwarded_messages/1/snapshot_content/attachment",
        "/parts/1/poll/question/attachment",
        "/comment/attachment",
    ] {
        assert!(
            history_content_key_width(&event, &format!("/payload/encrypted_content{path}"))
                .is_err()
        );
    }
}
