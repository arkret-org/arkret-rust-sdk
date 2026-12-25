//! Authenticated long-text attachments share the canonical encrypted model.

use arkret_models_collaboration::events_payloads::message::{ContentBlock, validate_content_block};
use arkret_models_crypto::EncryptedAttachment;
use arkret_schema_conformance::{default_spec_artifacts_dir, schema_registry_from_spec_artifacts};
use serde_json::{Value, json};

fn attachment() -> Value {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/blob-content-key-fixture.json")
            .unwrap();
    json!({
        "blob_ref": arkret_wire::BlobRef::from_sha256([0xab; 32]),
        "encrypted": true,
        "encryption_profile": "ak.blob.stream_aead.v1",
        "encryption_algorithm": "mls_exporter_aead_xchacha20poly1305_stream",
        "key_ref": {"algorithm": "MLS", "group_state_ref": "ak:event:AQNy1zG98lAoTz0YOf-2Yp2-GXeJioPlyg8nW6qxW-OB"},
        "content_key_salt": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "producer": fixture["kats"][0]["context"]["producer"],
        "key_commitment": format!("sha256:{}", "77".repeat(32)),
        "segment_bytes": 262144,
        "size_bytes": 300000,
        "media_type": "text/markdown"
    })
}

fn content() -> Value {
    json!({"kind": "ak.content.long_text", "body": "authenticated fallback",
        "body_kind": "prefix", "attachment": attachment()})
}

#[test]
fn encrypted_media_resolves_by_resource_and_rejects_conflicting_authenticated_metadata() {
    let main = attachment();
    let value = json!({"kind":"ak.content.file", "body":"private.md", "filename":"private.md", "attachment":main});
    let resolved = ContentBlock::from_value(value.clone())
        .unwrap()
        .rendered_encrypted_attachment()
        .unwrap()
        .unwrap();
    assert_eq!(
        resolved.blob_ref().as_str(),
        value["attachment"]["blob_ref"].as_str().unwrap()
    );
    for (field, changed) in [
        (
            "blob_ref",
            json!(arkret_wire::BlobRef::from_sha256([0xef; 32])),
        ),
        ("mime_type", json!("image/png")),
        ("size_bytes", json!(1)),
    ] {
        let mut changed_value = value.clone();
        changed_value[field] = changed;
        assert!(ContentBlock::from_value(changed_value).is_err());
    }
    let mut ambiguous = value;
    ambiguous["attachments"] = json!([main]);
    assert!(ContentBlock::from_value(ambiguous).is_err());
}

#[test]
fn required_salt_round_trips_through_sdk_and_formal_schema() {
    let artifacts = default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("schemas/event-payload.schema.json")).unwrap(),
    )
    .unwrap();
    registry
        .register_fragment(
            "test:encrypted-long-text",
            schema,
            "#/$defs/content_block_long_text",
        )
        .unwrap();
    let value = content();
    registry
        .validate_value("test:encrypted-long-text", &value)
        .unwrap();
    let typed = ContentBlock::from_value(value.clone()).unwrap();
    typed.validate_long_text().unwrap();
    validate_content_block(&value).unwrap();
    assert_eq!(typed.to_value().unwrap(), value);
    let mut missing = value;
    missing["attachment"]
        .as_object_mut()
        .unwrap()
        .remove("content_key_salt");
    assert!(
        registry
            .validate_value("test:encrypted-long-text", &missing)
            .is_err()
    );
    assert!(
        ContentBlock::from_value(missing)
            .unwrap()
            .validate_long_text()
            .is_err()
    );
}

#[test]
fn encrypted_long_text_rejects_invalid_salt_refs_algorithms_and_geometry() {
    for (field, changed) in [
        ("content_key_salt", json!("AA")),
        (
            "content_key_salt",
            json!("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
        ),
        ("encrypted", json!(false)),
        (
            "key_ref",
            json!({"algorithm":"MLS", "group_state_ref":"invalid"}),
        ),
        (
            "key_ref",
            json!({"algorithm":"MLS", "group_state_ref":"ak:event:AQNy1zG98lAoTz0YOf-2Yp2-GXeJioPlyg8nW6qxW-OB", "key_id":"forbidden"}),
        ),
        ("encryption_algorithm", json!("made_up_stream")),
        ("segment_bytes", json!(1023)),
        ("segment_bytes", json!(8388609)),
        ("size_bytes", json!(u64::MAX)),
        ("epoch", json!(0)),
        ("segment_count", json!(2)),
    ] {
        let mut value = content();
        value["attachment"][field] = changed;
        assert!(
            ContentBlock::from_value(value)
                .unwrap()
                .validate_long_text()
                .is_err(),
            "{field}"
        );
    }
}

#[test]
fn producer_normalizes_before_deriving_fallback_size_and_line_count() {
    let full_body = "😀\r\n".repeat(60000);
    let mut value = attachment();
    value["size_bytes"] = json!(300000);
    let typed: EncryptedAttachment = serde_json::from_value(value.clone()).unwrap();
    let block = ContentBlock::encrypted_long_text(&full_body, typed).unwrap();
    assert!(!block.body.contains('\r'));
    assert!(block.body.len() <= 4096);
    assert_eq!(block.extra_u64("line_count"), Some(60000));
    assert_eq!(block.extra["attachment"], value);
    assert!(!block.extra.contains_key("blob_ref"));
    assert!(!block.extra.contains_key("media_type"));
    let wrong_size: EncryptedAttachment = serde_json::from_value(attachment()).unwrap();
    assert!(ContentBlock::encrypted_long_text("short", wrong_size).is_err());
}

#[test]
fn registered_media_and_thumbnail_paths_are_independent() {
    let mut main = attachment();
    main["media_type"] = json!("image/png");
    let mut preview = main.clone();
    preview["blob_ref"] = json!(arkret_wire::BlobRef::from_sha256([0xcd; 32]));
    preview["content_key_salt"] = json!("qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo");
    let image = json!({
        "kind":"ak.content.image","body":"photo","attachment":main,
        "thumbnails":[{"source_blob_ref":main["blob_ref"],"attachment":preview,
            "width":64,"height":48,"visibility":"realm_bound",
            "derivation_profile":"ak.profile.preview.v1"}]
    });
    let mut reused = image.clone();
    reused["thumbnails"][0]["attachment"]["content_key_salt"] = main["content_key_salt"].clone();
    assert!(validate_content_block(&reused).is_err());
    let block = ContentBlock::from_value(image.clone()).unwrap();
    block.validate_media_carrier(true).unwrap();
    assert!(block.validate_media_carrier(false).is_err());
    let slots = block.attachment_slots().unwrap();
    assert_eq!(slots[0].0, "/attachment");
    assert_eq!(slots[1].0, "/thumbnails/0/attachment");
    assert_eq!(block.referenced_blobs().unwrap().len(), 2);
    for (key, value) in [
        ("source_blob_ref", preview["blob_ref"].clone()),
        ("thumbnail_blob_ref", preview["blob_ref"].clone()),
        ("media_type", json!("image/png")),
    ] {
        let mut changed = image.clone();
        changed["thumbnails"][0][key] = value;
        assert!(validate_content_block(&changed).is_err());
    }
}

#[test]
fn ordinary_media_has_one_carrier_and_kind_specific_limits() {
    let descriptor = attachment();
    for (kind, media_type) in [
        ("file", "application/octet-stream"),
        ("image", "image/png"),
        ("video", "video/mp4"),
        ("audio", "audio/ogg"),
    ] {
        let mut block = json!({"kind":format!("ak.content.{kind}"),"body":"sample","blob_ref":descriptor["blob_ref"],"media_type":media_type});
        if kind == "file" {
            assert!(validate_content_block(&block).is_err());
            block["filename"] = json!("sample");
        }
        let parsed = ContentBlock::from_value(block.clone()).unwrap();
        parsed.validate_media_carrier(false).unwrap();
        assert!(parsed.validate_media_carrier(true).is_err());
        for key in ["mime_type", "thumbnail", "attachments", "url"] {
            let mut invalid = block.clone();
            invalid[key] = json!("forbidden");
            assert!(validate_content_block(&invalid).is_err());
        }
        let mut protected = block.clone();
        protected.as_object_mut().unwrap().remove("blob_ref");
        protected.as_object_mut().unwrap().remove("media_type");
        protected["attachment"] = descriptor.clone();
        protected["attachment"]["media_type"] = json!(media_type);
        ContentBlock::from_value(protected)
            .unwrap()
            .validate_media_carrier(true)
            .unwrap();
        if kind == "audio" {
            for value in [-1, 0, 100, 101] {
                block["waveform"] = json!([value]);
                assert_eq!(
                    validate_content_block(&block).is_ok(),
                    (0..=100).contains(&value)
                );
            }
        }
        if kind != "file" {
            block["media_type"] = json!("application/octet-stream");
            assert!(validate_content_block(&block).is_err());
        }
    }
}

#[test]
fn forward_tree_never_reenters_interactive_or_forwarded_content() {
    fn forward(value: Value) -> Value {
        json!({"kind":"ak.content.forwarded","body":"f","forwarded":{"forwarded_messages":[{"snapshot_content":value}]}})
    }
    fn composite(value: Value) -> Value {
        json!({"kind":"ak.content.composite","body":"bundle","parts":[{"kind":"ak.content.text","body":"x"},value]})
    }
    let text = json!({"kind":"ak.content.text","body":"x"});
    let card = forward(text.clone());
    validate_content_block(&card).unwrap();
    validate_content_block(&forward(composite(text.clone()))).unwrap();
    validate_content_block(&composite(card.clone())).unwrap();
    for hidden in [
        card.clone(),
        json!({"kind":"ak.content.poll","body":"x"}),
        json!({"kind":"ak.content.poll.response","body":"x"}),
        json!({"kind":"ak.content.contact_verification","body":"x"}),
    ] {
        assert!(validate_content_block(&forward(hidden.clone())).is_err());
        assert!(validate_content_block(&forward(composite(composite(hidden)))).is_err());
    }
    let mut comment = card.clone();
    comment["comment"] = text.clone();
    validate_content_block(&comment).unwrap();
    comment["comment"] = composite(text.clone());
    assert!(validate_content_block(&comment).is_err());
    let mut pseudo = text;
    pseudo["parts"] = json!([card]);
    assert!(validate_content_block(&pseudo).is_err());
    let opaque = json!({"kind":"org.example.note","body":"fallback","custom":{"parts":[card]},"attachment":attachment()});
    let parsed = ContentBlock::from_value(opaque.clone()).unwrap();
    assert_eq!(parsed.to_value().unwrap(), opaque);
    assert!(parsed.attachment_slots().unwrap().is_empty());
    assert!(parsed.blob_ref().is_none());
}

#[test]
fn forwarded_protected_media_is_only_valid_after_opening_an_envelope() {
    use arkret_models_collaboration::events_payloads::MessageCreatePayload;
    let card = json!({
        "kind":"ak.content.forwarded","body":"snapshot",
        "forwarded":{"forwarded_messages":[{"snapshot_content":{
            "kind":"ak.content.composite","body":"album","parts":[
                {"kind":"ak.content.file","body":"file","filename":"a.txt","attachment":attachment()}
            ]
        }}]}
    });
    let block = ContentBlock::from_value(card.clone()).unwrap();
    block.validate_media_carrier(true).unwrap();
    assert_eq!(
        block.attachment_slots().unwrap()[0].0,
        "/forwarded/forwarded_messages/0/snapshot_content/parts/0/attachment"
    );
    let mut payload = json!({
        "strand_id":"ak:strand:AbrgMKK4KXMpRsGsFrsEQEsjo207metUd4zt8yjzB-UH",
        "track_name":"discussion",
        "content":card
    });
    assert!(serde_json::from_value::<MessageCreatePayload>(payload.clone()).is_err());
    payload["content"] = json!({"kind":"ak.content.text","body":"plain"});
    serde_json::from_value::<MessageCreatePayload>(payload).unwrap();
}
