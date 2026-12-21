use serde_json::json;

use super::MessageCreatePayload;

#[test]
fn attachment_dependencies_use_registered_slots_and_reject_conflicting_references() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/blob-content-key-fixture.json")
            .unwrap();
    let descriptor = fixture["descriptor_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "descriptor_cases_stream_valid")
        .unwrap()["descriptor"]
        .clone();
    let block: super::ContentBlock = serde_json::from_value(json!({
        "kind":"ak.content.composite", "body":"", "parts":[
            {"kind":"ak.content.file", "body":"source", "filename":"source", "attachment":descriptor},
            {"kind":"ak.content.file", "body":"source", "filename":"source", "attachment":descriptor},
            {"kind":"ak.content.text", "body":"extension is not a source",
             "x_extension":{"attachments":[descriptor]}}
        ]
    }))
    .unwrap();
    assert_eq!(block.encrypted_attachments().unwrap().len(), 1);
    assert_eq!(block.parts[2].encrypted_attachments().unwrap().len(), 0);
    let mut conflicting = block;
    let mut changed = descriptor.clone();
    changed["media_type"] = json!("application/x-other");
    conflicting.parts[0]
        .extra
        .insert("attachment".into(), changed);
    assert!(conflicting.encrypted_attachments().is_err());
    let singular: super::ContentBlock = serde_json::from_value(json!({
        "kind":"ak.content.text","body":"typed singular slot","attachment":descriptor,
    }))
    .unwrap();
    assert!(singular.encrypted_attachments().unwrap().is_empty());
}

#[test]
fn message_create_requires_both_destination_members() {
    let original = json!({
        "strand_id": "ak:strand:AUOjN8M8xm-W1G1Ve9UR6sHKJh7JPG7bM8ZDnzcGJ2Vh",
        "track_name": "discussion",
        "content": {"kind": "ak.content.text", "body": "Message"},
    });
    let mut payload: MessageCreatePayload = serde_json::from_value(original.clone()).unwrap();
    for name in ["synthesis", "primary", "external-topic"] {
        let mut invalid = original.clone();
        invalid["track_name"] = json!(name);
        assert!(serde_json::from_value::<MessageCreatePayload>(invalid).is_err());
        payload.track_name = name.into();
        assert!(serde_json::to_value(&payload).is_err());
    }
    for field in ["strand_id", "track_name"] {
        let mut missing = original.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<MessageCreatePayload>(missing).is_err());
        let mut null = original.clone();
        null[field] = serde_json::Value::Null;
        assert!(serde_json::from_value::<MessageCreatePayload>(null).is_err());
    }
}

#[test]
fn message_payload_rejects_obsolete_agent_context() {
    let mut value = json!({
        "strand_id": "ak:strand:AUOjN8M8xm-W1G1Ve9UR6sHKJh7JPG7bM8ZDnzcGJ2Vh",
        "track_name": "discussion",
        "content": {"kind": "ak.content.text", "body": "Envelope attribution"},
    });
    serde_json::from_value::<MessageCreatePayload>(value.clone()).expect("ordinary Message");
    value["agent_context"] = json!({
        "agent_id": "ak:did_core:web:agent.example",
        "operator_or_controller": "controller",
        "execution_purpose": "reply",
        "authorization_ref": "grant",
    });
    let error = serde_json::from_value::<MessageCreatePayload>(value).unwrap_err();
    assert!(error.to_string().contains("unknown field `agent_context`"));
}
