use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::media::MediaIceServer;
use super::profiles::StrandTrack;
use super::space::{Space, SpaceMetadata};
use super::strand::Strand;
use crate::events_payloads::event_wire::Message;

const AT: &str = "2026-12-24T09:00:00.000Z";

fn round_trip<T: DeserializeOwned + Serialize>(raw: &Value) -> T {
    let decoded: T = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(&serde_json::to_value(&decoded).unwrap(), raw);
    decoded
}

fn check_attribution<T: DeserializeOwned + Serialize>(active: &Value, terminal: &Value) {
    round_trip::<T>(active);
    round_trip::<T>(terminal);
    for field in ["created_by", "created_at"] {
        let mut incomplete = active.clone();
        incomplete.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<T>(incomplete).is_err());
        let mut projected = terminal.clone();
        projected[field] = active[field].clone();
        round_trip::<T>(&projected);
        projected[field] = Value::Null;
        assert!(serde_json::from_value::<T>(projected).is_err());
    }
}

#[test]
fn lifecycle_selects_creation_fields_and_rejects_terminal_content() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/event-acceptance-fixture.json")
            .unwrap();
    let event = &fixture["event_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case_id"] == "message_revise")
        .unwrap()["input"];
    let body = &event["payload"];
    let ctx = &body["creation_context"];
    let realm = &event["scope_ref"]["realm_id"];
    let id = arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
    let mut active = json!({"id":body["message_id"],"schema":Message::SCHEMA,"strand_id":ctx["strand_id"],"effective_scope":event["scope_ref"],
      "state":"active","content":body["content"],"created_at":AT,"created_by":ctx["created_by"],"x_client":{"n":1}});
    let mut terminal = json!({"id":body["message_id"],"schema":Message::SCHEMA,"strand_id":ctx["strand_id"],"effective_scope":event["scope_ref"],
      "state":"redacted","redaction_event_id":id,"state_changed_at":AT});
    check_attribution::<Message>(&active, &terminal);
    let mut decoded = round_trip::<Message>(&active);
    decoded.created_by = None;
    assert!(serde_json::to_value(decoded).is_err());
    for key in ["unknown", "x_crit_reserved", "x_Upper"] {
        let mut bad = active.clone();
        bad[key] = json!(true);
        assert!(serde_json::from_value::<Message>(bad).is_err());
    }
    terminal["content"] = body["content"].clone();
    assert!(serde_json::from_value::<Message>(terminal).is_err());

    active = json!({"id":ctx["strand_id"],"schema":Strand::SCHEMA,"realm_id":realm,"tracks":{"discussion":{"primary":true}},
        "created_at":AT,"created_by":ctx["created_by"]});
    terminal = json!({"id":ctx["strand_id"],"schema":Strand::SCHEMA,"realm_id":realm,"tracks":{"discussion":{"primary":true}},
        "state":"redacted","state_changed_at":AT});
    check_attribution::<Strand>(&active, &terminal);
    terminal["tracks"]["discussion"]["enabled"] = json!(true);
    assert!(serde_json::from_value::<Strand>(terminal).is_err());

    let space = arkret_wire::SpaceId::from_event_id(&id);
    active = json!({"id":space,"schema":"ak.schema.space.v1","realm_id":realm,"kind":"board",
        "state":"tombstoned","state_changed_at":AT,"title":"Board","created_by":ctx["created_by"],"created_at":AT});
    terminal = json!({"id":space,"schema":"ak.schema.space.v1","realm_id":realm,"kind":"board",
        "state":"tombstoned","state_changed_at":AT});
    check_attribution::<Space>(&active, &terminal);
    round_trip::<Space>(&terminal).validate().unwrap();
    terminal["labels"] = json!([]);
    assert!(serde_json::from_value::<Space>(terminal).is_err());
}

#[test]
fn pattern_keys_are_bounded_on_both_wire_directions() {
    round_trip::<MediaIceServer>(&json!({"urls":["stun:example.org"],"x_vendor":1}));
    assert!(
        serde_json::from_value::<MediaIceServer>(json!({"urls":["stun:example.org"],"vendor":1}))
            .is_err()
    );
    round_trip::<StrandTrack>(&json!({"metadata":{"color":"red"}}));
    for key in [
        "access",
        "watchers",
        "participants",
        "members",
        "x_crit_debug",
        "ak_foo",
        "encrypted_ui",
        "Upper",
    ] {
        let raw = json!({"metadata":{(key):true}});
        assert!(serde_json::from_value::<StrandTrack>(raw).is_err());
        assert!(
            serde_json::to_value(StrandTrack::default().with_metadata_field(key, json!(true)))
                .is_err()
        );
    }
    assert!(
        serde_json::from_value::<StrandTrack>(json!({"metadata":{"x":"a".repeat(16384)}})).is_err()
    );
    for key in [
        "rank",
        "ak_key",
        "max_active_strand_count",
        "active_strand_count_enforcement",
    ] {
        assert!(
            serde_json::from_value::<SpaceMetadata>(json!({"title":"ok","fields":{(key):"warn"}}))
                .is_err()
        );
    }
}
