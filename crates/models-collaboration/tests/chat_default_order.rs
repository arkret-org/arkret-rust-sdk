//! Flat Chat order is separate from Topic classification and Card placement.
use arkret_models_collaboration::events_payloads::StrandPatchPayload;
use arkret_models_collaboration::objects::strand::{Strand, StrandMetadata, StrandTopic};
use arkret_wire::{
    AccountId, ActorId, DidCoreId, EventId, ObjectState, RealmId, SpaceId, StrandId, StreamCommitId,
};
use serde_json::{Value, json};

fn chat() -> Strand {
    let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
    Strand::discussion(
        StrandId::from_event_id(&id),
        RealmId::from_event_id(&id),
        "Team",
        ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )),
    )
}
#[test]
fn chat_default_rank_cas_preserves_topic_and_narrative() {
    let mut chat = chat();
    chat.topic = Some(StrandTopic {
        space_id: SpaceId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [8; 32],
        )),
        rank: "T".into(),
    });
    let value = serde_json::to_value(&chat).unwrap();
    let update = StrandPatchPayload::for_chat_rank(
        chat.id.clone().unwrap(),
        Some("Z".into()),
        StreamCommitId::from_digest([1; 32]),
    )
    .unwrap();
    update
        .validate_chat_rank_update(&value, &StreamCommitId::from_digest([1; 32]))
        .unwrap();
    let post = update
        .patch
        .apply_for_typed_target(&value, chat.id.as_ref().unwrap().as_str())
        .unwrap();
    assert_eq!(post["chat_rank"], "Z");
    assert_eq!(post["topic"], value["topic"]);
    assert_eq!(post["tracks"], value["tracks"]);
    assert_eq!(post["metadata"], value["metadata"]);
    let clear = StrandPatchPayload::for_chat_rank(
        chat.id.unwrap(),
        None,
        StreamCommitId::from_digest([2; 32]),
    )
    .unwrap();
    clear
        .validate_chat_rank_update(&post, &StreamCommitId::from_digest([2; 32]))
        .unwrap();
    assert!(
        clear
            .validate_chat_rank_update(&value, &StreamCommitId::from_digest([1; 32]))
            .is_err()
    );
    let mut stale = post;
    stale["metadata"]["summary"] = json!("Changed concurrently");
    assert!(
        clear
            .validate_chat_rank_update(&stale, &StreamCommitId::from_digest([3; 32]))
            .is_err()
    );
}
#[test]
fn chat_default_rank_rejects_card_archived_null_and_metadata_mirrors() {
    let mut chat = chat();
    let value = serde_json::to_value(&chat).unwrap();
    let update = StrandPatchPayload::for_chat_rank(
        chat.id.clone().unwrap(),
        Some("A".into()),
        StreamCommitId::from_digest([1; 32]),
    )
    .unwrap();
    chat.state = Some(ObjectState::Archived);
    assert!(
        update
            .validate_chat_rank_update(
                &serde_json::to_value(&chat).unwrap(),
                &StreamCommitId::from_digest([1; 32])
            )
            .is_err()
    );
    chat.state = Some(ObjectState::Active);
    chat.tracks.get_mut("discussion").unwrap().is_primary = None;
    chat.tracks.get_mut("synthesis").unwrap().is_primary = Some(true);
    let value = serde_json::to_value(&chat).unwrap();
    let update = StrandPatchPayload::for_chat_rank(
        chat.id.clone().unwrap(),
        Some("A".into()),
        StreamCommitId::from_digest([1; 32]),
    )
    .unwrap();
    assert!(
        update
            .validate_chat_rank_update(&value, &StreamCommitId::from_digest([1; 32]))
            .is_err()
    );
    for rank in [Value::Null, json!(""), json!("a-1"), json!("a".repeat(129))] {
        let mut malformed = value.clone();
        malformed["chat_rank"] = rank;
        assert!(serde_json::from_value::<Strand>(malformed).is_err());
    }
    for value in [
        json!({"chat_rank":"A"}),
        json!({"fields":{"chat_rank":"A"}}),
    ] {
        assert!(serde_json::from_value::<StrandMetadata>(value).is_err());
    }
    chat.chat_rank = Some("A".into());
    let value = serde_json::to_value(&chat).unwrap();
    let cleanup = StrandPatchPayload::for_chat_rank(
        chat.id.clone().unwrap(),
        None,
        StreamCommitId::from_digest([1; 32]),
    )
    .unwrap();
    cleanup
        .validate_chat_rank_update(&value, &StreamCommitId::from_digest([1; 32]))
        .unwrap();
}
#[test]
fn chat_missing_rank_uses_uppercase_ascii_id_fallback() {
    let mut chat = chat();
    let id = chat
        .id
        .as_ref()
        .unwrap()
        .as_str()
        .trim_start_matches("ak:strand:");
    assert_eq!(
        chat.chat_order_key().unwrap(),
        id.bytes().map(|b| format!("{b:02X}")).collect::<String>()
    );
    assert_eq!(chat.chat_order_key().unwrap().len(), 88);
    chat.chat_rank = Some("B".into());
    assert_eq!(chat.chat_order_key().unwrap(), "B");
}
