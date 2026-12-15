use arkret_canonical::DigestSuite;
use arkret_models_collaboration::events_payloads::agent::AgentParticipationSetPayload;
use arkret_models_collaboration::objects::productivity::BlindIndexQuery;
use arkret_wire::{
    ActorPrivateEventSubmitResponseBody, CommitStreamHead, EventId, RealmId, StreamCommitId,
    StreamRef,
};
use serde_json::json;

#[test]
fn blind_index_query_uses_uint64_decimal_epoch_and_safe_int_generation() {
    let realm_id = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [1; 32]));
    let valid = json!({
        "effective_scope": {"kind": "realm", "realm_id": realm_id},
        "epoch": u64::MAX.to_string(),
        "index_generation": 9_007_199_254_740_991_u64,
        "blind_tokens": ["0123456789abcdef0123456789abcdef"]
    });
    let parsed: BlindIndexQuery = serde_json::from_value(valid.clone()).unwrap();
    parsed.validate().unwrap();
    assert_eq!(parsed.epoch, u64::MAX);
    assert_eq!(serde_json::to_value(&parsed).unwrap(), valid);

    let mut bad_num_epoch = valid.clone();
    bad_num_epoch["epoch"] = json!(7);
    assert!(serde_json::from_value::<BlindIndexQuery>(bad_num_epoch).is_err());

    let mut bad_gen = valid;
    bad_gen["index_generation"] = json!(9_007_199_254_740_992_u64);
    assert!(serde_json::from_value::<BlindIndexQuery>(bad_gen).is_err());
}

#[test]
fn agent_participation_cas_revision_roundtrips_as_decimal_strings() {
    let realm_id = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [2; 32]));
    let event_id = EventId::from_digest(DigestSuite::Sha256, [3; 32]);
    let valid_payload = json!({
        "agent_id": "ak:did_core:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
        "target_scope": {"kind": "realm", "realm_id": realm_id},
        "selection": {
            "message_creation_allowed": true,
            "reaction_addition_allowed": true,
            "reaction_removal_allowed": true,
            "third_party_mention_delivery_allowed": false,
            "acting_on_behalf_allowed": false
        },
        "expected_server_revision": "9223372036854775806"
    });
    let parsed: AgentParticipationSetPayload =
        serde_json::from_value(valid_payload.clone()).unwrap();
    parsed.validate().unwrap();
    assert_eq!(parsed.expected_server_revision, 9_223_372_036_854_775_806);
    assert_eq!(serde_json::to_value(&parsed).unwrap(), valid_payload);

    let mut exhausted = valid_payload.clone();
    exhausted["expected_server_revision"] = json!("9223372036854775807");
    assert!(serde_json::from_value::<AgentParticipationSetPayload>(exhausted).is_err());

    let mut numeric = valid_payload;
    numeric["expected_server_revision"] = json!(0);
    assert!(serde_json::from_value::<AgentParticipationSetPayload>(numeric).is_err());

    let valid_outcome = json!({
        "event_kind": "ak.agent.participation.set",
        "accepted_event_id": event_id,
        "revision": "9223372036854775807"
    });
    let outcome: ActorPrivateEventSubmitResponseBody =
        serde_json::from_value(valid_outcome.clone()).unwrap();
    assert_eq!(serde_json::to_value(&outcome).unwrap(), valid_outcome);

    let bad_zero = json!({
        "event_kind": "ak.agent.participation.set",
        "accepted_event_id": event_id,
        "revision": "0"
    });
    assert!(serde_json::from_value::<ActorPrivateEventSubmitResponseBody>(bad_zero).is_err());

    // Push route keeps integer safe revision.
    let push_outcome = json!({
        "event_kind": "ak.device.push_route",
        "accepted_event_id": event_id,
        "revision": 9_007_199_254_740_991_u64
    });
    assert!(serde_json::from_value::<ActorPrivateEventSubmitResponseBody>(push_outcome).is_ok());
}

#[test]
fn stream_position_enforces_json_safe_integer_ceiling() {
    let realm_id = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [4; 32]));
    let commit_id = StreamCommitId::from_digest([5; 32]);
    let ok_head = json!({
        "stream_ref": StreamRef::Realm { realm_id: realm_id.clone() },
        "stream_position": 9_007_199_254_740_991_u64,
        "commit_id": commit_id
    });
    assert!(serde_json::from_value::<CommitStreamHead>(ok_head).is_ok());

    let overflow_head = json!({
        "stream_ref": StreamRef::Realm { realm_id },
        "stream_position": 9_007_199_254_740_992_u64,
        "commit_id": commit_id
    });
    assert!(serde_json::from_value::<CommitStreamHead>(overflow_head).is_err());
}
