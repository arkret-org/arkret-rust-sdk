use arkret_canonical::DigestSuite;
use arkret_models_collaboration::events_payloads::agent::AgentParticipationSetPayload;
use arkret_models_collaboration::objects::productivity::BlindIndexQuery;
use arkret_models_identity::AgentParticipationView;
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

    for revision in [0_u64, 7, 1 << 53, (1 << 53) + 1, i64::MAX as u64 - 1] {
        let mut payload = valid_payload.clone();
        payload["expected_server_revision"] = json!(revision.to_string());
        if revision > 0 {
            let view: AgentParticipationView = serde_json::from_value(json!({
                "target_scope": payload["target_scope"],
                "selection": payload["selection"],
                "revision": revision.to_string(),
                "next_replace_input": {"expected_server_revision": revision.to_string()}
            }))
            .unwrap();
            payload["expected_server_revision"] =
                json!(view)["next_replace_input"]["expected_server_revision"].clone();
        }
        let parsed: AgentParticipationSetPayload = serde_json::from_value(payload.clone()).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.expected_server_revision, revision);
        assert_eq!(json!(parsed), payload);
        let receipt = json!({
            "event_kind": "ak.agent.participation.set",
            "accepted_event_id": event_id,
            "revision": (revision + 1).to_string()
        });
        let outcome: ActorPrivateEventSubmitResponseBody =
            serde_json::from_value(receipt.clone()).unwrap();
        assert_eq!(json!(outcome), receipt);
    }
    for invalid in [
        json!("9223372036854775807"),
        json!(0),
        json!("07"),
        json!("+7"),
    ] {
        let mut malformed = valid_payload.clone();
        malformed["expected_server_revision"] = invalid;
        assert!(serde_json::from_value::<AgentParticipationSetPayload>(malformed).is_err());
    }

    let mut exhausted = json!({
        "target_scope": valid_payload["target_scope"],
        "selection": valid_payload["selection"],
        "revision": i64::MAX.to_string()
    });
    let final_view: AgentParticipationView = serde_json::from_value(exhausted.clone()).unwrap();
    assert_eq!(json!(final_view), exhausted);
    for invalid in [json!(null), json!({"expected_server_revision": "0"})] {
        exhausted["next_replace_input"] = invalid;
        assert!(serde_json::from_value::<AgentParticipationView>(exhausted.clone()).is_err());
    }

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

    // Push route uses canonical decimal positive uint64 revision.
    let push_outcome = json!({
        "event_kind": "ak.device.push_route",
        "accepted_event_id": event_id,
        "revision": "9007199254740991"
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
