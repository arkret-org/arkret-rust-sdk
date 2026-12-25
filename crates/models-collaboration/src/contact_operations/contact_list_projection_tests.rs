use serde_json::{Value, json};

use super::*;

const REALM: &str = "ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5";
const STRAND: &str = "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9";
const BINDING_EVENT: &str = "ak:event:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REQUEST_EVENT: &str = "ak:event:Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const RESPONSE_EVENT: &str = "ak:event:Accccccccccccccccccccccccccccccccccccccccccc";
const ROUND: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
fn avatar_blob_ref() -> arkret_wire::BlobRef {
    arkret_wire::BlobRef::from_sha256([0x22; 32])
}

fn human_peer() -> Value {
    json!({
        "kind": "human",
        "account_id": {
            "principal_id": "ak:did_core:webvh:z6mkpeerprincipal",
            "station_id": "ak:did_core:webvh:z6mkpeerstation"
        }
    })
}

fn direct_conversation() -> Value {
    json!({
        "realm_id": REALM,
        "main_strand_id": STRAND,
        "binding_event_id": BINDING_EVENT,
        "state": "found"
    })
}

/// The member order here is the schema `properties` order of
/// `contact_view`; the round-trip assertion below therefore fails if a
/// field is ever reordered or renamed in the Rust declaration.
fn accepted_row() -> Value {
    json!({
        "peer": human_peer(),
        "state": "accepted",
        "request_event_id": REQUEST_EVENT,
        "response_event_id": RESPONSE_EVENT,
        "next_prepare_input": {
            "contact_round_digest": ROUND,
            "revision": 2,
            "predecessor_event_id": RESPONSE_EVENT
        },
        "granted_to_peer_scopes": ["invite", "direct_message"],
        "granted_by_peer_scopes": ["direct_message"],
        "bidirectional_scopes": ["direct_message"],
        "direct_conversation": direct_conversation(),
        "contact_agents": [{
            "actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:webvh:z6mkagentprincipal",
                    "station_id": "ak:did_core:webvh:z6mkpeerstation"
                }
            },
            "controller_account_id": {
                "principal_id": "ak:did_core:webvh:z6mkpeerprincipal",
                "station_id": "ak:did_core:webvh:z6mkpeerstation"
            },
            "display_name": "Scheduler",
            "agent_slug": "scheduler",
            "avatar_blob_ref": avatar_blob_ref(),
            "direct_conversation": direct_conversation()
        }]
    })
}

#[test]
fn endpoint_is_only_an_accepted_human_selector() {
    let mut value = accepted_row();
    value["peer_endpoint"] = json!({
        "contact_event_id": REQUEST_EVENT,
        "device_id": "ak:device:01964137-0000-7000-8000-000000000001"
    });
    let mut null = value.clone();
    null["peer_endpoint"] = Value::Null;
    assert!(serde_json::from_value::<ContactView>(null).is_err());
    let parsed: ContactView = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), value);
    for state in [
        "pending_outgoing",
        "pending_incoming",
        "rejected",
        "expired",
        "tombstoned",
    ] {
        let mut changed = value.clone();
        changed["state"] = json!(state);
        changed
            .as_object_mut()
            .unwrap()
            .remove("next_prepare_input");
        assert!(serde_json::from_value::<ContactView>(changed).is_err());
    }
    let mut agent = value.clone();
    agent["peer"] = json!({"kind":"agent", "actor_id": value["contact_agents"][0]["actor_id"],
        "controller_account_id": value["contact_agents"][0]["controller_account_id"]});
    assert!(serde_json::from_value::<ContactView>(agent).is_err());
    let account = serde_json::from_value::<AccountId>(human_peer()["account_id"].clone()).unwrap();
    let method =
        "did:webvh:z6mkpeerprincipal:peer.example#ak:device:01964137-0000-7000-8000-000000000001";
    let signer = ContactProducerSigner::direct(
        arkret_wire::DidUrl::new(method).unwrap(),
        arkret_wire::Base64UrlString::new("A".repeat(43)).unwrap(),
    )
    .unwrap();
    let endpoint = ContactPeerEndpoint::from_verified_producer(
        &account,
        REQUEST_EVENT.parse().unwrap(),
        &signer,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(endpoint).unwrap(),
        value["peer_endpoint"]
    );
    let mut wrong_account = account;
    wrong_account.principal_id = "ak:did_core:web:wrong.example".parse().unwrap();
    assert!(
        ContactPeerEndpoint::from_verified_producer(
            &wrong_account,
            REQUEST_EVENT.parse().unwrap(),
            &signer
        )
        .is_err()
    );
}

#[test]
fn accepted_row_round_trips_byte_for_byte() {
    let row: ContactView = serde_json::from_value(accepted_row()).unwrap();
    assert_eq!(row.state, ContactState::Accepted);
    assert_eq!(
        row.direct_conversation.as_ref().unwrap().state,
        DirectConversationSummaryState::Found
    );
    assert_eq!(row.contact_agents.len(), 1);
    assert_eq!(serde_json::to_value(&row).unwrap(), accepted_row());
}

#[test]
fn contact_list_carries_typed_rows() {
    let list: ContactPage = serde_json::from_value(json!({
        "contacts": [accepted_row()],
        "has_more": false
    }))
    .unwrap();
    assert_eq!(list.contacts.len(), 1);
    assert!(!list.has_more);
    assert_eq!(list.contacts[0].state, ContactState::Accepted);
}

#[test]
fn every_contact_state_is_the_schema_enum() {
    for (wire, expected) in [
        ("pending_outgoing", ContactState::PendingOutgoing),
        ("pending_incoming", ContactState::PendingIncoming),
        ("accepted", ContactState::Accepted),
        ("rejected", ContactState::Rejected),
        ("expired", ContactState::Expired),
        ("tombstoned", ContactState::Tombstoned),
    ] {
        let decoded: ContactState = serde_json::from_value(json!(wire)).unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(serde_json::to_value(decoded).unwrap(), json!(wire));
    }
    assert!(serde_json::from_value::<ContactState>(json!("blocked")).is_err());
}

#[test]
fn next_prepare_input_is_present_exactly_for_accepted() {
    let mut without = accepted_row();
    without
        .as_object_mut()
        .unwrap()
        .remove("next_prepare_input");
    assert!(serde_json::from_value::<ContactView>(without).is_err());

    let mut pending = accepted_row();
    let object = pending.as_object_mut().unwrap();
    object.insert("state".to_owned(), json!("pending_incoming"));
    object.remove("effective_scopes");
    assert!(serde_json::from_value::<ContactView>(pending.clone()).is_err());

    pending
        .as_object_mut()
        .unwrap()
        .remove("next_prepare_input");
    let row: ContactView = serde_json::from_value(pending).unwrap();
    assert_eq!(row.state, ContactState::PendingIncoming);
    assert!(row.next_prepare_input.is_none());
}

#[test]
fn pending_incoming_preserves_the_full_signed_unicode_message() {
    let mut pending = accepted_row();
    let object = pending.as_object_mut().unwrap();
    object.insert("state".into(), json!("pending_incoming"));
    object.remove("next_prepare_input");
    object.remove("effective_scopes");
    let message = format!(" e\u{301}{} ", "🦜".repeat(1996));
    object.insert("request_message".into(), json!(message));
    let row: ContactView = serde_json::from_value(pending).unwrap();
    assert_eq!(row.request_message.as_deref(), Some(message.as_str()));
    assert_eq!(
        serde_json::to_value(row).unwrap()["request_message"],
        message
    );
}

#[test]
fn pending_incoming_requires_its_request_event_ref() {
    let mut pending = accepted_row();
    let object = pending.as_object_mut().unwrap();
    object.insert("state".to_owned(), json!("pending_incoming"));
    object.remove("next_prepare_input");
    object.remove("request_event_id");
    assert!(serde_json::from_value::<ContactView>(pending).is_err());
}

#[test]
fn request_message_belongs_only_to_pending_incoming() {
    let mut accepted = accepted_row();
    accepted
        .as_object_mut()
        .unwrap()
        .insert("request_message".to_owned(), json!("hello"));
    assert!(serde_json::from_value::<ContactView>(accepted).is_err());

    let mut pending = accepted_row();
    let object = pending.as_object_mut().unwrap();
    object.insert("state".to_owned(), json!("pending_incoming"));
    object.remove("next_prepare_input");
    object.insert("request_message".to_owned(), json!("hello"));
    let row: ContactView = serde_json::from_value(pending.clone()).unwrap();
    assert_eq!(row.request_message.as_deref(), Some("hello"));

    pending
        .as_object_mut()
        .unwrap()
        .insert("request_message".to_owned(), json!("x".repeat(2001)));
    assert!(serde_json::from_value::<ContactView>(pending).is_err());
}

#[test]
fn effective_scopes_is_rejected_even_when_equal() {
    let mut row = accepted_row();
    row.as_object_mut()
        .unwrap()
        .insert("effective_scopes".to_owned(), json!(["direct_message"]));
    assert!(serde_json::from_value::<ContactView>(row).is_err());
}

#[test]
fn rows_and_their_nested_projections_reject_unknown_members() {
    let mut row = accepted_row();
    row.as_object_mut()
        .unwrap()
        .insert("effective_scope".to_owned(), json!(["invite"]));
    assert!(serde_json::from_value::<ContactView>(row).is_err());

    let mut summary = direct_conversation();
    summary
        .as_object_mut()
        .unwrap()
        .insert("strand_id".to_owned(), json!(STRAND));
    assert!(serde_json::from_value::<DirectConversationSummary>(summary).is_err());

    let mut projection = accepted_row()["contact_agents"][0].clone();
    projection
        .as_object_mut()
        .unwrap()
        .insert("avatar".to_owned(), json!("x"));
    assert!(serde_json::from_value::<ContactAgentProjection>(projection).is_err());
}

#[test]
fn direct_conversation_summary_state_is_closed() {
    for (wire, expected) in [
        ("found", DirectConversationSummaryState::Found),
        ("suspended", DirectConversationSummaryState::Suspended),
    ] {
        let mut summary = direct_conversation();
        summary
            .as_object_mut()
            .unwrap()
            .insert("state".to_owned(), json!(wire));
        let decoded: DirectConversationSummary = serde_json::from_value(summary).unwrap();
        assert_eq!(decoded.state, expected);
    }
    let mut summary = direct_conversation();
    summary
        .as_object_mut()
        .unwrap()
        .insert("state".to_owned(), json!("creating"));
    assert!(serde_json::from_value::<DirectConversationSummary>(summary).is_err());
}

#[test]
fn a_stale_next_prepare_input_version_is_refused() {
    let mut row = accepted_row();
    row["next_prepare_input"]
        .as_object_mut()
        .unwrap()
        .insert("revision".to_owned(), json!(1));
    assert!(serde_json::from_value::<ContactView>(row).is_err());
}
