//! Public Reaction coordinates bind independently of AEAD and native admission.

use arkret_canonical::{DigestSuite, base64url_encode};
use arkret_models_collaboration::events_payloads::ReactionPayload;
use arkret_models_collaboration::events_payloads::reaction::{
    ReactionAddEncryptedPayloadPlaintext, ReactionRemoveEncryptedPayloadPlaintext,
    ReactionRemovePayload,
};
use arkret_models_crypto::encrypted_envelope::{
    EncryptedEnvelope, EncryptedEnvelopeEncryptionContext, EncryptedEnvelopeRoutingContext,
};
use arkret_schema_conformance::spec_json_artifact;
use arkret_wire::{EventId, MessageId};

fn payload() -> ReactionPayload {
    // The formal KAT supplies valid envelope metadata. This test does not
    // claim that a modified KAT ciphertext is a native accepted Reaction.
    let fixture = spec_json_artifact("fixtures/content-history-fixture.json").unwrap();
    let mut envelope: EncryptedEnvelope =
        serde_json::from_value(fixture["kat"]["envelope"].clone()).unwrap();
    let event = EventId::from_digest(DigestSuite::Sha256, [7; 32]);
    let message = MessageId::from_event_id(&event);
    let key = base64url_encode([7; 32]);
    let EncryptedEnvelopeEncryptionContext::EpochContent {
        routing_context, ..
    } = &mut envelope.encryption_context;
    *routing_context = Some(EncryptedEnvelopeRoutingContext {
        target_ref: message.clone(),
        routing_tag: key.clone(),
    });
    ReactionPayload {
        target_ref: message.to_string(),
        key,
        annotation: None,
        encrypted_payload: Some(envelope),
    }
}

fn rejects_typed_and_wire(payload: ReactionPayload) {
    assert!(payload.validate().is_err());
    let wire = serde_json::to_value(payload).unwrap();
    assert!(serde_json::from_value::<ReactionPayload>(wire).is_err());
}

#[test]
fn encrypted_reaction_binds_the_key_and_exact_message_id() {
    let payload = payload();
    payload.validate().unwrap();
    let envelope = payload.encrypted_payload.as_ref().unwrap();
    let routing = envelope.encryption_context.routing_context().unwrap();
    assert_eq!(payload.target_ref.as_str(), routing.target_ref.as_str());
    assert_eq!(
        MessageId::new(payload.target_ref.as_str()).unwrap(),
        routing.target_ref
    );
    let wire = serde_json::to_value(&payload).unwrap();
    let decoded: ReactionPayload = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), wire);

    let mut substituted_event_id = wire;
    substituted_event_id["encrypted_payload"]["encryption_context"]["routing_context"]["target_ref"] =
        serde_json::json!(routing.target_ref.event_id());
    assert!(serde_json::from_value::<ReactionPayload>(substituted_event_id).is_err());

    let plaintext: ReactionAddEncryptedPayloadPlaintext =
        serde_json::from_value(serde_json::json!({
            "key": "👍",
            "annotation": "ship it"
        }))
        .unwrap();
    plaintext
        .validate_for_event_kind(&arkret_wire::EventKind::ReactionAdd, &payload.key)
        .unwrap();
}

#[test]
fn encrypted_reaction_rejects_a_different_individually_valid_outer_key() {
    let mut payload = payload();
    payload.key = base64url_encode([8; 32]);
    rejects_typed_and_wire(payload);
}

#[test]
fn encrypted_reaction_rejects_a_different_individually_valid_message_target() {
    let mut payload = payload();
    let event = EventId::from_digest(DigestSuite::Sha256, [8; 32]);
    payload.target_ref = MessageId::from_event_id(&event).to_string();
    rejects_typed_and_wire(payload);
}

#[test]
fn encrypted_reaction_add_and_remove_only_accept_json_envelopes() {
    let add = payload();
    add.validate().unwrap();
    ReactionRemovePayload::from(add.clone()).validate().unwrap();
    for content_type in ["text/plain", "application/vnd.arkret.reaction+json"] {
        let mut bad = add.clone();
        bad.encrypted_payload.as_mut().unwrap().content_type = content_type.to_owned();
        let remove = ReactionRemovePayload::from(bad.clone());
        assert!(remove.validate().is_err());
        assert!(
            serde_json::from_value::<ReactionRemovePayload>(serde_json::to_value(remove).unwrap())
                .is_err()
        );
        rejects_typed_and_wire(bad);
    }
}

#[test]
fn encrypted_reaction_requires_the_route_and_valid_envelope_metadata() {
    let mut missing_route = payload();
    let EncryptedEnvelopeEncryptionContext::EpochContent {
        routing_context, ..
    } = &mut missing_route
        .encrypted_payload
        .as_mut()
        .unwrap()
        .encryption_context;
    *routing_context = None;
    rejects_typed_and_wire(missing_route);

    let mut malformed = payload();
    malformed
        .encrypted_payload
        .as_mut()
        .unwrap()
        .ciphertext
        .clear();
    rejects_typed_and_wire(malformed);
}

#[test]
fn plaintext_reaction_does_not_require_encrypted_routing_metadata() {
    let mut payload = payload();
    payload.encrypted_payload = None;
    payload.key = "like".to_owned();
    payload.annotation = Some("plain annotation".to_owned());
    payload.validate().unwrap();
    let wire = serde_json::to_value(payload).unwrap();
    serde_json::from_value::<ReactionPayload>(wire).unwrap();
}

#[test]
fn reaction_annotation_rejects_explicit_null_instead_of_normalizing_to_absence() {
    let mut wire = serde_json::to_value(payload()).unwrap();
    wire["annotation"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<ReactionPayload>(wire).is_err());
}

#[test]
fn reaction_encrypted_payload_rejects_explicit_null_instead_of_becoming_plaintext() {
    let mut wire = serde_json::to_value(payload()).unwrap();
    wire["encrypted_payload"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<ReactionPayload>(wire).is_err());
}

#[test]
fn remove_keeps_encrypted_self_exact_self_and_moderation_distinct() {
    use arkret_wire::{AccountId, ActorId};
    use serde_json::{from_value, json};

    let payload = payload();
    let mut wire = serde_json::to_value(&payload).unwrap();
    let ordinary = from_value::<ReactionRemovePayload>(wire.clone()).unwrap();
    assert!(ordinary.expected_reaction_event_id.is_none());
    assert!(ordinary.reaction_actor_id.is_none());
    let actor = ActorId::account(AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    ));
    wire["reaction_actor_id"] = json!(actor);
    assert!(from_value::<ReactionRemovePayload>(wire.clone()).is_err());
    wire.as_object_mut().unwrap().remove("encrypted_payload");
    assert!(from_value::<ReactionRemovePayload>(wire.clone()).is_err());
    let add = EventId::from_digest(DigestSuite::Sha256, [11; 32]);
    wire["expected_reaction_event_id"] = json!(add);
    let moderated = from_value::<ReactionRemovePayload>(wire.clone()).unwrap();
    assert_eq!(moderated.reaction_actor_id, Some(actor));
    wire.as_object_mut().unwrap().remove("reaction_actor_id");
    let exact = from_value::<ReactionRemovePayload>(wire.clone()).unwrap();
    assert_eq!(exact.expected_reaction_event_id, Some(add));
    assert_eq!(exact.target_ref, payload.target_ref);
    assert_eq!(exact.key, payload.key);
    for field in ["annotation", "encrypted_payload"] {
        let mut invalid = wire.clone();
        invalid[field] = if field == "annotation" {
            json!("unexpected")
        } else {
            json!(payload.encrypted_payload)
        };
        assert!(from_value::<ReactionRemovePayload>(invalid).is_err());
    }
}

#[test]
fn reaction_plaintext_restricts_hints_to_remove_and_rejects_route_tags() {
    use arkret_wire::EventKind;
    use serde_json::{from_value, json};

    let route = base64url_encode([7; 32]);
    let ids: Vec<_> = (0..129)
        .map(|n| EventId::from_digest(DigestSuite::Sha256, [n; 32]))
        .collect();
    let valid: ReactionRemoveEncryptedPayloadPlaintext = from_value(json!({
        "key":"like", "remove_add_event_ids": &ids[..128]
    }))
    .unwrap();
    assert!(
        from_value::<ReactionAddEncryptedPayloadPlaintext>(serde_json::to_value(&valid).unwrap())
            .is_err()
    );
    valid
        .validate_for_event_kind(&EventKind::ReactionRemove, &route)
        .unwrap();
    for kind in [EventKind::ReactionAdd, EventKind::MessageCreate] {
        assert!(valid.validate_for_event_kind(&kind, &route).is_err());
    }
    for invalid in [
        json!({"key":"like", "extra":true}),
        json!({"key":"like", "annotation":null}),
        json!({"key":"like", "remove_add_event_ids":null}),
        json!({"key":"like", "remove_add_event_ids":[]}),
        json!({"key":"like", "remove_add_event_ids":[ids[0], ids[0]]}),
        json!({"key":"like", "remove_add_event_ids":ids}),
        json!({"key":"e\u{301}"}),
        json!({"key":route}),
    ] {
        assert!(from_value::<ReactionAddEncryptedPayloadPlaintext>(invalid.clone()).is_err());
        assert!(from_value::<ReactionRemoveEncryptedPayloadPlaintext>(invalid).is_err());
    }
}
