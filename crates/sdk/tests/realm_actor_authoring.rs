#![cfg(feature = "extension-realm-actor")]

use arkret_identity::verify_realm_actor_creation_identity;
use arkret_models_applet::{
    RealmActorCreatePayload, RealmActorMaterialSignatureInput, RealmActorUpdatePayload,
};
use arkret_wire::{ActorId, Event, RealmActorId};
use serde_json::json;

fn creation() -> (Event, RealmActorCreatePayload) {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/event-acceptance-fixture.json")
            .unwrap();
    let input = fixture["event_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["input"]["kind"] == "ak.realm.actor.create")
        .unwrap()["input"]
        .clone();
    let event = serde_json::from_value(input.clone()).unwrap();
    let payload = serde_json::from_value(input["payload"].clone()).unwrap();
    (event, payload)
}

#[test]
fn endpoint_proof_binds_the_private_creation_and_expires_exclusively() {
    let (event, payload) = creation();
    let issued = event.created_at;
    verify_realm_actor_creation_identity(&payload, issued, issued).unwrap();
    assert!(verify_realm_actor_creation_identity(&payload, issued, payload.expires_at).is_err());
    let mut changed = payload.clone();
    changed.profile.display_name.push('x');
    assert!(verify_realm_actor_creation_identity(&changed, issued, issued).is_err());
    let mut duplicate = payload.clone();
    duplicate
        .active_endpoint_keys
        .push(payload.active_endpoint_keys[0].clone());
    assert!(verify_realm_actor_creation_identity(&duplicate, issued, issued).is_err());
    let identity = RealmActorId::from_creation(event.require_realm_id().unwrap(), &event.event_id);
    assert_eq!(identity.bot_id.event_id(), event.event_id);
    assert!(ActorId::realm(identity).signing_principal_id().is_none());
}

#[test]
fn transfer_is_closed_and_does_not_share_a_profile_update() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/realm-actor-signature-kat-fixture.json",
    )
    .unwrap();
    let case = &fixture["cases"][0];
    let mut input = case["unsigned_projection"].clone();
    input["new_service_acceptance_signature"] = case["signature"].clone();
    input["management_authorization_grant_id"] =
        json!("ak:grant:AQYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYG");
    let payload: RealmActorUpdatePayload = serde_json::from_value(input.clone()).unwrap();
    payload.validate().unwrap();
    assert_eq!(
        serde_json::to_value(payload.acceptance_transcript().unwrap()).unwrap(),
        case["unsigned_projection"]
    );
    for key in input.as_object().unwrap().keys() {
        let mut changed = input.clone();
        changed.as_object_mut().unwrap().remove(key);
        assert!(
            serde_json::from_value::<RealmActorUpdatePayload>(changed).is_err(),
            "{key}"
        );
    }
    input["profile"] = json!({"display_name":"other"});
    assert!(serde_json::from_value::<RealmActorUpdatePayload>(input).is_err());
}

#[test]
fn current_material_requires_its_exact_committed_source() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/realm-actor-signature-kat-fixture.json",
    )
    .unwrap();
    let case = &fixture["cases"][1];
    let mut input = case["unsigned_projection"].clone();
    let parse = |input| {
        serde_json::from_value::<RealmActorMaterialSignatureInput>(input)
            .unwrap()
            .into_signed(serde_json::from_value(case["signature"].clone()).unwrap())
    };
    parse(input.clone()).validate().unwrap();
    input["material"]["entry"]["source_ref"]["stream_position"] = json!(1);
    assert!(parse(input).validate().is_err());
}
