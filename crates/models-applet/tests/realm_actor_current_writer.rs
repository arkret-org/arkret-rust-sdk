//! A selector can only use the original that produced that Bot at that Realm.
use arkret_models_applet::validate_realm_actor_current_writer;
use arkret_wire::{ActorId, CurrentSelector, Event, EventId, RealmActorId, RealmId, ScopeRef};

#[test]
fn creation_derives_its_only_current_selector() {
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
    let event: Event = serde_json::from_value(input).unwrap();
    let realm = event.require_realm_id().unwrap();
    let selector = |realm_id, id: &EventId| CurrentSelector::RealmActorState {
        actor_id: ActorId::realm(RealmActorId::from_creation(realm_id, id)),
    };
    validate_realm_actor_current_writer(&selector(realm.clone(), &event.event_id), &event).unwrap();
    let other = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [54; 32]);
    assert!(validate_realm_actor_current_writer(&selector(realm.clone(), &other), &event).is_err());
    assert!(
        validate_realm_actor_current_writer(
            &selector(RealmId::from_event_id(&other), &event.event_id),
            &event
        )
        .is_err()
    );
    let current = selector(realm.clone(), &event.event_id);
    let mut foreign = event;
    foreign.scope_ref = ScopeRef::Realm { realm_id: realm };
    assert!(validate_realm_actor_current_writer(&current, &foreign).is_err());
}
