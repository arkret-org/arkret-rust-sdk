use std::str::FromStr;

use super::*;

#[test]
fn ghost_actor_is_a_closed_keyless_identity() {
    let event_id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [17; 32]);
    let realm_id = RealmId::from_event_id(&event_id);
    let ghost_id = RealmGhostId::from_creation(realm_id, &event_id);
    let actor = ActorId::ghost(ghost_id.clone());
    let wire = serde_json::to_value(&actor).unwrap();
    assert_eq!(
        wire,
        serde_json::to_value(GhostActorId::new(ghost_id)).unwrap()
    );
    assert_eq!(
        serde_json::from_value::<ActorId>(wire.clone()).unwrap(),
        actor
    );
    assert!(actor.signing_principal_id().is_none());
    assert!(actor.require_signing_principal_id().is_err());
    assert!(actor.fixed_route_service_id().is_none());
    let mut forged = wire;
    forged["realm_ghost_id"]["principal_id"] = serde_json::json!("ak:did_core:web:forged.example");
    assert!(serde_json::from_value::<ActorId>(forged).is_err());
}

#[test]
fn realm_actor_is_bound_to_realm_and_has_no_fixed_station_route() {
    let input = serde_json::json!({
        "kind": "realm",
        "realm_actor_id": {
            "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
            "principal_id": "ak:did_core:webvh:zRealmActorFixture"
        }
    });
    let actor: ActorId = serde_json::from_value(input.clone()).unwrap();
    actor.validate().unwrap();
    assert_eq!(serde_json::to_value(&actor).unwrap(), input);
    assert!(actor.fixed_route_service_id().is_none());
    assert!(actor.as_account_id().is_none());
    assert_eq!(
        actor.signing_principal_id(),
        Some(&actor.as_realm_actor_id().unwrap().principal_id)
    );
    let other = RealmActorId::new(
        RealmId::new("ak:realm:AUD2WOhX-Xh47vBHtRJPMRfXRQXGiOWQqOrJGJnE8CaI").unwrap(),
        actor.as_realm_actor_id().unwrap().principal_id.clone(),
    )
    .unwrap();
    assert_ne!(
        actor.canonical_bytes().unwrap(),
        ActorId::realm(other).canonical_bytes().unwrap()
    );
    for field in ["station_id", "account_id"] {
        let mut bad = input.clone();
        bad["realm_actor_id"][field] = serde_json::json!("ak:did_core:web:station.example");
        assert!(serde_json::from_value::<ActorId>(bad).is_err());
    }
    let mut bad = input;
    bad["realm_actor_id"]["principal_id"] = serde_json::json!("ak:did_core:web:station.example");
    assert!(serde_json::from_value::<ActorId>(bad).is_err());
}

#[test]
fn station_actor_identity_is_independent_of_principal_classification() {
    let principal = DidCoreId::new("ak:did_core:web:agent.example").unwrap();
    let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let account = AccountId::new(principal.clone(), station.clone());
    let actor = ActorId::account(account.clone());
    let value = serde_json::json!({"kind": "account", "account_id": account});
    assert_eq!(serde_json::to_value(&actor).unwrap(), value);
    assert_eq!(serde_json::from_value::<ActorId>(value).unwrap(), actor);
    assert_eq!(actor.as_account_id(), Some(&account));
    assert_eq!(actor.signing_principal_id(), Some(&principal));
    assert_eq!(actor.fixed_route_service_id(), Some(&station));
    assert_ne!(actor, ActorId::service(principal.clone()));
    assert_ne!(
        actor,
        ActorId::account(AccountId::new(
            principal,
            DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
        ))
    );
}

#[test]
fn actor_identity_rejects_removed_variant_and_incomplete_account_shapes() {
    let principal = "ak:did_core:web:agent.example";
    let station = "ak:did_core:web:station.example";
    for value in [
        serde_json::json!({"kind": "hosted_principal", "principal_id": principal, "station_id": station}),
        serde_json::json!({"kind": "account", "principal_id": principal, "station_id": station}),
        serde_json::json!({"kind": "account", "account_id": {"principal_id": principal}}),
        serde_json::json!({"kind": "account", "account_id": {"principal_id": principal, "station_id": station}, "actor_kind": "agent"}),
    ] {
        assert!(serde_json::from_value::<ActorId>(value).is_err());
    }
}

#[test]
fn receipt_scope_checks_the_target_kind() {
    let event = EventId::from_digest(canonical::DigestSuite::Sha256, [7; 32]);
    let message = MessageId::from_event_id(&event);
    let strand = StrandId::from_event_id(&event);
    assert!(
        ReadReceiptScope::thread(message.as_str())
            .validate()
            .is_ok()
    );
    assert!(
        ReadReceiptScope::thread(strand.as_str())
            .validate()
            .is_err()
    );
}

#[test]
fn receipt_scope_requires_an_explicit_strand_track_selection() {
    let event = EventId::from_digest(canonical::DigestSuite::Sha256, [7; 32]);
    let strand = StrandId::from_event_id(&event);
    let all = ReadReceiptScope::strand(strand.as_str(), None::<String>);
    let wire = serde_json::to_value(&all).unwrap();
    assert_eq!(wire["track_scope"], "all");
    assert_eq!(
        serde_json::from_value::<ReadReceiptScope>(wire.clone()).unwrap(),
        all
    );
    let mut ambiguous = wire.clone();
    ambiguous["track_name"] = serde_json::json!("discussion");
    assert!(serde_json::from_value::<ReadReceiptScope>(ambiguous).is_err());
    let mut missing = wire;
    missing.as_object_mut().unwrap().remove("track_scope");
    assert!(serde_json::from_value::<ReadReceiptScope>(missing).is_err());
}

#[test]
fn discoverability_tokens_are_closed_and_round_trip() {
    let tokens = [
        "public",
        "listed",
        "restricted",
        "unlisted",
        "invite_only",
        "secret",
    ];
    assert_eq!(Discoverability::ALL.map(Discoverability::as_str), tokens);
    for (value, token) in Discoverability::ALL.into_iter().zip(tokens) {
        assert_eq!(Discoverability::from_str(token), Ok(value));
        assert_eq!(serde_json::to_value(value).unwrap(), token);
    }
    assert!(Discoverability::from_str("private").is_err());
}
