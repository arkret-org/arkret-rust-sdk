use arkret_models_identity::{
    AccountMaterializedProfile, ActorProfile, ActorProfileDefinition,
};
use arkret_schema_conformance::default_spec_artifacts_dir;
use serde_json::{Value, json};

#[test]
fn account_projection_keeps_the_principal_and_distinguishes_realm_profiles() {
    let artifacts = default_spec_artifacts_dir().unwrap();
    let fixture: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("fixtures/content-history-fixture.json")).unwrap(),
    )
    .unwrap();
    let value = json!({
        "principal_id":"ak:did_core:webvh:z6mkfixture", "actor_kind":"user",
        "display_name":"Public name"
    });
    let definition: ActorProfileDefinition = serde_json::from_value(value.clone()).unwrap();
    definition.validate().unwrap();
    assert_eq!(serde_json::to_value(&definition).unwrap(), value);
    let realm: arkret_wire::RealmId =
        serde_json::from_value(fixture["kat"]["outer_event"]["scope_ref"]["realm_id"].clone())
            .unwrap();
    let id = arkret_wire::ActorProfileId::from_event_id(
        &serde_json::from_value(fixture["kat"]["root_context"]["genesis_event_id"].clone())
            .unwrap(),
    );
    let profile = ActorProfile::materialize_create(
        definition.clone(),
        id.clone(),
        realm.clone(),
        arkret_canonical::Timestamp::now(),
    )
    .unwrap();
    let profile = AccountMaterializedProfile::new(profile).unwrap();
    assert_eq!(profile.display_name, definition.display_name);
    assert_eq!(profile.principal_id, definition.principal_id);
    let mut realm_definition = definition;
    realm_definition.principal_id = None;
    realm_definition.actor_kind = arkret_wire::ActorKind::Bot;
    realm_definition.actor_id = Some(
        serde_json::from_value(json!({
            "kind":"realm", "realm_actor_id":{
                "realm_id":realm,
                "bot_id":"ak:bot:AQ4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4O"
            }
        }))
        .unwrap(),
    );
    let realm_profile = ActorProfile::materialize_create(
        realm_definition,
        id,
        realm,
        arkret_canonical::Timestamp::now(),
    )
    .unwrap();
    assert!(AccountMaterializedProfile::new(realm_profile).is_err());
}
