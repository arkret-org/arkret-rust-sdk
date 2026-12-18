use arkret_models_identity::{
    AccountMaterializedProfile, ActorProfile, ActorProfileDefinition, PrivateProfileFields,
};
use arkret_schema_conformance::{default_spec_artifacts_dir, schema_registry_from_spec_artifacts};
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
                "principal_id":"ak:did_core:webvh:z6mkfixture"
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

#[test]
fn private_plaintext_requires_the_closed_wrapper_and_profile_text_bounds() {
    let artifacts = default_spec_artifacts_dir().unwrap();
    let registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema = arkret_wire::SchemaId::PRIVATE_PROFILE_FIELDS_V1;
    for value in [
        json!({"profile_fields":{}}),
        json!({"profile_fields":{"biography":"private"}}),
    ] {
        registry.validate_value(schema, &value).unwrap();
        let decoded: PrivateProfileFields = serde_json::from_value(value.clone()).unwrap();
        decoded.validate().unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    }
    for value in [
        json!({}),
        json!({"profile_fields":{},"device_authorization":{}}),
    ] {
        assert!(registry.validate_value(schema, &value).is_err());
        assert!(serde_json::from_value::<PrivateProfileFields>(value).is_err());
    }
    let oversized = json!({"profile_fields":{"biography":"x".repeat(257)}});
    assert!(registry.validate_value(schema, &oversized).is_err());
    assert!(
        serde_json::from_value::<PrivateProfileFields>(oversized)
            .unwrap()
            .validate()
            .is_err()
    );
}
