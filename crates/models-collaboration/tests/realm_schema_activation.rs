use arkret_models_collaboration::objects::realm::Realm;
use arkret_models_kernel::governance::realm_lifecycle::RealmSchemaPayload;
use arkret_wire::{AccountId, ActorId, DidCoreId, RealmId, SchemaId, TrustDomainId};
use serde_json::json;

#[test]
fn realm_activation_is_closed_at_creation_and_revalidated_on_restore() {
    let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let mut realm = Realm::new(
        RealmId::new("ak:realm:AWdkiR5jlnGgdx6sVlaEmGK5CATkDmi21Mn8gxnUmrZe").unwrap(),
        "Schema activation",
        ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            station.clone(),
        )),
        TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        station,
    );
    assert_eq!(realm.schema_refs, [SchemaId::RealmV1]);
    let purpose = realm.purpose.clone();
    let core = "ak.schema.realm.v1";
    let extra = "ak.schema.space.v1";
    for refs in [vec![core, extra], vec![core]] {
        let update: RealmSchemaPayload =
            serde_json::from_value(json!({"schema_refs": refs})).unwrap();
        realm.schema_refs = update.schema_refs;
        let wire = serde_json::to_value(&realm).unwrap();
        let restored: Realm = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(wire["schema_refs"], json!(refs));
        assert_eq!(restored.purpose, purpose);
        for invalid in [
            vec![extra],
            vec![core, core],
            vec![core, "ak.schema.unregistered_test_only.v1"],
        ] {
            let mut bad = wire.clone();
            bad["schema_refs"] = json!(invalid);
            assert!(serde_json::from_value::<Realm>(bad).is_err());
            assert!(
                serde_json::from_value::<RealmSchemaPayload>(json!({"schema_refs":invalid}))
                    .is_err()
            );
        }
    }
}
