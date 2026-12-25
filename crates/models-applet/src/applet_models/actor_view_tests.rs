#[test]
fn applet_protocol_external_ref_rejects_invalid_input_and_mutated_output() {
    let mut value = serde_json::json!({"protocol":"s_2.x-y","external_id":"room"});
    let mut reference = serde_json::from_value::<super::ExternalRef>(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&reference).unwrap(), value);
    for invalid in ["", "a\n", "Mixed", "a/b", &"a".repeat(65)] {
        value["protocol"] = serde_json::json!(invalid);
        assert!(serde_json::from_value::<super::ExternalRef>(value.clone()).is_err());
        reference.protocol = invalid.into();
        assert!(serde_json::to_value(&reference).is_err());
    }
}

use arkret_wire::{AccountId, SchemaId};
use serde_json::json;

use super::*;

#[test]
fn ghost_lookup_preserves_exact_tuple_and_closed_presence() {
    let query = AppletGhostLookupQuery {
        applet_id: "ak:applet:01904100-0000-7000-8000-000000000001"
            .parse()
            .unwrap(),
        realm_id: RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [7; 32],
        )),
        protocol: "slack".into(),
        external_instance_id: "T".into(),
        external_id: "用".repeat(256),
    };
    let actor = arkret_wire::GhostActorId::new(arkret_wire::RealmGhostId::from_creation(
        query.realm_id.clone(),
        &EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [8; 32]),
    ));
    let response = AppletGhostLookupResponseBody {
        status: Some(arkret_models_kernel::events_payloads::realm::RealmGhostStatus::Paused),
        exists: true,
        actor_id: Some(actor),
        external_ref: Some(query.external_ref()),
    };
    response.validate_for_query(&query).unwrap();
    let source = arkret_models_kernel::events_payloads::realm::GhostExternalRef {
        protocol: query.protocol.clone(),
        external_instance_id: query.external_instance_id.clone(),
        external_user_id: query.external_id.clone(),
    };
    assert_eq!(query.external_ref(), GhostExternalTuple::from(&source));
    let decoded: AppletGhostLookupResponseBody =
        serde_json::from_value(serde_json::to_value(&response).unwrap()).unwrap();
    assert_eq!(decoded, response);
    let registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()
        .unwrap()
        .unwrap();
    registry
        .validate_value(
            &format!(
                "{}#/$defs/applet_ghost_lookup_query",
                SchemaId::APPLET_EDGE_OPERATIONS_V1
            ),
            &serde_json::to_value(&query).unwrap(),
        )
        .unwrap();
    registry
        .validate_value(
            &format!(
                "{}#/$defs/applet_ghost_lookup_response_body",
                SchemaId::APPLET_EDGE_OPERATIONS_V1
            ),
            &serde_json::to_value(&response).unwrap(),
        )
        .unwrap();
    let mut changed = response.clone();
    changed.exists = false;
    assert!(changed.validate_for_query(&query).is_err());
    let mut changed_query = query.clone();
    changed_query.external_id.push('x');
    assert!(response.validate_for_query(&changed_query).is_err());
    for field in ["actor_id", "external_ref"] {
        let mut raw = serde_json::to_value(&response).unwrap();
        raw[field] = serde_json::Value::Null;
        assert!(serde_json::from_value::<AppletGhostLookupResponseBody>(raw).is_err());
    }
    for field in [
        "applet_id",
        "realm_id",
        "protocol",
        "external_instance_id",
        "external_id",
    ] {
        let mut raw = serde_json::to_value(&query).unwrap();
        raw.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<AppletGhostLookupQuery>(raw).is_err());
    }
    let mut bad = query.clone();
    bad.external_instance_id = "ak:realm:external".into();
    assert!(bad.validate().is_err());
    let mut no_status = response;
    no_status.status = None;
    assert!(no_status.validate_for_query(&query).is_err());
    let absent = AppletGhostLookupResponseBody {
        status: None,
        exists: false,
        actor_id: None,
        external_ref: None,
    };
    absent.validate_for_query(&query).unwrap();
}

#[test]
fn applet_view_existence_branches_are_closed() {
    for raw in [
        json!({"exists":true}),
        json!({"exists":false,"display_name":"hidden"}),
        json!({"exists":false,"external_ref":{"protocol":"slack","external_id":"x"}}),
    ] {
        assert!(serde_json::from_value::<AppletActorView>(raw).is_err());
    }
    let realm = "ak:realm:Adoyg50aOV537gzxNy87EOdUlHiIujznqwZcMLSGFmzg";
    for raw in [
        json!({"exists":true}),
        json!({"exists":false,"realm_id":realm}),
        json!({"exists":false,"title":"hidden"}),
        json!({"exists":true,"realm_id":realm,"external_ref":{"protocol":"slack","external_id":"C456"}}),
        json!({"exists":true,"realm_id":realm,"external_ref":{"protocol":"slack","external_instance_id":"","external_id":"C456"}}),
    ] {
        assert!(serde_json::from_value::<AppletRealmView>(raw).is_err());
    }
    for raw in [
        json!({"exists":false}),
        json!({"exists":true,"realm_id":realm}),
        json!({"exists":true,"realm_id":realm,"external_ref":{"protocol":"slack","external_instance_id":"T123","external_id":"C456"}}),
    ] {
        let view = serde_json::from_value::<AppletRealmView>(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(view).unwrap(), raw);
    }
}

#[test]
fn applet_actor_view_preserves_exact_realm_identity() {
    let registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()
        .unwrap()
        .expect("spec schema registry");
    let schema = format!(
        "{}#/$defs/applet_actor_view",
        SchemaId::APPLET_EDGE_OPERATIONS_V1
    );
    let principal = DidCoreId::new("ak:did_core:webvh:zbot").unwrap();
    let mut identities = std::collections::BTreeSet::new();
    for seed in [1, 2] {
        let realm = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [seed; 32],
        ));
        let actor = ActorId::realm(
            arkret_wire::RealmActorId::new(
                realm,
                arkret_wire::BotId::new("ak:bot:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB")
                    .unwrap(),
            )
            .unwrap(),
        );
        let value = json!({"exists":true,"actor_id":actor});
        registry.validate_value(&schema, &value).unwrap();
        let decoded: AppletActorView = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded.actor_id.as_ref(), Some(&actor));
        assert_eq!(serde_json::to_value(decoded).unwrap(), value);
        let request = json!({"actor_id":actor});
        serde_json::from_value::<AppletActorResolveRequestBody>(request).unwrap();
        assert!(identities.insert(actor));
    }
    for actor in [
        ActorId::service(principal.clone()),
        ActorId::account(AccountId::new(
            principal,
            DidCoreId::new("ak:did_core:webvh:zstation").unwrap(),
        )),
    ] {
        let value = json!({"exists":true,"actor_id":actor});
        assert!(registry.validate_value(&schema, &value).is_err());
        assert!(serde_json::from_value::<AppletActorView>(value).is_err());
        let request = json!({"actor_id":actor});
        assert!(serde_json::from_value::<AppletActorResolveRequestBody>(request).is_err());
    }
}
