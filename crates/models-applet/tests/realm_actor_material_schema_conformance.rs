//! Exact material discriminators and canonical request digests follow the formal artifacts.

use arkret_models_applet::applet::{
    AccountRealmMaterialRequest, PeerAccountRealmMaterialRequest,
    PeerRealmActorMaterialRequestBody, RealmActorMaterialRequestBody,
    RealmActorMaterialResponseBody, RealmGhostMaterialRequestBody,
};
use arkret_schema_conformance::{schema_registry_from_spec_artifacts, spec_json_artifact};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn round_trip<T: Serialize + DeserializeOwned>(value: &Value) -> T {
    let typed: T = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&typed).unwrap(), *value);
    typed
}

fn legacy_requests(request: &Value) -> Vec<Value> {
    let mut replaced = request.clone();
    let fields = replaced.as_object_mut().unwrap();
    let kind = fields.remove("material_kind").unwrap();
    fields.insert("purpose".into(), kind);
    let mut variants = vec![replaced];
    for key in ["purpose", "result", "outcome"] {
        let mut extra = request.clone();
        extra[key] = request["material_kind"].clone();
        variants.push(extra);
    }
    variants
}

#[test]
fn self_and_peer_material_use_only_the_registered_kind_and_preserve_request_digests() {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema = spec_json_artifact("schemas/realm-actor-material.schema.json").unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    for (id, fragment) in [
        (
            "test:material-self",
            "#/$defs/realm_actor_material_request_body",
        ),
        (
            "test:material-peer",
            "#/$defs/peer_realm_actor_material_request_body",
        ),
    ] {
        registry
            .register_fragment(id, schema.clone(), fragment)
            .unwrap();
    }

    let actor_fixture =
        spec_json_artifact("fixtures/realm-actor-signature-kat-fixture.json").unwrap();
    let actor_case = actor_fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["context"] == "ak.realm_actor_material_signature.v1")
        .unwrap();
    let signed_input = &actor_case["unsigned_projection"];
    let entry = &signed_input["material"]["entries"][0];
    let actor_current = json!({
        "material_kind": "current",
        "actor_id": signed_input["actor_id"],
        "request_nonce": signed_input["request_nonce"],
        "selectors": [entry["current_state"]["selector"]],
    });
    let request: RealmActorMaterialRequestBody = round_trip(&actor_current);
    assert_eq!(
        arkret_canonical::canonical_sha256(&request).unwrap(),
        signed_input["request_digest"].as_str().unwrap()
    );
    let actor_event = json!({
        "material_kind": "event",
        "actor_id": signed_input["actor_id"],
        "request_nonce": signed_input["request_nonce"],
        "target": entry["source_ref"],
    });
    let actor_status = json!({
        "material_kind": "request_status",
        "actor_id": signed_input["actor_id"],
        "request_nonce": signed_input["request_nonce"],
        "target_request_digest": signed_input["request_digest"],
    });
    let ghost_fixture =
        spec_json_artifact("fixtures/lightweight-ghost-admission-audit-fixture.json").unwrap();
    let account = &ghost_fixture["audit_context"]["requester"]["account_id"];

    for (request, actor) in [
        (&actor_current, true),
        (&actor_event, true),
        (&actor_status, true),
        (&ghost_fixture["audit_requests"]["current"], false),
        (&ghost_fixture["audit_requests"]["event"], false),
    ] {
        registry
            .validate_value("test:material-self", request)
            .unwrap();
        let peer = json!({"requester_account_id": account, "request": request});
        registry
            .validate_value("test:material-peer", &peer)
            .unwrap();
        let self_request: AccountRealmMaterialRequest = round_trip(request);
        self_request.validate().unwrap();
        let peer_request: PeerAccountRealmMaterialRequest = round_trip(&peer);
        peer_request.request.validate().unwrap();
        assert_eq!(
            arkret_canonical::canonical_sha256(&self_request).unwrap(),
            arkret_canonical::canonical_sha256(&peer_request.request).unwrap()
        );
        if actor {
            let typed: PeerRealmActorMaterialRequestBody = round_trip(&peer);
            typed
                .validate_source(&typed.requester_account_id.station_id)
                .unwrap();
        }

        for legacy in legacy_requests(request) {
            let legacy_peer = json!({"requester_account_id": account, "request": legacy});
            assert!(
                registry
                    .validate_value("test:material-self", &legacy)
                    .is_err()
            );
            assert!(
                registry
                    .validate_value("test:material-peer", &legacy_peer)
                    .is_err()
            );
            assert!(serde_json::from_value::<AccountRealmMaterialRequest>(legacy.clone()).is_err());
            assert!(
                serde_json::from_value::<PeerAccountRealmMaterialRequest>(legacy_peer.clone())
                    .is_err()
            );
            if actor {
                assert!(serde_json::from_value::<RealmActorMaterialRequestBody>(legacy).is_err());
                assert!(
                    serde_json::from_value::<PeerRealmActorMaterialRequestBody>(legacy_peer)
                        .is_err()
                );
            } else {
                assert!(serde_json::from_value::<RealmGhostMaterialRequestBody>(legacy).is_err());
            }
        }
    }

    // The response already uses the registered discriminator and material key:
    // do not let an old response tag or payload key become an alternate shape.
    let mut response = signed_input.clone();
    response["signature"] = actor_case["signature"].clone();
    let typed: RealmActorMaterialResponseBody = serde_json::from_value(response.clone()).unwrap();
    assert_eq!(
        typed.request_digest.as_str(),
        signed_input["request_digest"].as_str().unwrap()
    );
    for (registered, legacy) in [
        ("material_kind", "purpose"),
        ("material", "result"),
        ("material", "outcome"),
    ] {
        let mut stale = response.clone();
        let fields = stale.as_object_mut().unwrap();
        let value = fields.remove(registered).unwrap();
        fields.insert(legacy.to_owned(), value);
        assert!(serde_json::from_value::<RealmActorMaterialResponseBody>(stale).is_err());
    }
}

#[test]
fn endpoint_signing_key_is_a_bare_device_key_did() {
    let fixture = spec_json_artifact("fixtures/event-acceptance-fixture.json").unwrap();
    let event = fixture["event_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["input"]["kind"] == "ak.realm.actor.create")
        .unwrap();
    let mut endpoint = event["input"]["payload"]["active_endpoint_keys"][0].clone();
    let _: arkret_models_applet::RealmActorEndpointKey = round_trip(&endpoint);
    for invalid in [
        "did:web:station.example",
        "did:key:z6Mkabc#key",
        "did:key:z0",
    ] {
        endpoint["device_public_key_did"] = json!(invalid);
        assert!(
            serde_json::from_value::<arkret_models_applet::RealmActorEndpointKey>(endpoint.clone())
                .is_err()
        );
    }
}
