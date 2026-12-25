//! Compare the SDK's typed read path with the published Agent and Sidecar schemas.
use arkret_models_collaboration::agent_operations::KeyState;
use arkret_models_collaboration::sidecar::{
    SidecarEventExchangeBinding, SidecarExchangeProjection,
};
use arkret_schema_conformance::{
    ProtocolSchemaRegistry, default_spec_artifacts_dir, schema_registry_from_spec_artifacts,
    spec_json_artifact,
};
use arkret_wire::{EventId, RealmId, StrandId};
use serde_json::{Value, json};

const KEY_STATE: &str = "test:agent-key-state";

fn registry() -> ProtocolSchemaRegistry {
    let mut registry =
        schema_registry_from_spec_artifacts(default_spec_artifacts_dir().unwrap()).unwrap();
    let doc = spec_json_artifact("schemas/agent-operations.schema.json").unwrap();
    registry
        .register_fragment(KEY_STATE, doc, "#/$defs/key_state")
        .unwrap();
    registry
}

fn check<T: serde::de::DeserializeOwned + serde::Serialize>(
    registry: &ProtocolSchemaRegistry,
    schema: &str,
    value: &Value,
    valid: bool,
    validate: fn(&T) -> arkret_wire::Result<()>,
) {
    let formal = registry.validate_value(schema, value);
    assert_eq!(formal.is_ok(), valid, "{schema}: {formal:?}, {value}");
    let typed = serde_json::from_value::<T>(value.clone());
    if valid {
        let model = typed.unwrap();
        validate(&model).unwrap();
        assert_eq!(serde_json::to_value(model).unwrap(), *value);
    } else if let Ok(model) = typed {
        assert!(
            validate(&model).is_err(),
            "unexpected SDK acceptance for {schema}: {value}"
        );
    }
}

fn active_state() -> Value {
    let fixture = spec_json_artifact("fixtures/agent-authority-evidence-fixture.json").unwrap();
    let state = &fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case_id"] == "pause_resume_lifecycle_accept")
        .unwrap()["evidence"]["state"];
    let event = &state["key_authorization_event"];
    let commit = &state["commits"][1];
    json!({
        "agent_id": state["authorization"]["agent_id"],
        "controller_account_id": event["executed_by"]["account_id"],
        "principal_control_realm_id": commit["stream_ref"]["realm_id"],
        "requested_scope": event["payload"]["agent_key_scope"],
        "active_authorizations": [{
            "key_id": event["payload"]["key_id"],
            "verification_method": event["payload"]["public_key"]["verification_method"],
            "authorized_event_id": event["event_id"]
        }],
        "current_signer_evidence": {
            "authenticated_signer_evidence": fixture["cases"].as_array().unwrap().iter().find(|row| row["case_id"] == "genesis_lifecycle_accept").unwrap()["authenticated_signer_evidence"]
        },
        "current_key_authorization": {"event": event, "commit": commit},
        "control_commit_id": commit["commit_id"]
    })
}

#[test]
fn key_state_requires_both_original_and_evidence_exactly_for_nonempty_authorizations() {
    let registry = registry();
    let active = active_state();
    let check_state = |value: &Value, valid| {
        check(
            &registry,
            KEY_STATE,
            value,
            valid,
            KeyState::validate_signer_evidence_delivery,
        )
    };
    for (list, has_keys) in [
        (None, false),
        (Some(json!([])), false),
        (Some(active["active_authorizations"].clone()), true),
    ] {
        for original in [false, true] {
            for evidence in [false, true] {
                let mut state = active.clone();
                let fields = state.as_object_mut().unwrap();
                if let Some(list) = &list {
                    fields.insert("active_authorizations".into(), list.clone());
                } else {
                    fields.remove("active_authorizations");
                }
                if !original {
                    fields.remove("current_key_authorization");
                }
                if !evidence {
                    fields.remove("current_signer_evidence");
                }
                check_state(&state, original == has_keys && evidence == has_keys);
            }
        }
    }
    for (key, value) in [
        (
            "authorized_event_id",
            active["active_authorizations"][0]["authorized_event_id"].clone(),
        ),
        (
            "authorized_verification_method",
            active["active_authorizations"][0]["verification_method"].clone(),
        ),
        (
            "authorized_public_key_digest",
            json!(format!("sha256:{}", "ab".repeat(32))),
        ),
        ("current_signer_evidence", Value::Null),
        ("current_key_authorization", Value::Null),
        ("active_authorizations", Value::Null),
    ] {
        let mut invalid = active.clone();
        invalid[key] = value;
        check_state(&invalid, false);
    }
}

#[test]
fn current_signer_evidence_and_active_dot_must_match_the_original() {
    let active = active_state();
    let registry = registry();
    let fixture = spec_json_artifact("fixtures/agent-authority-evidence-fixture.json").unwrap();
    let genesis = &fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case_id"] == "pause_resume_lifecycle_accept")
        .unwrap()["evidence"]["state"]["commits"][0];
    for (path, replacement) in [
        (
            "/active_authorizations/0/authorized_event_id",
            json!(event(42)),
        ),
        (
            "/current_signer_evidence/authenticated_signer_evidence/authority_commit_id",
            genesis["commit_id"].clone(),
        ),
        ("/current_key_authorization/commit", genesis.clone()),
    ] {
        let mut mismatch = active.clone();
        *mismatch.pointer_mut(path).unwrap() = replacement;
        // All members remain well formed. Only the SDK checks their relationships.
        registry.validate_value(KEY_STATE, &mismatch).unwrap();
        let state: KeyState = serde_json::from_value(mismatch).unwrap();
        assert!(state.validate_signer_evidence_delivery().is_err(), "{path}");
    }
}

fn event(byte: u8) -> EventId {
    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32])
}

#[test]
fn request_and_projection_agree_on_the_optional_source_event_and_its_track() {
    let registry = registry();
    let active = active_state();
    let agent = &active["agent_id"];
    let strand = StrandId::from_event_id(&event(3));
    let track = json!({"realm_id":RealmId::from_event_id(&event(1)), "strand_id":strand, "track_name":"main"});
    let hlc = "0198ff000000-0001-0a0b0c0d";
    let exchange_handle = "exchange-fixture-0000001";
    let order = "order-1";
    let mut bad_track = track.clone();
    bad_track["track_name"] = json!("not valid");
    for (id, order_key, mut context, valid) in [
        (exchange_handle, order, json!({}), true),
        (
            exchange_handle,
            order,
            json!({"source_track_ref":track}),
            true,
        ),
        (
            exchange_handle,
            order,
            json!({"source_track_ref":track,"source_event_id":event(6)}),
            true,
        ),
        (
            exchange_handle,
            order,
            json!({"source_event_id":event(6)}),
            false,
        ),
        (
            exchange_handle,
            order,
            json!({"source_track_ref":Value::Null}),
            false,
        ),
        (
            exchange_handle,
            order,
            json!({"source_track_ref":bad_track}),
            false,
        ),
        (
            exchange_handle,
            order,
            json!({"source_track_ref":track,"source_event_id":Value::Null}),
            false,
        ),
        (
            exchange_handle,
            order,
            json!({"source_track_ref":track,"source_checkpoint_anchor_id":event(6)}),
            false,
        ),
        ("too-short", order, json!({}), false),
        (exchange_handle, "invalid order key", json!({}), false),
    ] {
        context["source_hlc"] = json!(hlc);
        context["client_order_key"] = json!(order_key);
        context["addressed_agent_ids"] = json!([agent]);
        let binding = json!({
            "schema":"ak.schema.sidecar_event_exchange_binding.v1",
            "exchange_handle":id,
            "role":"request", "request_context":context
        });
        let mut projection = json!({
            "schema":"ak.schema.sidecar_exchange_projection.v1",
            "exchange_handle":binding["exchange_handle"],
            "controller_account_id":active["controller_account_id"],
            "realm_id":RealmId::from_event_id(&event(2)),
            "strand_id":strand, "coordinator_agent_id":agent,
            "coordinator_assignment_event_id":event(4),
            "participating_agent_ids":[agent], "private_request_event_id":event(4),
            "user_facing_response_event_ids":[], "status":"delivered",
            "folded_checkpoint":{"event_ids":[event(4)],"event_set_digest":format!("sha256:{}", "ab".repeat(32)), "max_hlc":hlc}
        });
        projection
            .as_object_mut()
            .unwrap()
            .extend(context.as_object().unwrap().clone());
        check(
            &registry,
            binding["schema"].as_str().unwrap(),
            &binding,
            valid,
            SidecarEventExchangeBinding::validate_shape,
        );
        check(
            &registry,
            projection["schema"].as_str().unwrap(),
            &projection,
            valid,
            SidecarExchangeProjection::validate_shape,
        );
    }
}
