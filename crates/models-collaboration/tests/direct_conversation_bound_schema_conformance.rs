//! The single accepted binding preserves its original participant Event.

use std::fs;

use arkret_models_collaboration::events_payloads::DirectConversationBoundPayload;
use arkret_schema_conformance::schema_registry_from_spec_artifacts;
use serde_json::Value;

fn registry() -> arkret_schema_conformance::ProtocolSchemaRegistry {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &fs::read(artifacts.join("schemas/event-payload.schema.json")).unwrap(),
    )
    .unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    registry
        .register_fragment(
            "test:direct-conversation-bound",
            schema,
            "#/$defs/direct_conversation_bound_payload",
        )
        .unwrap();
    registry
}

fn fixture_payload() -> Value {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let fixture: Value = serde_json::from_slice(
        &fs::read(artifacts.join("fixtures/protocol-simplification-fixture.json")).unwrap(),
    )
    .unwrap();
    fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "single_binding_value")
        .unwrap()["instance"]["binding"]
        .clone()
}

#[test]
fn bound_payload_matches_formal_schema_and_rejects_derived_digest_on_wire() {
    let registry = registry();
    let payload = fixture_payload();
    registry
        .validate_value("test:direct-conversation-bound", &payload)
        .unwrap();
    let typed: DirectConversationBoundPayload = serde_json::from_value(payload.clone()).unwrap();
    typed.validate_shape().unwrap();
    assert_eq!(serde_json::to_value(typed).unwrap(), payload);

    let mut with_derived_digest = payload;
    with_derived_digest["binding_digest"] =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into();
    assert!(
        registry
            .validate_value("test:direct-conversation-bound", &with_derived_digest)
            .is_err()
    );
    assert!(serde_json::from_value::<DirectConversationBoundPayload>(with_derived_digest).is_err());
}

#[test]
fn bound_payload_required_fields_and_exact_pair_fail_closed() {
    let registry = registry();
    for field in [
        "pair_key",
        "unordered_participant_ids",
        "main_strand_id",
        "founding_unit_digest",
        "authorization_basis",
        "initial_exact_pair_group_state_event_id",
    ] {
        let mut missing = fixture_payload();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            registry
                .validate_value("test:direct-conversation-bound", &missing)
                .is_err(),
            "schema accepted missing {field}"
        );
        assert!(serde_json::from_value::<DirectConversationBoundPayload>(missing).is_err());
    }
    for field in ["realm_id", "created_at"] {
        let mut extra = fixture_payload();
        extra[field] = serde_json::json!(if field == "realm_id" {
            "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
        } else {
            "2026-09-16T00:00:00.000Z"
        });
        assert!(
            registry
                .validate_value("test:direct-conversation-bound", &extra)
                .is_err()
        );
        assert!(serde_json::from_value::<DirectConversationBoundPayload>(extra).is_err());
    }
    let mut duplicate = fixture_payload();
    duplicate["unordered_participant_ids"][1] = duplicate["unordered_participant_ids"][0].clone();
    assert!(
        registry
            .validate_value("test:direct-conversation-bound", &duplicate)
            .is_err()
    );
    let typed: DirectConversationBoundPayload = serde_json::from_value(duplicate).unwrap();
    assert!(typed.validate_shape().is_err());
}

fn binding_value_registry() -> arkret_schema_conformance::ProtocolSchemaRegistry {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    for document in ["event-payload.schema.json", "current-state.schema.json"] {
        let schema: Value =
            serde_json::from_slice(&fs::read(artifacts.join("schemas").join(document)).unwrap())
                .unwrap();
        registry.register_reference_document(schema).unwrap();
    }
    let schema: Value = serde_json::from_slice(
        &fs::read(artifacts.join("schemas/current-state.schema.json")).unwrap(),
    )
    .unwrap();
    registry
        .register_fragment(
            "test:direct-conversation-binding-value",
            schema,
            "#/$defs/direct_conversation_binding_value",
        )
        .unwrap();
    registry
}

#[test]
fn binding_current_value_is_one_original_confirmation() {
    use arkret_models_collaboration::events_payloads::DirectConversationBindingCurrentValue;
    let binding: DirectConversationBoundPayload =
        serde_json::from_value(fixture_payload()).unwrap();
    let event_id =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
    let value = DirectConversationBindingCurrentValue {
        binding_event_ref: event_id.clone(),
        binding,
    };
    value.validate().unwrap();
    assert!(value.references(&event_id));
    assert!(!value.references(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [8; 32]
    )));
    let wire = serde_json::to_value(&value).unwrap();
    binding_value_registry()
        .validate_value("test:direct-conversation-binding-value", &wire)
        .unwrap();
    assert!(
        serde_json::from_value::<DirectConversationBindingCurrentValue>(
            serde_json::json!({"endorsements":[]})
        )
        .is_err()
    );
}

#[test]
fn both_contact_participants_can_found_while_the_governance_station_stays_fixed() {
    use arkret_models_collaboration::objects::direct_conversation::{
        DirectConversationFoundingAuthority as Basis, direct_conversation_founder,
        direct_conversation_may_found,
    };
    let [a, b]: [arkret_wire::ActorId; 2] =
        serde_json::from_value(fixture_payload()["unordered_participant_ids"].clone()).unwrap();
    let stranger = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:nonparticipant.example").unwrap(),
        arkret_wire::DidCoreId::new("ak:did_core:web:origin.example").unwrap(),
    ));
    let normal = Basis::Normal {
        request_author_actor_id: a.clone(),
    };
    let glare = Basis::Glare {
        first_request_author_actor_id: b.clone(),
    };
    let owned = Basis::ControllerOwnedAgent {
        controller_actor_id: a.clone(),
    };
    for pair in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
        for authority in [&normal, &glare] {
            assert_eq!(
                direct_conversation_founder(pair.clone(), authority).unwrap(),
                b
            );
            for candidate in [&a, &b] {
                assert!(direct_conversation_may_found(candidate, pair.clone(), authority).unwrap());
            }
            assert!(!direct_conversation_may_found(&stranger, pair.clone(), authority).unwrap());
        }
        assert!(direct_conversation_may_found(&a, pair.clone(), &owned).unwrap());
        assert!(!direct_conversation_may_found(&b, pair, &owned).unwrap());
    }
}

#[test]
fn forwarding_digest_retains_all_four_originals_and_the_founding_basis() {
    use arkret_models_kernel::authority_commit::{
        authority_forward_body_digest, authority_forward_retry_bytes,
    };
    use serde_json::json;
    // Projection only. These distinguishable sentinels are not valid admission submissions.
    let events = (0..4)
        .map(|i| json!({"event":{"event_id":i,"producer_proof":{"signature":format!("sig-{i}")}}}))
        .collect::<Vec<_>>();
    let mut carrier = json!({"submission_kind":"authority_forward","direct_conversation_founding_forward":{
        "unit":{"events":events},"founding_authority_evidence":{"round":1},"producer_device_evidence":{"proof":3}},
        "service_resolutions":[{"version":"origin"}],"endpoint_auth_bundles":[{"bundle":"pinned"}]});
    let digest = authority_forward_body_digest(&carrier).unwrap();
    let retry = authority_forward_retry_bytes(&carrier).unwrap();
    assert_eq!(
        retry,
        arkret_canonical::canonical_json_bytes(&carrier).unwrap()
    );
    let mut unsigned = carrier.clone();
    unsigned["direct_conversation_founding_forward"]
        .as_object_mut()
        .unwrap()
        .remove("producer_device_evidence");
    assert_eq!(
        digest.as_str(),
        arkret_canonical::canonical_sha256(&unsigned).unwrap()
    );
    carrier["direct_conversation_founding_forward"]["producer_device_evidence"]["proof"] = json!(1);
    assert_ne!(authority_forward_retry_bytes(&carrier).unwrap(), retry);
    for field in ["service_resolutions", "endpoint_auth_bundles"] {
        let mut missing = carrier.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert_ne!(authority_forward_body_digest(&missing).unwrap(), digest);
    }
    let mut agent = unsigned;
    agent.as_object_mut().unwrap().remove("service_resolutions");
    agent["direct_conversation_founding_forward"]["producer_agent_evidence"] =
        json!({"verification_method":"one"});
    let agent_digest = authority_forward_body_digest(&agent).unwrap();
    agent["direct_conversation_founding_forward"]["producer_agent_evidence"]["verification_method"] =
        json!("two");
    assert_ne!(authority_forward_body_digest(&agent).unwrap(), agent_digest);

    assert_eq!(authority_forward_body_digest(&carrier).unwrap(), digest);
    for i in 0..4 {
        let mut changed = carrier.clone();
        changed["direct_conversation_founding_forward"]["unit"]["events"][i]["event"]["producer_proof"]
            ["signature"] = json!("tampered");
        assert_ne!(authority_forward_body_digest(&changed).unwrap(), digest);
    }
    let mut reordered = carrier.clone();
    reordered["direct_conversation_founding_forward"]["unit"]["events"]
        .as_array_mut()
        .unwrap()
        .swap(1, 2);
    assert_ne!(authority_forward_body_digest(&reordered).unwrap(), digest);
    carrier["direct_conversation_founding_forward"]["founding_authority_evidence"]["round"] =
        json!(2);
    assert_ne!(authority_forward_body_digest(&carrier).unwrap(), digest);
}

#[test]
fn one_device_authorization_projects_only_the_four_original_slots() {
    use arkret_models_collaboration::authority_commit::FoundingUnitDeviceEvidence;
    use serde_json::json;
    // Wire-shape probe only. The live cross-Station suite verifies the keys
    // and the original signature of every Event.
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let document: Value = serde_json::from_slice(
        &fs::read(artifacts.join("schemas/authority-commit-operations.schema.json")).unwrap(),
    )
    .unwrap();
    registry
        .register_reference_document(document.clone())
        .unwrap();
    registry
        .register_fragment(
            "test:founding-proof",
            document,
            "#/$defs/founding_unit_device_evidence",
        )
        .unwrap();
    let authorize = "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e";
    let commit = "ak:stream_commit:AQZBXVTWVjAw1AB1G37-fxN3fOirFR5uHbZgo1ykHoZZ";
    let body = json!({
        "endpoint_liveness_attestation": {
            "endpoint_bundle_id":format!("ak:endpoint_bundle:sha256:{}", "b".repeat(64)),
            "device_authorize_event_id":authorize,
            "attested_at":"2026-09-25T10:00:00.000Z","expires_at":"2026-09-25T10:00:30.000Z",
            "verification_method":"did:web:station.example#signing-1",
            "signature":"A".repeat(86)
        },
        "service_resolution_index":0,
        "founding_unit_device_authorization":{
            "event_ids":[
                "ak:event:ASo6zC5lXw3GKOieKXlXJYfKoQKng4sYXtvdUAaE9WRB",
                "ak:event:AdP2S6y0Ms7yp9-GNvXZ3sVfvTEo8mtnV3G_RfApIOn0",
                "ak:event:ARf0hBMoVkQqflOWgdkxNzM3DDLeIZcTJgfcuk16MrSh",
                "ak:event:AQNy1zG98lAoTz0YOf-2Yp2-GXeJioPlyg8nW6qxW-OB"
            ],
            "verification_method":"did:web:author.example#device",
            "destination_service_id":"ak:did_core:web:recipient.example",
            "forward_body_digest":format!("sha256:{}", "a".repeat(64)),
            "authorization_ref":{"event_id":authorize,"commit_id":commit,"stream_ref":{"kind":"realm","realm_id":"ak:realm:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e"},"stream_position":1},
            "revision":{"commit_id":commit,"stream_position":1},
            "governance_generation":"0","accepted_at":"2026-09-25T09:00:00.000Z"
        }
    });
    registry
        .validate_value("test:founding-proof", &body)
        .unwrap();
    let proof: FoundingUnitDeviceEvidence = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(serde_json::to_value(&proof).unwrap(), body);
    let ids = &proof.founding_unit_device_authorization.event_ids;
    for (i, id) in ids.iter().enumerate() {
        let slot = proof.for_slot(i, id).unwrap();
        assert_eq!(&slot.event_authorization.event_id, id);
        assert_eq!(
            slot.endpoint_liveness_attestation,
            proof.endpoint_liveness_attestation
        );
        assert!(proof.for_slot(i, &ids[(i + 1) % 4]).is_err());
    }
    assert!(proof.for_slot(4, &ids[0]).is_err());
    let mut repeated = proof.clone();
    repeated.founding_unit_device_authorization.event_ids[2] = ids[0].clone();
    let mut extra = proof.clone();
    extra.service_resolution_index = 1;
    let mut transfer = proof.clone();
    transfer
        .endpoint_liveness_attestation
        .owner_transfer_acceptance_intent_digest = Some(
        proof
            .founding_unit_device_authorization
            .forward_body_digest
            .clone(),
    );
    for invalid in [repeated, extra, transfer] {
        assert!(invalid.for_slot(0, &ids[0]).is_err());
        assert!(
            registry
                .validate_value(
                    "test:founding-proof",
                    &serde_json::to_value(invalid).unwrap()
                )
                .is_err()
        );
    }
}
