//! The self signer-key DTOs remain byte-for-byte aligned with the published
//! closed request and outcome fragments.

use std::fs;
use std::path::PathBuf;

use arkret_models_identity::signer_key_operations::{
    SignerKeyQueryResponseWire, SignerKeysQueryRequestBody,
};
use arkret_schema_conformance::{ProtocolSchemaRegistry, schema_registry_from_spec_artifacts};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn artifacts_dir() -> PathBuf {
    arkret_schema_conformance::default_spec_artifacts_dir()
        .expect("the arkret artifacts checkout must be reachable")
}

fn schema_value() -> Value {
    let path = artifacts_dir()
        .join("schemas")
        .join("signer-key-operations.schema.json");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    serde_json::from_str(&text).expect("schema artifact must be valid JSON")
}

fn validate_fragment(fragment: &str, value: &Value) {
    let mut registry: ProtocolSchemaRegistry = schema_registry_from_spec_artifacts(artifacts_dir())
        .expect("the spec artifacts must produce a schema registry");
    let schema = schema_value();
    registry
        .register_reference_document(schema.clone())
        .expect("schema document declares an absolute $id");
    let schema_id = format!("test:signer-key-operations{}", fragment.replace('#', "@"));
    registry
        .register_fragment(schema_id.clone(), schema, fragment)
        .unwrap_or_else(|error| panic!("{fragment}: {error}"));
    registry
        .validate_value(&schema_id, value)
        .unwrap_or_else(|error| panic!("{fragment} rejected the document: {error}"));
}

fn assert_schema_and_serde<T>(fragment: &str, value: Value)
where
    T: DeserializeOwned + serde::Serialize,
{
    validate_fragment(fragment, &value);
    let parsed: T = serde_json::from_value(value.clone()).expect("SDK must accept schema value");
    assert_eq!(
        serde_json::to_value(parsed).expect("SDK value serializes"),
        value
    );
}

fn historical_selector() -> Value {
    json!({
        "verification_mode": "historical_event",
        "sender_kind": "agent",
        "actor": {
            "kind": "account",
            "account_id": {
                "principal_id": "ak:did_core:web:agent.example",
                "station_id": "ak:did_core:web:station.example"
            }
        },
        "verification_method": "did:web:agent.example#runtime-1",
        "committed_event_ref": {
            "event_id": "ak:event:ARTzU1T6HTPffn8VGBicK6XWx4KIC4PXvv0NX-EMSj4G",
            "commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
            "stream_position": 12
        }
    })
}

#[test]
fn historical_request_and_station_response_match_the_published_schema() {
    let bundle_ref = arkret_wire::EndpointBundleRef::from_digest([0xab; 32]).to_string();
    let request = json!({
        "request_id": "ak:request:01904100-0000-7000-8000-000000000001",
        "stream_ref":{"kind":"realm","realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
        "queries": [historical_selector()],
        "known_endpoint_bundle_refs": [bundle_ref]
    });
    assert_schema_and_serde::<SignerKeysQueryRequestBody>(
        "#/$defs/query_request_body",
        request.clone(),
    );
    let mut request: SignerKeysQueryRequestBody = serde_json::from_value(request).unwrap();
    request.recipient_account_id = Some(
        serde_json::from_value(json!({
            "principal_id": "ak:did_core:web:reader.example",
            "station_id": "ak:did_core:web:station.example"
        }))
        .unwrap(),
    );

    let outcome = json!({
        "request_id": "ak:request:01904100-0000-7000-8000-000000000001",
        "stream_ref":{"kind":"realm","realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
        "resolutions": [{
            "principal_kind": "agent",
            "endpoint_bundle_ref": bundle_ref,
            "status": "resolved",
            "key": {
                "public_key_base64url": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "authorization_ref": {
                    "event_id": "ak:event:Aao964Xuq1Q7PmnLt9I97ih00Qs2N6qMkBgKgYCvUFFe",
                    "commit_id": "ak:stream_commit:AdA0TA9zF1BPiudM7qe4WqKZLjMn0r7--gKAHqstAWDZ",
                    "stream_ref": {
                        "kind": "realm",
                        "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
                    },
                    "stream_position": 7
                },
                "revision_anchor": {
                    "commit_id": "ak:stream_commit:AQPhm6Di_JMyu-JM932ww_EvyQU0dIIEO2ykFmYb9nD5",
                    "stream_position": 15
                },
                "governance_generation": "4"
            },
            "accepted_at": "2026-09-20T00:00:00.000Z"
        }]
    });
    assert_schema_and_serde::<SignerKeyQueryResponseWire>(
        "#/$defs/query_response_body",
        outcome.clone(),
    );
    let mut wrong_branch = outcome.clone();
    wrong_branch["resolutions"][0]["principal_kind"] = "account".into();
    let wrong: SignerKeyQueryResponseWire = serde_json::from_value(wrong_branch).unwrap();
    assert!(wrong.bind(&request).is_err());
    let mut invalid_revision = outcome.clone();
    invalid_revision["resolutions"][0]["key"]["revision_anchor"]["stream_position"] = 6.into();
    let wrong: SignerKeyQueryResponseWire = serde_json::from_value(invalid_revision).unwrap();
    assert!(wrong.bind(&request).is_err());
    let mut echo = outcome.clone();
    echo["resolutions"][0]["selector"] = historical_selector();
    assert!(serde_json::from_value::<SignerKeyQueryResponseWire>(echo).is_err());
    let parsed: SignerKeyQueryResponseWire = serde_json::from_value(outcome).unwrap();
    // An omitted dictionary entry is valid only for the exact cache declaration.
    parsed.clone().bind(&request).unwrap();
    request.known_endpoint_bundle_refs.clear();
    assert!(parsed.bind(&request).is_err());
}

#[test]
fn human_current_privacy_fixture_matches_sdk_and_schema() {
    use arkret_models_identity::signer_key_operations::SignerKeyResolutionWire;
    let fixture: Value = serde_json::from_str(
        &fs::read_to_string(
            artifacts_dir().join("fixtures/current-signer-contact-endpoint-fixture.json"),
        )
        .unwrap(),
    )
    .unwrap();
    for case in fixture["schema_validation_cases"].as_array().unwrap() {
        let schema = case["schema_ref"].as_str().unwrap();
        if !schema.starts_with("schemas/signer-key-operations.schema.json") {
            continue;
        }
        let instance = case["instance"].clone();
        let fragment = format!("#{}", schema.split_once('#').unwrap().1);
        if case["expect_valid"] == true {
            validate_fragment(&fragment, &instance);
        } else {
            assert!(
                serde_json::from_value::<SignerKeyResolutionWire>(instance).is_err(),
                "{}",
                case["case_id"]
            );
        }
    }
}

#[test]
fn canonical_query_and_each_wire_slot_budget_follow_the_schema() {
    let schema = schema_value();
    let definitions = schema["$defs"].as_object().unwrap();
    for (name, definition) in definitions {
        let Some(limit) = definition.get("x-arkret-max-canonical-bytes") else {
            continue;
        };
        let expected = match name.as_str() {
            "query_request_body" => arkret_models_identity::SELF_SIGNER_REQUEST_MAX_BYTES,
            "query_response_body" => arkret_models_identity::SELF_SIGNER_OUTCOME_MAX_BYTES,
            _ => arkret_models_identity::SELF_SIGNER_RESULT_MAX_BYTES,
        };
        assert_eq!(limit, &json!(expected), "{name}");
    }
}

// The machine registry and both published suites must describe one closed
// source for the existing historical selector. Authorization is exercised by
// the live Station suite, not inferred here from key availability.
#[test]
fn pending_sidecar_welcome_is_a_bound_historical_source() {
    let read = |path: &str| -> Value {
        serde_json::from_slice(&fs::read(artifacts_dir().join(path)).unwrap()).unwrap()
    };
    let registry = read("registry/contract-registry.json");
    let historical = read("fixtures/signer-key-historical-coordinate-fixture.json");
    let sidecar = read("fixtures/sidecar-access-fixture.json");
    let source = &registry["did_evidence_boundary_registry"]["governance_result_consumption_contract"]
        ["sidecar_welcome_handshake_historical_source"];
    assert_eq!(source, &historical["sidecar_welcome_handshake_rule"]);
    assert_eq!(
        source["operation"],
        arkret_wire::ServiceOperationId::SelfCommittedEventResourceGetV1.as_str()
    );
    assert_eq!(
        source["allowed_targets"],
        json!([
            "pending_welcome_winning_add_mls_commit",
            "same_sidecar_position_zero_realm_create"
        ])
    );
    for field in [
        "requires_prior_effective_consume",
        "discloses_business_events_controls_or_full_snapshot_before_consume",
        "changes_stream_head_history_floor_or_cursor",
    ] {
        assert_eq!(source[field], false, "{field}");
    }
    let mut allowed = std::collections::BTreeSet::new();
    for case in historical["execution_cases"].as_array().unwrap() {
        let input = &case["input"];
        if input["carrier"] != "sidecar_welcome_handshake" {
            continue;
        }
        let accepted = case["expected"]["accepted"].as_bool().unwrap();
        let ids = if accepted {
            "positive_case_ids"
        } else {
            "negative_case_ids"
        };
        assert!(
            historical[ids]
                .as_array()
                .unwrap()
                .contains(&case["case_id"])
        );
        if accepted {
            allowed.insert(input["handshake_target"].as_str().unwrap());
        }
    }
    assert_eq!(
        allowed,
        std::collections::BTreeSet::from(["welcome_add", "position_zero_create"])
    );
    let mut observed = std::collections::BTreeSet::new();
    for case in sidecar["cases"].as_array().unwrap() {
        let input = &case["input"];
        if input["agent_welcome_stage"] != "handshake_and_consume" {
            continue;
        }
        let expected = &case["expected"];
        let target = input["target"].as_str().unwrap();
        let permitted = allowed.contains(target)
            && [
                "live_session",
                "same_controller_and_sidecar",
                "endpoint_and_key_current",
                "admission_generation_current",
                "project_and_policy_allowed",
                "claim_add_welcome_matched",
            ]
            .iter()
            .all(|&key| input[key] == true)
            && input["batch_extra_non_handshake_slot"] == false;
        assert_eq!(
            expected["handshake_signer_disclosed"], permitted,
            "{}",
            case["case_id"]
        );
        if permitted {
            observed.insert(target);
        }
        assert_eq!(expected["cursor_advanced_before_consume"], false);
        if !permitted || input["durable_installed"] != true || input["consumed"] != true {
            assert_eq!(expected["snapshot_or_business_visible"], false);
            assert_eq!(expected["welcome_ack_allowed"], false);
        }
    }
    assert_eq!(observed, allowed);
}
