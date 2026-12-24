//! The KAT trust root is compiled into tests only. It pins both the role's
//! complete method and its public key; the normal public entry rejects it.
use std::sync::LazyLock;

use serde_json::{Value, json};

use super::*;

static FIXTURE: LazyLock<Value> = LazyLock::new(|| {
    arkret_schema_conformance::spec_json_artifact("fixtures/agent-authority-evidence-fixture.json")
        .unwrap()
});

fn pinned_fixture_key(key: &PublicKeyMaterial, method: &DidUrl) -> Result<()> {
    let raw = key.ed25519_bytes().map_err(signature)?;
    let encoded = arkret_canonical::base64url_encode(raw);
    if ![
        "controller_test_key",
        "station_test_key",
        "runtime_test_key",
    ]
    .into_iter()
    .any(|role| FIXTURE[role]["kid"] == method.as_str() && FIXTURE[role]["public_key"] == encoded)
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "unexpected KAT method or key",
        ));
    }
    assert!(formal_key(key, method).is_err());
    Ok(())
}

fn controller_endpoint() -> arkret_wire::EndpointAuthBundleEntry {
    serde_json::from_value(FIXTURE["controller_original"]["endpoint"].clone()).unwrap()
}

fn producer(case: &Value) -> (Event, AgentProducerEvidence, Timestamp) {
    let ev = &case["evidence"];
    // The ASRE vectors pin the runtime key only. Give this issuer a distinct
    // unresolved lookup reference and assert below that it confers no endpoint authority.
    let reference = arkret_canonical::sha256_digest(
        case["authenticated_signer_evidence"]["verification_method"]
            .as_str()
            .unwrap(),
    );
    let evidence: AgentProducerEvidence = serde_json::from_value(json!({
        "endpoint_bundle_id": format!("ak:endpoint_bundle:{reference}"),
        "agent_authority_state_evidence": ev,
        "authenticated_signer_evidence": case["authenticated_signer_evidence"],
        "controller_account_gate_attestation": case["controller_account_gate_attestation"],
        "authority_resolution": ev["state"]["authority_bundle"]["signer_histories"][0],
    }))
    .unwrap();
    let event: Event = serde_json::from_value(case["producer_event"].clone()).unwrap();
    assert_eq!(case["target_event_id"], event.event_id.as_str());
    let at = serde_json::from_value(case["accepted_at"].clone()).unwrap();
    (event, evidence, at)
}

fn lifecycle_case(id: &str) -> &'static serde_json::Value {
    FIXTURE["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case_id"] == id)
        .unwrap()
}

#[test]
fn portable_agent_vectors_execute_the_receiver_and_reject_public_test_keys() {
    let cases = FIXTURE["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    let mut verified_cache = None;
    for case in cases {
        let (event, evidence, at) = producer(case);
        let station = &evidence.authority_resolution.service_id;
        let denied =
            verify_forwarded_agent_producer(&event, &evidence, station, at, None).unwrap_err();
        assert!(
            denied
                .to_string()
                .contains(crate::test_material::TEST_SIGNING_MATERIAL_DENIED)
        );
        let verified =
            verify_producer(&event, &evidence, station, at, None, pinned_fixture_key).unwrap();
        verified
            .verify_controller_originals(&controller_endpoint(), at)
            .unwrap();
        assert_eq!(verified.evidence(), &evidence);
        assert!(verified.endpoint_authority().is_none());
        assert!(verified.matches_original(&event));
        let mut changed = event.clone();
        changed
            .payload
            .insert("body".into(), json!("different content"));
        assert!(!verified.matches_original(&changed));
        let mut changed = event.clone();
        let proof = changed.producer_proof.as_mut().unwrap();
        if let Some(sig) = proof.signature.as_mut() {
            sig.push('A');
        }
        assert!(!verified.matches_original(&changed));
        let other = producer(if case["case_id"] == "genesis_lifecycle_accept" {
            lifecycle_case("pause_resume_lifecycle_accept")
        } else {
            lifecycle_case("genesis_lifecycle_accept")
        })
        .0;
        assert!(!verified.matches_original(&other));
        let state = verified
            .evidence()
            .agent_authority_state_evidence
            .state
            .as_ref()
            .unwrap();
        let mut compact = evidence.clone();
        compact.agent_authority_state_evidence.state = None;
        let cold =
            verify_producer(&event, &compact, station, at, None, pinned_fixture_key).unwrap_err();
        assert_eq!(cold.error_code(), Some(ErrorCode::StreamResyncRequired));
        if case["verification_mode"] == "historical_event" {
            let now = serde_json::from_value(case["verifier_now"].clone()).unwrap();
            assert!(
                verify_producer(&event, &evidence, station, now, None, pinned_fixture_key).is_err()
            );
            assert_eq!(
                evidence
                    .agent_authority_state_evidence
                    .state_digest
                    .as_str(),
                state.digest().unwrap().as_str()
            );
        } else {
            if let Some(previous) = &verified_cache {
                assert!(
                    verify_producer(
                        &event,
                        &compact,
                        station,
                        at,
                        Some(previous),
                        pinned_fixture_key
                    )
                    .is_err()
                );
            }
            let restored = verify_producer(
                &event,
                &compact,
                station,
                at,
                Some(state),
                pinned_fixture_key,
            )
            .unwrap();
            assert_eq!(restored.evidence(), &evidence);
            assert_eq!(
                case["expected"]["derived_lifecycle_commit_position"],
                state
                    .commits
                    .iter()
                    .position(|c| c.commit_id == state.agent_lifecycle_witness.commit_id)
                    .unwrap()
            );
            verified_cache = Some(state.clone());
        }
    }
}

#[test]
fn resealed_invalid_originals_fail_at_their_own_boundary() {
    for case in FIXTURE["negative_cases"].as_array().unwrap() {
        let expected = case["expected"].as_str().unwrap();
        let entry = serde_json::from_value::<arkret_models_identity::AgentAuthorityStateEvidence>(
            case["evidence"].clone(),
        );
        if expected == "schema_violation" {
            if let Ok(mut ev) = entry {
                ev.restore(None).unwrap();
                let state = ev.state.as_ref().unwrap();
                assert!(
                    state
                        .validate_binding(state.pcr_genesis_event.actor_id.as_account_id().unwrap())
                        .is_err()
                );
            }
            continue;
        }
        let mut ev = entry.unwrap();
        if expected == "historical_full_state_required" || expected == "state_digest_mismatch" {
            assert!(ev.restore(None).is_err());
            continue;
        }
        ev.restore(None).unwrap();
        let (event, evidence, at) = producer(case);
        let station = &evidence.authority_resolution.service_id;
        let error = verify_producer(&event, &evidence, station, at, None, pinned_fixture_key)
            .and_then(|verified| {
                verified.verify_controller_originals(&controller_endpoint(), at)?;
                Ok(verified)
            })
            .unwrap_err();
        let reason = match expected {
            "missing_dependency" | "unbound_dependency" => {
                "no exact accepted Event, Commit or dependency"
            }
            "invalid_runtime_method" => "independent key",
            "inactive" => "not active",
            "producer_signature_invalid" => {
                assert_eq!(error.error_code(), Some(ErrorCode::SignatureInvalid));
                continue;
            }
            other => panic!("unhandled vector decision: {other}"),
        };
        assert!(
            error.to_string().contains(reason),
            "{}: {error}",
            case["case_id"]
        );
    }
}

#[test]
fn restored_size_limit_applies_to_exact_canonical_bytes_inclusively() {
    let (_, evidence, _) = producer(lifecycle_case("genesis_lifecycle_accept"));
    let mut original = evidence.agent_authority_state_evidence;
    let max = arkret_models_identity::agent_authority_evidence::AGENT_AUTHORITY_EVIDENCE_MAX_CANONICAL_BYTES;
    // Vary an opaque string inside the restored state while keeping both
    // fixed-width digest bindings exact. Restoration only checks these bindings and size.
    let set_external_id = |event: &mut arkret_wire::Event, bytes| {
        event.external_ref = Some([("external_id".into(), json!("x".repeat(bytes)))].into());
    };
    set_external_id(
        &mut original.state.as_mut().unwrap().key_authorization_event,
        1,
    );
    let len = arkret_canonical::canonical_json_bytes(&original)
        .unwrap()
        .len();
    for size in [max - 1, max, max + 1] {
        let mut ev = original.clone();
        let state = ev.state.as_mut().unwrap();
        set_external_id(&mut state.key_authorization_event, size - len + 1);
        ev.state_digest = state.digest().unwrap();
        ev.attestation.state_digest = ev.state_digest.clone();
        assert_eq!(
            arkret_canonical::canonical_json_bytes(&ev).unwrap().len(),
            size
        );
        assert_eq!(ev.restore(None).is_ok(), size <= max);
        let previous = ev.state.take().unwrap();
        assert_eq!(ev.restore(Some(&previous)).is_ok(), size <= max);
        assert_eq!(ev.state.is_some(), size <= max);
    }
}

#[test]
fn runtime_connection_preserves_authorization_across_pause_and_resume() {
    use arkret_models_collaboration::agent_operations::{
        AgentRuntimeTargetConfig, KeyState, KeyStateCurrentSignerEvidence,
    };
    let current = |case: &Value| {
        let asre = producer(case).1.authenticated_signer_evidence;
        KeyStateCurrentSignerEvidence {
            authenticated_signer_evidence: asre,
        }
    };
    let state = &lifecycle_case("pause_resume_lifecycle_accept")["evidence"]["state"];
    let auth = &state["key_authorization_event"];
    let source = &state["commits"][1];
    let mut key: KeyState = serde_json::from_value(json!({
        "agent_id": state["agent_id"],
        "controller_account_id": auth["executed_by"]["account_id"],
        "principal_control_realm_id": source["stream_ref"]["realm_id"],
        "requested_scope": auth["payload"]["agent_key_scope"],
        "active_authorizations": [{
            "key_id": auth["payload"]["key_id"],
            "verification_method": auth["payload"]["verification_method"],
            "authorized_event_id": auth["event_id"]
        }],
        "current_signer_evidence": current(lifecycle_case("genesis_lifecycle_accept")),
        "current_key_authorization": {"event": auth, "commit": source},
        "control_commit_id": source["commit_id"]
    }))
    .unwrap();
    let target = AgentRuntimeTargetConfig {
        station_base_url: "https://station.example".into(),
        auth_base_url: "https://auth.example".into(),
        agent_account_id: serde_json::from_value(auth["actor_id"]["account_id"].clone()).unwrap(),
        controller_account_id: key.controller_account_id.clone(),
        principal_control_realm_id: key.principal_control_realm_id.clone(),
        key_id: serde_json::from_value(auth["payload"]["key_id"].clone()).unwrap(),
        controller_device_generation: 1,
        proposed_key_scope: key.requested_scope.clone(),
    };
    let initial = target.connection(&key).unwrap().unwrap();
    assert_eq!(initial.authority_commit_id, key.control_commit_id);
    key.control_commit_id = serde_json::from_value(state["source_commit_id"].clone()).unwrap();
    assert_ne!(initial.authority_commit_id, key.control_commit_id);
    assert_eq!(target.connection(&key).unwrap().unwrap(), initial);
    // A portable producer's source-cut ASRE is not the runtime key's authority.
    key.current_signer_evidence = Some(current(lifecycle_case("pause_resume_lifecycle_accept")));
    assert!(target.connection(&key).is_err());
}

#[test]
fn unchanged_signer_reference_cannot_recover_a_different_closure() {
    let (_, original, _) = producer(lifecycle_case("genesis_lifecycle_accept"));
    let missing_root = FIXTURE["negative_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "empty_controller_dependencies")
        .unwrap();
    let (_, mut altered, _) = producer(missing_root);
    assert_eq!(
        original
            .authenticated_signer_evidence
            .signer_evidence_ref()
            .unwrap(),
        altered
            .authenticated_signer_evidence
            .signer_evidence_ref()
            .unwrap()
    );
    let cached = original.agent_authority_state_evidence;
    let compact = &mut altered.agent_authority_state_evidence;
    assert_ne!(cached.state_digest, compact.state_digest);
    compact.state = None;
    assert!(compact.restore(cached.state.as_ref()).is_err());
    assert!(compact.state.is_none());
}

#[test]
fn witness_sources_cannot_be_relabelled_reordered_or_omitted() {
    // Exercise the binding layer directly so no stale outer digest can mask
    // a missing edge or a provenance mismatch.
    let extract = |case: &Value| -> AgentAuthorityState {
        serde_json::from_value(case["evidence"]["state"].clone()).unwrap()
    };
    let genesis = extract(lifecycle_case("genesis_lifecycle_accept"));
    let resume = extract(lifecycle_case("pause_resume_lifecycle_accept"));
    let account = genesis.pcr_genesis_event.actor_id.as_account_id().unwrap();
    let mut null_event = lifecycle_case("genesis_lifecycle_accept")["evidence"]["state"].clone();
    null_event["agent_lifecycle_witness"]["accepted_status_event"] = Value::Null;
    assert!(serde_json::from_value::<AgentAuthorityState>(null_event).is_err());

    let mut reordered = resume.clone();
    reordered.commits.swap(0, 1);
    assert!(reordered.validate_binding(account).is_err());

    let mut same_commit = resume.clone();
    same_commit.agent_lifecycle_witness.commit_id = same_commit.key_state_witness.commit_id.clone();
    assert!(same_commit.validate_binding(account).is_err());

    let mut relabelled = resume.clone();
    relabelled.agent_lifecycle_witness.provenance =
        genesis.agent_lifecycle_witness.provenance.clone();
    relabelled.agent_lifecycle_witness.accepted_status_event = None;
    assert!(relabelled.validate_binding(account).is_err());

    let rejected = FIXTURE["negative_cases"].as_array().unwrap();
    let mut count = 0;
    for mut state in rejected
        .iter()
        .filter(|case| case["expected"] == "inactive")
        .map(extract)
        .chain(std::iter::once(resume))
    {
        state.validate_binding(account).unwrap();
        state.agent_lifecycle_witness.accepted_status_event = None;
        assert!(state.validate_binding(account).is_err());
        count += 1;
    }
    assert_eq!(count, 3);
}

#[test]
fn portable_birth_uses_only_genesis_even_after_the_scope_expands() {
    use arkret_signatures::agent::verify_agent_genesis_birth;
    let state = &lifecycle_case("genesis_lifecycle_accept")["evidence"]["state"];
    let initial = &state["pcr_genesis_event"];
    let current = &state["key_authorization_event"]["payload"]["agent_key_scope"];
    let substitution = arkret_canonical::canonical_sha256(&json!({
        "kind":"ak.agent.requested_scope_commitment.v1",
        "agent_id":initial["actor_id"]["account_id"]["principal_id"],
        "controller_principal_id":initial["executed_by"]["account_id"]["principal_id"],
        "requested_scope":current
    }))
    .unwrap();
    assert_ne!(
        substitution,
        initial["payload"]["birth_anchor_assertion"]["requested_scope_digest"]
    );
    let cases = FIXTURE["birth_anchor_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for case in cases {
        let mut value = initial.clone();
        let mutation = case["mutation"].as_str().unwrap();
        match mutation {
            "expanded_scope" => {}
            "missing_digest" => {
                value["payload"]["birth_anchor_assertion"]
                    .as_object_mut()
                    .unwrap()
                    .remove("requested_scope_digest");
            }
            "altered_digest" => {
                value["payload"]["birth_anchor_assertion"]["requested_scope_digest"] =
                    json!(arkret_canonical::sha256_digest(b"alien"))
            }
            "wrong_agent" => {
                let alternate = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
                value["actor_id"]["account_id"]["principal_id"] =
                    json!(format!("ak:did_core:{}", &alternate[4..]));
                let head = arkret_canonical::sha256_digest(alternate.as_bytes());
                value["payload"]["object"]["initial_resolution"] = json!({"did":alternate,"version_id":format!("synthetic-did-{head}"),"method_history_head":head});
            }
            "wrong_owner" => {
                value["executed_by"]["account_id"]["principal_id"] =
                    json!("ak:did_core:web:other.example")
            }
            "wrong_station" => {
                let station = "ak:did_core:web:other.example";
                for field in ["actor_id", "executed_by"] {
                    value[field]["account_id"]["station_id"] = json!(station);
                }
                value["payload"]["object"]["governance_station_id"] = json!(station);
            }
            "wrong_salt" => {
                value["payload"]["object"]["genesis_salt"] =
                    json!(arkret_canonical::base64url_encode([1; 32]))
            }
            "current_scope_substitution" => {
                value["payload"]["birth_anchor_assertion"]["requested_scope_digest"] =
                    json!(substitution)
            }
            "altered_signature" => {
                value["payload"]["birth_anchor_assertion"]["signature"] =
                    json!(arkret_canonical::base64url_encode([0; 64]))
            }
            _ => panic!("unimplemented birth case: {mutation}"),
        }
        let mut event: Event = serde_json::from_value(value).unwrap();
        // Recompute the content address so no negative case can pass by an unrelated ID error.
        event
            .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        let result = verify_agent_genesis_birth(&event);
        assert_eq!(
            result.is_ok(),
            case["expected"] == "accept",
            "{mutation}: {result:?}"
        );
    }
}
