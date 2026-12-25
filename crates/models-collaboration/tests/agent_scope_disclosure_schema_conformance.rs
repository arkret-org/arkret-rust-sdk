//! A scope disclosure is a non-Event signed object, so its proof binds
//! `payload_digest`, never an Event's `event_digest`.

use std::fs;

use arkret_models_collaboration::agent_scope::AgentRequestedScopeDisclosure;
use arkret_schema_conformance::schema_registry_from_spec_artifacts;
use serde_json::Value;

fn fixture() -> Value {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let suite: Value = serde_json::from_slice(
        &fs::read(artifacts.join("fixtures/agent-vectors-fixture.json")).unwrap(),
    )
    .unwrap();
    suite["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "agent_requested_scope_privacy")
        .unwrap()["disclosure"]
        .clone()
}

fn schema_accepts(value: &Value) -> bool {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &fs::read(artifacts.join("schemas/agent-requested-scope-disclosure.schema.json")).unwrap(),
    )
    .unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    registry
        .register_fragment("test:agent-scope-disclosure", schema, "#")
        .unwrap();
    registry
        .validate_value("test:agent-scope-disclosure", value)
        .is_ok()
}

#[test]
fn non_event_proof_matches_formal_schema_and_sdk() {
    let value = fixture();
    assert!(schema_accepts(&value));
    let parsed: AgentRequestedScopeDisclosure = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
    let computed_digest = parsed.payload_digest().unwrap();
    assert_eq!(
        computed_digest.as_str(),
        "sha256:b5a52d809a2c38c4c10f64f99c9ec78ca5855f078abe626a2042140bf3654a1b"
    );
    parsed.validate().unwrap();
    let bytes = parsed
        .canonical_proof_binding_bytes(&parsed.proofs[0])
        .unwrap();
    let binding: Value = serde_json::from_slice(
        bytes
            .strip_prefix(b"ak.agent_requested_scope_disclosure_proof.v1\n")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        binding["payload_digest"],
        serde_json::to_value(computed_digest).unwrap()
    );
    assert_eq!(
        binding["context"],
        "ak.agent_requested_scope_disclosure_proof.v1"
    );

    assert_eq!(binding["created_at"], value["proofs"][0]["created_at"]);
    let proof = &value["proofs"][0];
    let mut other = proof.clone();
    other["verification_method"] = "did:web:other.example#key".into();
    for proofs in [
        serde_json::json!([]),
        serde_json::json!([proof, proof]),
        serde_json::json!([proof, other]),
        serde_json::json!([other, proof]),
    ] {
        let mut bad = value.clone();
        bad["proofs"] = proofs;
        assert!(!schema_accepts(&bad));
        assert!(serde_json::from_value::<AgentRequestedScopeDisclosure>(bad).is_err());
    }
    for field in [
        "payload_digest",
        "audience",
        "jws",
        "domain",
        "purpose",
        "event_digest",
        "extra",
    ] {
        let mut bad = value.clone();
        bad["proofs"][0][field] = binding
            .get(field)
            .cloned()
            .unwrap_or_else(|| "unexpected".into());
        assert!(!schema_accepts(&bad), "{field}");
        assert!(
            serde_json::from_value::<AgentRequestedScopeDisclosure>(bad).is_err(),
            "{field}"
        );
    }
    let mut legacy_jws = value;
    legacy_jws["proofs"][0]["signature"] =
        format!("eyJhbGciOiJFZDI1NTE5In0..{}", parsed.proofs[0].signature).into();
    assert!(!schema_accepts(&legacy_jws));
    assert!(serde_json::from_value::<AgentRequestedScopeDisclosure>(legacy_jws).is_err());
}
