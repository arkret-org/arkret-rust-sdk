use jiff::SignedDuration;
use rand_chacha::ChaChaRng;
use rand_core::SeedableRng as _;

use super::*;

#[test]
fn organization_publication_keeps_control_and_registration_separate() {
    let endpoint = Url::parse("https://organization-provider.example/").unwrap();
    let root = [0x61; 32];
    let next = [0x62; 32];
    let control = [0x63; 32];
    let future = [0x64; 32];
    let public = |seed: &[u8; 32]| SigningKey::from_bytes(seed).verifying_key().to_bytes();
    let next_key = encode_ed25519_pubkey_multibase(&public(&next));
    let control_key = public(&control);
    let input = OrganizationInceptionInput {
        provider_endpoint: &endpoint,
        local_id: "organization",
        version_created_at: Timestamp::now() - SignedDuration::from_secs(2),
        root_seed: &root,
        next_root_public_key_multibase: &next_key,
        control_public_key: &control_key,
    };
    let prepared = prepare_organization_inception(&input).unwrap();
    let did = Did::new(&prepared.did).unwrap();
    let point = validate_webvh_history_at(
        &did,
        std::slice::from_ref(&prepared.log_entry),
        Timestamp::now(),
    )
    .unwrap();
    assert!(point.document.get("service").is_none());
    assert!(point.document.get("registration_receipt").is_none());
    let future_key = encode_ed25519_pubkey_multibase(&public(&future));
    let rotated = prepare_organization_rotation(&PrincipalRotationInput {
        did: &prepared.did,
        local_id: "organization",
        previous_entries: std::slice::from_ref(&prepared.log_entry),
        version_created_at: Timestamp::now(),
        current_root_seed: &next,
        next_root_public_key_multibase: &future_key,
        state: &point.document,
    })
    .unwrap();
    validate_webvh_history_at(
        &did,
        &[prepared.log_entry, rotated.log_entry],
        Timestamp::now(),
    )
    .unwrap();
    assert!(
        prepare_organization_inception(&OrganizationInceptionInput {
            control_public_key: &public(&root),
            ..input
        })
        .is_err()
    );
    assert!(
        prepare_organization_inception(&OrganizationInceptionInput {
            control_public_key: &public(&next),
            ..input
        })
        .is_err()
    );
}

struct HistoryFixture {
    did: Did,
    first_time: Timestamp,
    second_time: Timestamp,
    first_key: String,
    second_key: String,
    first_assertion_key: String,
    second_assertion_key: String,
    entries: Vec<Value>,
    second_seed: [u8; SECRET_KEY_LENGTH],
}

fn history_fixture() -> HistoryFixture {
    let endpoint = Url::parse("https://history.example/").unwrap();
    let first_time = Timestamp::from_utc_calendar(2026, 8, 9, 10, 0, 0).unwrap();
    let second_time = first_time + SignedDuration::from_hours(1);
    let mut rng = ChaChaRng::seed_from_u64(0x4849_5354);
    let third_seed = [0x33; SECRET_KEY_LENGTH];
    let third_key = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(&third_seed)
            .verifying_key()
            .to_bytes(),
    );
    let inception = prepare_service_inception(
        &mut rng,
        &ServiceInceptionInput {
            principal_endpoint: &endpoint,
            local_id: "service",
            also_known_as: &[],
            version_created_at: first_time,
            did_key_fragment: Some("assertion-1"),
        },
    )
    .unwrap();
    let did = inception.did.clone();
    let first_key = inception.update_public_key_multibase.clone();
    let second_key = inception.next_update_public_key_multibase.clone();
    let second_seed = inception.next_update_key_seed;
    let first_assertion_key = inception.did_public_key_multibase.clone();
    let second_assertion_seed = [0x44; SECRET_KEY_LENGTH];
    let second_assertion_key = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(&second_assertion_seed)
            .verifying_key()
            .to_bytes(),
    );
    let mut second_state = inception.log_entry["state"].clone();
    second_state["verificationMethod"][0]["publicKeyMultibase"] =
        Value::String(second_assertion_key.clone());
    let previous_version_id = inception.version_id.clone();
    let scid = inception.log_entry["parameters"]["scid"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut rotation = json!({
        "versionId": previous_version_id,
        "versionTime": second_time.utc_datetime().strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "parameters": {
            "scid": scid,
            "method": WEBVH_METHOD_VERSION,
            "updateKeys": [second_key],
            "nextKeyHashes": [webvh_next_key_hash(&third_key).unwrap()],
        },
        "state": second_state,
    });
    let version_hash = sha256_multihash_base58btc(
        &canonical_bytes(&strip_for_hash(&rotation, &previous_version_id)).unwrap(),
    );
    rotation["versionId"] = Value::String(format!("2-{version_hash}"));
    let signing = SigningKey::from_bytes(&second_seed);
    rotation["proof"] = Value::Array(vec![build_proof(&rotation, &signing, &second_key).unwrap()]);
    HistoryFixture {
        did: Did::new(did).unwrap(),
        first_time,
        second_time,
        first_key,
        second_key,
        first_assertion_key,
        second_assertion_key,
        entries: vec![inception.log_entry.clone(), rotation],
        second_seed,
    }
}

fn registration_fixture() -> (
    PreparedPrincipalInception,
    [u8; SECRET_KEY_LENGTH],
    Timestamp,
) {
    let root_seed = [0x51; SECRET_KEY_LENGTH];
    let next_seed = [0x52; SECRET_KEY_LENGTH];
    let next_root_public_key_multibase = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(&next_seed)
            .verifying_key()
            .to_bytes(),
    );
    let created_at = Timestamp::from_utc_calendar(2026, 8, 11, 2, 0, 0).unwrap();
    let prepared = prepare_principal_inception(&PrincipalInceptionInput {
        provider_endpoint: &Url::parse("https://registration.example/").unwrap(),
        principal_endpoint: &Url::parse("https://registration.example/").unwrap(),
        local_id: "alice",
        also_known_as: &[],
        version_created_at: created_at,
        root_seed: &root_seed,
        next_root_public_key_multibase: &next_root_public_key_multibase,
        witness_policy: None,
    })
    .unwrap();
    (prepared, root_seed, created_at)
}

fn station_schema_accepts(value: &Value) -> bool {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let mut registry =
        arkret_schema_conformance::schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("schemas/service-operation-dtos.schema.json")).unwrap(),
    )
    .unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    registry
        .register_fragment(
            "test:principal-station-service",
            schema,
            "#/$defs/ServiceDidEndpoint",
        )
        .unwrap();
    registry
        .validate_value("test:principal-station-service", value)
        .is_ok()
}

#[test]
fn principal_and_agent_station_services_match_the_normative_contract() {
    let did = "did:webvh:profiletest:principal.example:agent";
    let controller: DidCoreId = "ak:did_core:web:controller.example".parse().unwrap();
    let principal = principal_document_value(did, &[], "https://station.example/").unwrap();
    let agent = agent_document_value(did, "https://station.example/", &controller, None).unwrap();
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let contract: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("registry/contract-registry.json")).unwrap(),
    )
    .unwrap();
    let contract = &contract["did_document_contract_registry"];
    let service_types: Vec<&str> = contract["arkret_service_types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        service_types,
        vec!["ArkretService", "ArkretGovernanceService"]
    );
    let entry = contract["arkret_service_types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["type"] == "ArkretService")
        .unwrap();
    assert!(
        !entry["subjects"]
            .as_array()
            .unwrap()
            .contains(&json!("agent"))
    );
    assert!(
        entry["required_extension_members"]
            .as_array()
            .unwrap()
            .contains(&json!("service_kind"))
    );
    for document in [&principal, &agent] {
        let service = &document["service"][0];
        assert_eq!(service["type"], entry["type"]);
        assert_eq!(service["service_kind"], "station");
        assert!(station_schema_accepts(service));
        validate_station_document_service(did, service).unwrap();
    }
    validate_principal_did_document_profile(did, &principal, &[]).unwrap();
    validate_agent_did_document_profile(did, &agent, &[]).unwrap();
}

#[test]
fn retired_station_alias_and_missing_or_foreign_kind_are_refused() {
    let did = "did:webvh:profiletest:principal.example:agent";
    let controller: DidCoreId = "ak:did_core:web:controller.example".parse().unwrap();
    let document =
        agent_document_value(did, "https://station.example/", &controller, None).unwrap();
    for service in [
        json!({"id":format!("{did}#coland"),"type":"ArkretStation", "serviceEndpoint":"https://station.example/"}),
        json!({"id":format!("{did}#coland"),"type":"ArkretService", "serviceEndpoint":"https://station.example/"}),
        json!({"id":format!("{did}#coland"),"type":"ArkretService", "serviceKind":"station", "serviceEndpoint":"https://station.example/"}),
        json!({"id":format!("{did}#coland"),"type":"ArkretService", "service_kind":"identity_registry", "serviceEndpoint":"https://station.example/"}),
        json!({"id":format!("{did}#coland"),"type":"ArkretService", "service_kind":"station", "serviceEndpoint":"https://station.example/?query=1"}),
    ] {
        let mut invalid = document.clone();
        invalid["service"][0] = service;
        assert!(validate_agent_did_document_profile(did, &invalid, &[]).is_err());
    }
}

#[test]
fn validated_principal_inception_exposes_typed_resume_metadata() {
    let (prepared, _, created_at) = registration_fixture();
    let validated = validate_principal_inception_operation(&prepared.submit_body).unwrap();

    assert_eq!(validated.did_version_id, prepared.version_id);
    assert_eq!(validated.did_version_time, created_at);
    assert_eq!(
        validated.root_verification_method.as_str(),
        prepared.root_verification_method
    );
    assert_eq!(validated.next_root_key_hash, prepared.next_root_key_hash);
}

#[test]
fn witnessed_principal_uses_provider_authority_and_principal_service_endpoint() {
    let provider = Url::parse("https://identity.example/").unwrap();
    let principal = Url::parse("https://principal.example/").unwrap();
    let witness_seed = [91u8; 32];
    let witness_key = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(&witness_seed)
            .verifying_key()
            .to_bytes(),
    );
    let policy = arkret_models_identity::DidWebvhWitnessPolicy {
        threshold: 1,
        witnesses: vec![format!("did:key:{witness_key}")],
    };
    let next = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(&[92u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let prepared = prepare_principal_inception(&PrincipalInceptionInput {
        provider_endpoint: &provider,
        principal_endpoint: &principal,
        local_id: "witnessed",
        also_known_as: &[],
        version_created_at: Timestamp::now(),
        root_seed: &[93u8; 32],
        next_root_public_key_multibase: &next,
        witness_policy: Some(&policy),
    })
    .unwrap();
    assert!(prepared.did.contains(":identity.example:"));
    assert_eq!(
        prepared.log_entry["state"]["service"][0]["serviceEndpoint"],
        "https://principal.example/"
    );
    assert_eq!(prepared.log_entry["parameters"]["witness"]["threshold"], 1);

    assert!(
        sign_registration_did_evidence_draft(&prepared.submit_body, Timestamp::now(), &[93u8; 32])
            .is_err()
    );
    let proof = sign_did_webvh_witness_proof(&prepared.version_id, &witness_seed);
    assert_eq!(proof["type"], "DataIntegrityProof");
    assert_eq!(proof["cryptosuite"], "eddsa-jcs-2022");
    assert_eq!(
        proof["verificationMethod"],
        format!("did:key:{witness_key}#{witness_key}")
    );
}

#[test]
fn registration_evidence_matches_schema_and_rejects_jws_or_prefixed_signatures() {
    let (prepared, root_seed, created_at) = registration_fixture();
    let draft = sign_registration_did_evidence_draft(&prepared.submit_body, created_at, &root_seed)
        .unwrap();
    let registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()
        .unwrap()
        .unwrap();
    let schema = "ak.schema.registration_did_evidence.v1#/$defs/registration_did_evidence_draft";
    registry
        .validate_value(schema, &serde_json::to_value(&draft).unwrap())
        .unwrap();
    let binding = draft.canonical_control_proof_signing_bytes().unwrap();
    let object: Value = serde_json::from_slice(
        binding
            .strip_prefix(b"ak.registration_did_evidence_control_proof.v1\n")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        object["context"],
        "ak.registration_did_evidence_control_proof.v1"
    );
    let mut legacy_json = serde_json::to_value(&draft).unwrap();
    legacy_json["control_proof"]
        .as_object_mut()
        .unwrap()
        .remove("signature");
    legacy_json["control_proof"]["jws"] =
        json!(crate::jws::sign_jws_ed25519(&binding, &SigningKey::from_bytes(&root_seed)).unwrap());
    assert!(registry.validate_value(schema, &legacy_json).is_err());
    assert!(serde_json::from_value::<RegistrationDidEvidenceDraft>(legacy_json).is_err());

    let mut legacy = draft;
    legacy.control_proof.signature =
        base64url_encode(SigningKey::from_bytes(&root_seed).sign(&binding).to_bytes());
    verify_inception_evidence_draft(&prepared.submit_body, &legacy).unwrap();
    let prefixed = [
        b"ak.registration_did_evidence_control_proof.v1\n".as_slice(),
        &binding,
    ]
    .concat();
    legacy.control_proof.signature =
        crate::jws::sign_jws_ed25519(&prefixed, &SigningKey::from_bytes(&root_seed))
            .unwrap()
            .split_once("..")
            .unwrap()
            .1
            .to_owned();
    assert!(verify_inception_evidence_draft(&prepared.submit_body, &legacy).is_err());
}

#[test]
fn registration_control_signature_verifies_the_independent_spec_known_answer() {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let fixture: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("fixtures/published-did-registration-fixture.json")).unwrap(),
    )
    .unwrap();
    // This is only a cryptographic KAT, never native authority coverage.
    let evidence = &fixture["request"]["published_identity"]["registration_did_evidence_draft"];
    let mut binding = serde_json::Map::new();
    for field in [
        "principal_id",
        "did",
        "adapter_version",
        "method_history_head",
        "version_id",
        "control_key_digest",
    ] {
        binding.insert(field.into(), evidence[field].clone());
    }
    binding.insert(
        "context".into(),
        json!("ak.registration_did_evidence_control_proof.v1"),
    );
    binding.insert(
        "method_evidence_digest".into(),
        json!(arkret_canonical::canonical::canonical_sha256(&evidence["method_evidence"]).unwrap()),
    );
    for field in ["verification_method", "created_at"] {
        binding.insert(field.into(), evidence["control_proof"][field].clone());
    }
    let bytes = [
        b"ak.registration_did_evidence_control_proof.v1\n".as_slice(),
        &arkret_canonical::canonical::canonical_json_bytes(&binding).unwrap(),
    ]
    .concat();
    let key_bytes: [u8; 32] =
        arkret_canonical::base64url_decode(fixture["control_public_key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    let key = crate::proof::PublicKeyMaterial::Ed25519Multibase {
        value: arkret_canonical::ed25519_pubkey_to_did_key_multibase(&key_bytes),
    };
    crate::verify_ed25519_raw_transcript_signature(
        &bytes,
        evidence["control_proof"]["signature"].as_str().unwrap(),
        &key,
    )
    .unwrap();
}

#[test]
fn frozen_registration_evidence_rejects_mutation_and_omission() {
    let (prepared, root_seed, created_at) = registration_fixture();
    let draft = sign_registration_did_evidence_draft(&prepared.submit_body, created_at, &root_seed)
        .unwrap();
    verify_inception_evidence_draft(&prepared.submit_body, &draft).unwrap();

    let mut mutated = draft.clone();
    mutated.method_evidence.document_digest =
        Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap();
    assert!(verify_inception_evidence_draft(&prepared.submit_body, &mutated).is_err());

    let mut signature_invalid = draft.clone();
    signature_invalid.control_proof.signature = "AA".to_owned();
    assert!(verify_inception_evidence_draft(&prepared.submit_body, &signature_invalid).is_err());

    let mut wrong_head_pin = draft.clone();
    wrong_head_pin.method_history_head = format!("sha256:{}", "1".repeat(64));
    assert!(verify_inception_evidence_draft(&prepared.submit_body, &wrong_head_pin).is_err());

    let mut wrong_key_pin = draft.clone();
    wrong_key_pin.control_key_digest = Hash::new(format!("sha256:{}", "2".repeat(64))).unwrap();
    assert!(verify_inception_evidence_draft(&prepared.submit_body, &wrong_key_pin).is_err());

    let mut omitted = serde_json::to_value(&draft).unwrap();
    omitted.as_object_mut().unwrap().remove("method_evidence");
    assert!(serde_json::from_value::<RegistrationDidEvidenceDraft>(omitted).is_err());
}

#[test]
fn completed_evidence_has_exactly_one_branch_clock() {
    let (prepared, seed, at) = registration_fixture();
    let draft = sign_registration_did_evidence_draft(&prepared.submit_body, at, &seed).unwrap();
    let accepted = draft.clone().accept(at).unwrap();
    let validated = draft.finalize_published(at).unwrap();
    for evidence in [accepted, validated] {
        let mut value = serde_json::to_value(&evidence).unwrap();
        let decode = |v| serde_json::from_value::<arkret_wire::RegistrationDidEvidence>(v);
        assert_eq!(decode(value.clone()).unwrap(), evidence);
        let (present, absent) = if evidence.accepted_at().is_some() {
            ("accepted_at", "validated_at")
        } else {
            ("validated_at", "accepted_at")
        };
        assert!(value.get(absent).is_none());
        value[absent] = value[present].clone();
        assert!(decode(value.clone()).is_err());
        value[absent] = serde_json::Value::Null;
        assert!(decode(value.clone()).is_err());
        value.as_object_mut().unwrap().remove(absent);
        value.as_object_mut().unwrap().remove(present);
        assert!(decode(value).is_err());
    }
}

#[test]
fn registration_evidence_accepts_every_registry_acceptance_instant() {
    let (prepared, root_seed, created_at) = registration_fixture();
    let draft = sign_registration_did_evidence_draft(&prepared.submit_body, created_at, &root_seed)
        .unwrap();
    // `accepted_at` is the registry's own clock and `control_proof.created_at`
    // is the signer's; the pair carries no causal order, so every delta below
    // -- including the smallest representable millisecond step and a large
    // skew in either direction -- MUST survive this comparison alone.
    for delta in [
        SignedDuration::ZERO,
        SignedDuration::from_millis(-1),
        SignedDuration::from_millis(1),
        SignedDuration::from_secs(-3),
        SignedDuration::from_secs(3),
        SignedDuration::from_hours(-30),
        SignedDuration::from_hours(30),
    ] {
        let evidence = draft
            .clone()
            .accept(created_at + delta)
            .expect("cross-Authority acceptance time must never be range-checked");
        assert_eq!(evidence.accepted_at(), Some(created_at + delta));
        assert_eq!(evidence.control_proof.created_at, created_at);
        evidence.validate_shape().unwrap();
        evidence.canonical_digest().unwrap();
        verify_inception_evidence_draft(&prepared.submit_body, &evidence.draft())
            .expect("frozen evidence must still verify against the exact operation");
    }
}

#[test]
fn registration_evidence_rejects_a_control_proof_time_changed_after_signing() {
    let (prepared, root_seed, created_at) = registration_fixture();
    let evidence =
        sign_registration_did_evidence_draft(&prepared.submit_body, created_at, &root_seed)
            .unwrap()
            .accept(created_at - SignedDuration::from_secs(2))
            .unwrap();

    let mut tampered = evidence.draft();
    tampered.control_proof.created_at = created_at - SignedDuration::from_secs(4);
    assert!(verify_inception_evidence_draft(&prepared.submit_body, &tampered).is_err());
}

#[test]
fn selects_the_key_effective_at_the_exact_issued_at_boundary() {
    let fixture = history_fixture();
    let before_rotation = validate_webvh_history_at(
        &fixture.did,
        &fixture.entries,
        fixture.second_time - SignedDuration::from_millis(1),
    )
    .unwrap();
    assert_eq!(
        before_rotation.active_update_key_multibase,
        fixture.first_key
    );
    assert_eq!(
        before_rotation
            .document
            .pointer("/verificationMethod/0/publicKeyMultibase")
            .and_then(Value::as_str),
        Some(fixture.first_assertion_key.as_str())
    );

    let at_rotation =
        validate_webvh_history_at(&fixture.did, &fixture.entries, fixture.second_time).unwrap();
    assert_eq!(at_rotation.active_update_key_multibase, fixture.second_key);
    assert_eq!(
        at_rotation
            .document
            .pointer("/verificationMethod/0/publicKeyMultibase")
            .and_then(Value::as_str),
        Some(fixture.second_assertion_key.as_str())
    );
    assert_eq!(at_rotation.version_created_at, fixture.second_time);
}

#[test]
fn rejects_a_forked_or_reordered_history() {
    let mut fixture = history_fixture();
    fixture.entries[1]["versionId"] = Value::String("2-zfork".to_owned());
    let error =
        validate_webvh_history_at(&fixture.did, &fixture.entries, fixture.second_time).unwrap_err();
    assert!(error.to_string().contains("versionId hash is invalid"));

    let mut fixture = history_fixture();
    fixture.entries[1]["versionTime"] = Value::String(
        fixture
            .first_time
            .utc_datetime()
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
    );
    let error =
        validate_webvh_history_at(&fixture.did, &fixture.entries, fixture.second_time).unwrap_err();
    assert!(
        error.to_string().contains("versionId hash is invalid")
            || error.to_string().contains("fork or reorder")
            || error
                .to_string()
                .contains("versionTime is not strictly increasing")
    );
}

#[test]
fn rejects_a_cryptographically_valid_deactivated_history_point() {
    let mut fixture = history_fixture();
    let previous_version_id = fixture.entries[0]["versionId"].as_str().unwrap().to_owned();
    let entry = &mut fixture.entries[1];
    entry["parameters"]["deactivated"] = Value::Bool(true);
    entry.as_object_mut().unwrap().remove("proof");
    let version_hash = sha256_multihash_base58btc(
        &canonical_bytes(&strip_for_hash(entry, &previous_version_id)).unwrap(),
    );
    entry["versionId"] = Value::String(format!("2-{version_hash}"));
    let signing = SigningKey::from_bytes(&fixture.second_seed);
    let proof = build_proof(entry, &signing, &fixture.second_key).unwrap();
    entry["proof"] = Value::Array(vec![proof]);

    let error =
        validate_webvh_history_at(&fixture.did, &fixture.entries, fixture.second_time).unwrap_err();
    assert!(error.to_string().contains("deactivated"));
}

#[test]
fn agent_inception_precedes_and_does_not_depend_on_pcr_binding() {
    let endpoint = Url::parse("https://agents.example/").unwrap();
    let controller_principal_id = DidCoreId::new("ak:did_core:web:controller.example").unwrap();
    let root_seed = [0x61; SECRET_KEY_LENGTH];
    let next_seed = [0x62; SECRET_KEY_LENGTH];
    let future_seed = [0x63; SECRET_KEY_LENGTH];
    let next_public = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(&next_seed)
            .verifying_key()
            .to_bytes(),
    );
    let future_public = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(&future_seed)
            .verifying_key()
            .to_bytes(),
    );
    let inception_time = Timestamp::from_utc_calendar(2026, 8, 11, 6, 0, 0).unwrap();
    let inception = prepare_agent_inception(&AgentInceptionInput {
        principal_endpoint: &endpoint,
        local_id: "agent-01",
        controller_principal_id: &controller_principal_id,
        version_created_at: inception_time,
        root_seed: &root_seed,
        next_root_public_key_multibase: &next_public,
    })
    .unwrap();
    let inception_services = inception.log_entry["state"]["service"].as_array().unwrap();
    assert_eq!(inception_services.len(), 2);
    assert!(
        serde_json::to_string(&inception.log_entry)
            .unwrap()
            .find("ArkretPrincipalControlRealm")
            .is_none()
    );

    let realm_id =
        arkret_wire::RealmId::new("ak:realm:AZbOMvW-csKhom4LhjgFr2cuYB-cQ9oR21-cRX94cL9M").unwrap();
    let scope_digest = Hash::new(format!("sha256:{}", "7".repeat(64))).unwrap();
    let genesis_accepted_at = inception_time + SignedDuration::from_millis(1422);
    let binding_time = inception_time + SignedDuration::from_millis(1935);
    let binding = prepare_agent_binding_update(&AgentBindingUpdateInput {
        did: &inception.did,
        local_id: &inception.local_id,
        previous_entries: std::slice::from_ref(&inception.log_entry),
        version_created_at: binding_time,
        current_root_seed: &next_seed,
        next_root_public_key_multibase: &future_public,
        controller_principal_id: &controller_principal_id,
        principal_control_realm_id: &realm_id,
        requested_scope_digest: &scope_digest,
    })
    .unwrap();
    let entries = vec![inception.log_entry.clone(), binding.log_entry.clone()];
    let did = Did::new(inception.did.clone()).unwrap();
    let before_binding = validate_webvh_history_at(&did, &entries, genesis_accepted_at).unwrap();
    assert_eq!(before_binding.version_id, inception.version_id);
    let at_binding = validate_webvh_history_at(&did, &entries, binding_time).unwrap();
    assert_eq!(at_binding.version_id, binding.version_id);
    assert_eq!(at_binding.version_created_at, binding_time);
    assert!(at_binding.version_created_at > genesis_accepted_at);
    assert!(binding.version_id.starts_with("2-"));
    let services = binding.log_entry["state"]["service"].as_array().unwrap();
    assert_eq!(services.len(), 3);
    assert_eq!(
        services[2].pointer("/serviceEndpoint/realm_id"),
        Some(&Value::String(realm_id.to_string()))
    );
    assert_eq!(
        services[2].pointer("/serviceEndpoint/authorization_ref"),
        Some(&Value::String(format!(
            "{}#managed-controller",
            inception.did
        )))
    );
}
