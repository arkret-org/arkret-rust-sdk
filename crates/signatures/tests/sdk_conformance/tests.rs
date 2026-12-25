use super::*;

fn valid_claim() -> SdkConformanceClaim {
    SdkConformanceClaim {
        sdk_name: "arkret-rust-sdk".to_owned(),
        sdk_version: "0.3.0".to_owned(),
        sdk_artifact: SdkArtifactSubject {
            uri: "urn:arkret:sdk:test".to_owned(),
            digest: format!("sha256:{}", "2".repeat(64)),
        },
        specification_revision: "1".repeat(40),
        contract_digest: format!("sha256:{}", "3".repeat(64)),
        issued_at: "2026-07-11T00:00:00.000Z".parse().unwrap(),
        issuer: SdkClaimIssuer {
            id: DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            verification_method: DidUrl::new("did:webvh:z6mkfixture:release.example#claim-key-1")
                .unwrap(),
        },
        clause_claims: vec![SdkClauseClaim {
            clause_id: "AK-SDK-001".to_owned(),
            verdict: SdkClauseVerdict::Pass,
            evidence: vec![SdkConformanceEvidence {
                kind: SdkEvidenceKind::VectorResult,
                evidence_ref: "ci://run/1".to_owned(),
                digest: format!("sha256:{}", "4".repeat(64)),
                covers_vectors: Some(vec![
                    "ak.vector.sdk.envelope_precheck_rejects_before_consumption.v1".to_owned(),
                ]),
            }],
            rationale: None,
        }],
        build_variants: None,
        proof: SdkConformanceProof {
            verification_method: DidUrl::new(
                "did:webvh:z6mkfixture:release.example#claim-key-1".to_owned(),
            )
            .expect("valid did url"),
            signature: "A".repeat(86),
        },
    }
}

fn claim_with_build_variants() -> SdkConformanceClaim {
    let variants = vec![SdkBuildVariant {
        variant_id: "full-native".to_owned(),
        features: vec!["client".to_owned(), "mls".to_owned()],
        configuration: [(
            "rust:target".to_owned(),
            "x86_64-pc-windows-msvc".to_owned(),
        )]
        .into(),
        claimed_profiles: vec!["ak.profile.chat_mvp.v1".to_owned()],
    }];
    let inventory_bytes = canonical::canonical_json_bytes(&variants).unwrap();
    let inventory_digest = canonical::sha256_digest(&inventory_bytes);
    let mut claim = valid_claim();
    claim.clause_claims.push(SdkClauseClaim {
        clause_id: "AK-SDK-015".to_owned(),
        verdict: SdkClauseVerdict::Pass,
        evidence: vec![SdkConformanceEvidence {
            kind: SdkEvidenceKind::BuildVariantInventory,
            evidence_ref: "ci://run/1/build-variants".to_owned(),
            digest: inventory_digest,
            covers_vectors: None,
        }],
        rationale: None,
    });
    claim.build_variants = Some(variants);
    claim
}

#[test]
fn duplicate_clause_claim_is_rejected() {
    let mut claim = valid_claim();
    claim.clause_claims.push(claim.clause_claims[0].clone());
    assert!(matches!(
        claim.validate(["AK-SDK-001"]),
        Err(SdkConformanceClaimError::DuplicateClauseClaim(_))
    ));
}

#[test]
fn proof_rejects_legacy_key_alias_and_algorithm() {
    let proof = serde_json::to_value(valid_claim().proof).unwrap();
    for (key, value) in [
        ("kid", proof["verification_method"].clone()),
        ("signature_algorithm", serde_json::json!("Ed25519")),
    ] {
        let mut invalid = proof.clone();
        invalid[key] = value;
        assert!(serde_json::from_value::<SdkConformanceProof>(invalid).is_err());
    }
}

#[test]
fn signing_bytes_are_domain_separated_and_omit_proof() {
    let claim = valid_claim();
    let bytes = claim.signing_bytes().unwrap();
    assert!(bytes.starts_with(b"arkret-sdk-conformance-claim-v1\n{"));
    let canonical = std::str::from_utf8(&bytes).unwrap();
    assert!(!canonical.contains("\"proof\""));
    assert!(canonical.contains("\"sdk_artifact\""));
}

#[test]
fn build_variant_inventory_is_validated_and_signed() {
    let claim = claim_with_build_variants();
    claim
        .validate(["AK-SDK-001", "AK-SDK-015"])
        .expect("valid registered build inventory");
    let signing = String::from_utf8(claim.signing_bytes().unwrap()).unwrap();
    assert!(signing.contains("\"build_variants\""));
    assert!(signing.contains("\"build_variant_inventory\""));
}

#[test]
fn duplicate_variant_id_is_rejected() {
    let mut claim = claim_with_build_variants();
    let variants = claim.build_variants.as_mut().unwrap();
    variants.push(variants[0].clone());
    assert!(matches!(
        claim.validate(["AK-SDK-001", "AK-SDK-015"]),
        Err(SdkConformanceClaimError::InvalidField(field))
            if field.contains("variant_id")
    ));
}

#[test]
fn changed_build_configuration_invalidates_inventory_commitment() {
    let mut claim = claim_with_build_variants();
    claim.build_variants.as_mut().unwrap()[0]
        .configuration
        .insert(
            "rust:target".to_owned(),
            "wasm32-unknown-unknown".to_owned(),
        );
    assert!(matches!(
        claim.validate(["AK-SDK-001", "AK-SDK-015"]),
        Err(SdkConformanceClaimError::BindingMismatch(_))
    ));
}

#[test]
fn unregistered_variant_profile_is_rejected() {
    let mut claim = claim_with_build_variants();
    claim.build_variants.as_mut().unwrap()[0].claimed_profiles =
        vec!["ak.profile.unregistered.v1".to_owned()];
    assert!(matches!(
        claim.validate(["AK-SDK-001", "AK-SDK-015"]),
        Err(SdkConformanceClaimError::InvalidField(field))
            if field.contains("claimed_profiles")
    ));
}

#[test]
fn mismatched_build_inventory_digest_is_rejected() {
    let mut claim = claim_with_build_variants();
    claim
        .clause_claims
        .iter_mut()
        .find(|clause| clause.clause_id == "AK-SDK-015")
        .unwrap()
        .evidence[0]
        .digest = format!("sha256:{}", "9".repeat(64));
    assert!(matches!(
        claim.validate(["AK-SDK-001", "AK-SDK-015"]),
        Err(SdkConformanceClaimError::BindingMismatch(field))
            if field.contains("build_variant_inventory")
    ));
}

#[test]
fn fixture_schema_cases_match_the_release_schema() {
    let artifacts =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../arkret/spec/v1/artifacts");
    let path = artifacts.join("../../../tools/data/sdk-conformance-claim-fixture.json");
    let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let schema: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("../../../tools/data/sdk-conformance-claim.schema.json"))
            .unwrap(),
    )
    .unwrap();
    let mut registry = arkret_schema_conformance::ProtocolSchemaRegistry::new();
    for entry in std::fs::read_dir(artifacts.join("schemas")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        if document.get("$id").and_then(Value::as_str).is_some() {
            registry
                .register_reference_document_from(document, path.display().to_string())
                .unwrap();
        }
    }
    registry.register("test:sdk-conformance-claim", schema);
    for case in fixture["schema_validation_cases"].as_array().unwrap() {
        let expect_valid = case["expect_valid"].as_bool().unwrap();
        let validation = registry.validate_value("test:sdk-conformance-claim", &case["instance"]);
        let accepted = validation.is_ok();
        assert_eq!(
            accepted, expect_valid,
            "fixture case {} drifted: {validation:?}",
            case["case_id"],
        );
    }
}

#[test]
fn validate_against_checks_bindings_and_signature() {
    let claim = valid_claim();
    claim
        .validate_against(
            ["AK-SDK-001"],
            &claim.sdk_artifact.digest,
            &claim.specification_revision,
            &claim.contract_digest,
            |issuer, proof, bytes| {
                proof.verification_method == issuer.verification_method
                    && bytes.starts_with(b"arkret-sdk-conformance-claim-v1\n")
            },
        )
        .unwrap();
    assert!(matches!(
        claim.validate_against(
            ["AK-SDK-001"],
            &claim.sdk_artifact.digest,
            &claim.specification_revision,
            &claim.contract_digest,
            |_, _, _| false,
        ),
        Err(SdkConformanceClaimError::SignatureInvalid)
    ));
}

#[test]
fn formal_contract_digest_and_vector_evidence_are_generated_from_artifacts() {
    let artifacts =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../arkret/spec/v1/artifacts");
    let profiles: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("profiles/conformance-profiles.json")).unwrap(),
    )
    .unwrap();
    let registry: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("registry/vector-registry.json")).unwrap(),
    )
    .unwrap();
    let active = registry["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["status"] == "active")
        .map(|row| row["vector"].as_str().unwrap())
        .collect::<Vec<_>>();
    let contract_value = &profiles["sdk_conformance_contract"];
    let contract = SdkConformanceContract::from_value(contract_value, active).unwrap();
    let claims: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("../../../tools/data/sdk-conformance-claim-fixture.json"))
            .unwrap(),
    )
    .unwrap();
    let bound_claim: SdkConformanceClaim = serde_json::from_value(
        claims["schema_validation_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["case_id"] == "valid_signed_artifact_bound_claim")
            .unwrap()["instance"]
            .clone(),
    )
    .unwrap();
    assert_eq!(contract.digest(), bound_claim.contract_digest);

    let evidence = contract
        .vector_result_evidence(
            "AK-SDK-014",
            "ci://run/identity-test-material",
            format!("sha256:{}", "7".repeat(64)),
        )
        .unwrap();
    assert_eq!(
        evidence.covers_vectors.unwrap(),
        vec![
            "ak.vector.identity.reserved_test_identifier_rejected.v1".to_owned(),
            "ak.vector.identity.test_signing_material_rejected.v1".to_owned(),
        ]
    );
}

#[test]
fn contract_validation_rejects_missing_or_out_of_clause_vector_coverage() {
    let contract_value = serde_json::json!({
        "clauses": [{
            "clause_id": "AK-SDK-001",
            "grades": ["V"],
            "source_anchor": "spec/test",
            "summary": "test",
            "required_evidence": ["vector_result"],
            "vector_evidence": {
                "vectors": ["ak.vector.sdk.sample.v1"],
                "decision_points": [{
                    "id": "sample",
                    "requirement": "sample decision",
                    "vectors": ["ak.vector.sdk.sample.v1"]
                }]
            }
        }]
    });
    let contract = SdkConformanceContract::from_value(
        &contract_value,
        ["ak.vector.sdk.sample.v1", "ak.vector.sdk.other.v1"],
    )
    .unwrap();
    let mut claim = valid_claim();
    claim.contract_digest = contract.digest().to_owned();
    claim.clause_claims[0].evidence[0].covers_vectors = Some(vec![]);
    assert!(matches!(
        claim.validate(contract.clause_ids()),
        Err(SdkConformanceClaimError::InvalidField(field))
            if field == "vector_result.covers_vectors"
    ));

    claim.clause_claims[0].evidence[0].covers_vectors =
        Some(vec!["ak.vector.sdk.other.v1".to_owned()]);
    assert!(matches!(
        contract.validate_claim_coverage(&claim),
        Err(SdkConformanceClaimError::VectorCoverage(_))
    ));

    claim.clause_claims[0].evidence[0].covers_vectors =
        Some(vec!["ak.vector.sdk.sample.v1".to_owned()]);
    contract.validate_claim_coverage(&claim).unwrap();
}

#[test]
fn non_vector_evidence_cannot_claim_vector_coverage() {
    let mut claim = claim_with_build_variants();
    claim
        .clause_claims
        .iter_mut()
        .find(|clause| clause.clause_id == "AK-SDK-015")
        .unwrap()
        .evidence[0]
        .covers_vectors = Some(vec!["ak.vector.sdk.sample.v1".to_owned()]);
    assert!(matches!(
        claim.validate(["AK-SDK-001", "AK-SDK-015"]),
        Err(SdkConformanceClaimError::InvalidField(field))
            if field == "covers_vectors is only valid for vector_result"
    ));
}

#[test]
fn acceptable_set_allows_each_alternative_and_rejects_foreign_or_missing_evidence() {
    let contract = SdkConformanceContract::from_value(
        &serde_json::json!({
            "clauses": [{
                "clause_id": "AK-SDK-001",
                "grades": ["V", "U"],
                "source_anchor": "spec/test",
                "summary": "alternative evidence",
                "required_evidence": ["vector_result", "code_audit"],
                "vector_evidence": {
                    "vectors": ["ak.vector.sdk.sample.v1"],
                    "decision_points": [{
                        "id": "sample",
                        "requirement": "sample decision",
                        "vectors": ["ak.vector.sdk.sample.v1"]
                    }]
                }
            }]
        }),
        ["ak.vector.sdk.sample.v1"],
    )
    .unwrap();
    let mut claim = valid_claim();
    claim.contract_digest = contract.digest().to_owned();
    let vector = contract
        .vector_result_evidence(
            "AK-SDK-001",
            "urn:test:vector",
            format!("sha256:{}", "4".repeat(64)),
        )
        .unwrap();
    let audit = SdkConformanceEvidence {
        kind: SdkEvidenceKind::CodeAudit,
        evidence_ref: "urn:test:audit".to_owned(),
        digest: format!("sha256:{}", "5".repeat(64)),
        covers_vectors: None,
    };
    let foreign = SdkConformanceEvidence {
        kind: SdkEvidenceKind::ConfigAudit,
        ..audit.clone()
    };
    for verdict in [SdkClauseVerdict::Pass, SdkClauseVerdict::Fail] {
        claim.clause_claims[0].verdict = verdict;
        for evidence in [
            vec![vector.clone()],
            vec![audit.clone()],
            vec![vector.clone(), audit.clone()],
        ] {
            claim.clause_claims[0].evidence = evidence;
            claim
                .validate_against_contract(
                    &contract,
                    &claim.sdk_artifact.digest,
                    &claim.specification_revision,
                    |_, _, _| true,
                )
                .unwrap();
        }
        for evidence in [vec![foreign.clone()], vec![audit.clone(), foreign.clone()]] {
            claim.clause_claims[0].evidence = evidence;
            assert!(matches!(
                claim.validate_against_contract(
                    &contract, &claim.sdk_artifact.digest, &claim.specification_revision,
                    |_, _, _| true,
                ),
                Err(SdkConformanceClaimError::InvalidField(field)) if field.contains("acceptable set")
            ));
        }
        claim.clause_claims[0].evidence.clear();
        assert!(matches!(
            contract.validate_claim_coverage(&claim),
            Err(SdkConformanceClaimError::MissingEvidence(_))
        ));
        claim.clause_claims[0].evidence = vec![vector.clone(), audit.clone()];
        claim.clause_claims[0].evidence[0].covers_vectors = Some(Vec::new());
        assert!(matches!(
            contract.validate_claim_coverage(&claim),
            Err(SdkConformanceClaimError::VectorCoverage(_))
        ));
    }
}
