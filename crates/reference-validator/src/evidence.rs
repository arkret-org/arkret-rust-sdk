//! Tier 0 `core-interop-evidence.json` merger, Ed25519 signer, and contract verifier.

use std::collections::BTreeSet;
use std::path::Path;

use arkret_canonical::{
    Timestamp, base64url_decode, base64url_encode, canonical_json_bytes,
    canonical_json_value_bytes, decode_ed25519_multibase, sha256_digest,
};
use arkret_identifiers::{Did, DidCoreId};
use arkret_identity::test_material::{
    PublicKeyFingerprintInput, enforce_formal_test_material_policy,
};
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::proof::verify_ed25519_raw_transcript_signature;
use arkret_wire::DidUrl;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{
    Result, ValidatorError, ensure_closed_object, is_non_zero_git_sha40, is_non_zero_sha256_digest,
    parse_strict_json_document,
};

pub const CORE_INTEROP_EVIDENCE_SCHEMA_VERSION: &str = "1";
pub const CERTIFICATION_TIER_0: &str = "tier_0_core_interop";
pub const CORE_INTEROP_EVIDENCE_DOMAIN_PREFIX: &[u8] = b"arkret-core-interop-evidence-v1\n";

pub const REQUIRED_TIER_0_SUITES: &[&str] = &[
    "core_event_store",
    "sync",
    "state",
    "capability",
    "security_negative",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRunnerInfo {
    pub name: String,
    pub version: String,
    pub runner_artifact_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteExecutionReport {
    pub suite: String,
    pub verdict: String,
    pub executed_cases: u64,
    pub passed_cases: u64,
    pub failed_cases: u64,
    pub transcript_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImplementationInteropReport {
    pub implementation_id: String,
    pub implementation_version: String,
    pub artifact_digest: String,
    pub service_describe_digest: String,
    pub client_session_authentication: String,
    pub claimed_tier_0_profiles: Vec<String>,
    pub runner_result: String,
    pub passed_suites: Vec<String>,
    pub suite_results: Vec<SuiteExecutionReport>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceIssuer {
    pub id: String,
    pub verification_method: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceProof {
    pub verification_method: String,
    pub signature: String,
}

/// Top-level `core-interop-evidence.json` document matching `arkret` and `release_gate.py`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreInteropEvidence {
    pub schema_version: String,
    pub certification_tier: String,
    pub specification_revision: String,
    pub contract_digest: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub generated_at: Timestamp,
    pub runner: EvidenceRunnerInfo,
    pub implementations: Vec<ImplementationInteropReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<EvidenceIssuer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<EvidenceProof>,
}

/// Verdict returned by `verify-evidence`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceVerificationVerdict {
    pub valid: bool,
    pub contract_digest_matches: bool,
    pub independent_passing_implementations: usize,
    pub signature_present: bool,
    pub signature_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_contract_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// Compute `"sha256:" +
/// hex(sha256(JCS(conformance_profiles["certification_tiers"]["tiers"]["tier_0_core_interop"])))`.
pub fn compute_tier_0_contract_digest(spec_artifacts_dir: &Path) -> Result<String> {
    let (_, tier_0_doc) = load_tier_0_contract_node(spec_artifacts_dir)?;
    let jcs_bytes = canonical_json_value_bytes(&tier_0_doc)?;
    Ok(sha256_digest(&jcs_bytes))
}

pub(crate) fn load_tier_0_contract_node(
    spec_artifacts_dir: &Path,
) -> Result<(BTreeSet<String>, Value)> {
    let profiles_path = spec_artifacts_dir
        .join("profiles")
        .join("conformance-profiles.json");
    let raw = std::fs::read(&profiles_path)?;
    let doc = parse_strict_json_document(&raw)?;
    let tier_0 = doc
        .get("certification_tiers")
        .and_then(|ct| ct.get("tiers"))
        .and_then(|tiers| tiers.get(CERTIFICATION_TIER_0))
        .ok_or_else(|| {
            ValidatorError::Protocol(
                "conformance-profiles.json is missing certification_tiers.tiers.tier_0_core_interop"
                    .to_owned(),
            )
        })?
        .clone();
    let allowed_profiles: BTreeSet<String> = tier_0
        .get("profiles")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ValidatorError::Protocol(
                "tier_0_core_interop.profiles must be a non-empty string array".to_owned(),
            )
        })?
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    Ok((allowed_profiles, tier_0))
}

pub(crate) fn parse_implementation_report_json(
    raw_bytes: &[u8],
) -> Result<ImplementationInteropReport> {
    let doc = parse_strict_json_document(raw_bytes)?;
    validate_closed_implementation_node(&doc, "implementation_report")?;
    Ok(serde_json::from_value(doc)?)
}

fn validate_closed_implementation_node(doc: &Value, context: &str) -> Result<()> {
    let obj = ensure_closed_object(
        doc,
        context,
        &[
            "implementation_id",
            "implementation_version",
            "artifact_digest",
            "service_describe_digest",
            "client_session_authentication",
            "claimed_tier_0_profiles",
            "runner_result",
            "passed_suites",
            "suite_results",
        ],
    )?;
    if let Some(suites) = obj.get("suite_results").and_then(Value::as_array) {
        for (idx, suite_doc) in suites.iter().enumerate() {
            ensure_closed_object(
                suite_doc,
                &format!("{context}.suite_results[{idx}]"),
                &[
                    "suite",
                    "verdict",
                    "executed_cases",
                    "passed_cases",
                    "failed_cases",
                    "transcript_digest",
                ],
            )?;
        }
    }
    Ok(())
}

/// Merge two or more single-implementation Tier 0 reports into `CoreInteropEvidence`.
pub fn merge_implementation_reports(
    spec_artifacts_dir: &Path,
    specification_revision: &str,
    runner_artifact_digest: &str,
    generated_at: Timestamp,
    mut reports: Vec<ImplementationInteropReport>,
) -> Result<CoreInteropEvidence> {
    if !is_non_zero_git_sha40(specification_revision) {
        return Err(ValidatorError::Protocol(format!(
            "specification_revision '{specification_revision}' must be a non-zero 40-char lowercase hex Git SHA"
        )));
    }
    if !is_non_zero_sha256_digest(runner_artifact_digest) {
        return Err(ValidatorError::Protocol(format!(
            "runner_artifact_digest '{runner_artifact_digest}' must be a non-zero sha256:<64-lowercase-hex> digest"
        )));
    }
    if reports.len() < 2 {
        return Err(ValidatorError::Protocol(format!(
            "merge-evidence requires at least 2 implementation reports, got {}",
            reports.len()
        )));
    }

    let (tier_0_profiles, tier_0_doc) = load_tier_0_contract_node(spec_artifacts_dir)?;
    let contract_digest = sha256_digest(&canonical_json_value_bytes(&tier_0_doc)?);

    reports.sort_by(|left, right| {
        left.implementation_id
            .cmp(&right.implementation_id)
            .then_with(|| left.artifact_digest.cmp(&right.artifact_digest))
    });

    for report in &reports {
        validate_implementation_semantics(report, &tier_0_profiles)?;
    }

    let normalized_ts = arkret_canonical::normalize_timestamp_canonical(generated_at);
    Ok(CoreInteropEvidence {
        schema_version: CORE_INTEROP_EVIDENCE_SCHEMA_VERSION.to_owned(),
        certification_tier: CERTIFICATION_TIER_0.to_owned(),
        specification_revision: specification_revision.to_owned(),
        contract_digest,
        generated_at: normalized_ts,
        runner: EvidenceRunnerInfo {
            name: "arkret-reference-validator".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            runner_artifact_digest: runner_artifact_digest.to_owned(),
        },
        implementations: reports,
        issuer: None,
        proof: None,
    })
}

/// Attach an Ed25519 signature over `b"arkret-core-interop-evidence-v1\n" +
/// JCS(doc_without_proof)`.
pub fn sign_core_interop_evidence(
    evidence: &mut CoreInteropEvidence,
    issuer_did_core: &str,
    verification_method: &str,
    signing_key: &SigningKey,
    allow_published_fixture_material: bool,
) -> Result<()> {
    let core_id = DidCoreId::new(issuer_did_core.to_owned())?;
    let vm_url = DidUrl::new(verification_method.to_owned())
        .map_err(|err| ValidatorError::Protocol(err.to_owned()))?;
    let did_opt = vm_url
        .as_str()
        .split_once('#')
        .and_then(|(base, _)| Did::new(base.to_owned()).ok());

    if !allow_published_fixture_material {
        let key_bytes = signing_key.verifying_key().to_bytes();
        enforce_formal_test_material_policy(
            Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(&key_bytes)),
            did_opt.as_ref(),
            Some(&vm_url),
            None,
        )
        .map_err(|err| ValidatorError::Protocol(err.to_string()))?;
    }

    evidence.issuer = Some(EvidenceIssuer {
        id: core_id.to_string(),
        verification_method: vm_url.to_string(),
    });
    evidence.proof = None;

    let signing_input = build_evidence_signing_input(evidence)?;
    let sig = signing_key.sign(&signing_input);
    let encoded_sig = base64url_encode(sig.to_bytes());

    evidence.proof = Some(EvidenceProof {
        verification_method: vm_url.to_string(),
        signature: encoded_sig,
    });
    Ok(())
}

/// Verify a `core-interop-evidence.json` byte slice against `<spec-artifacts>`,
/// `conformance-profiles.json`, and optional/required Ed25519 issuer signature.
pub fn verify_core_interop_evidence(
    spec_artifacts_dir: &Path,
    raw_bytes: &[u8],
    public_key: Option<&PublicKeyMaterial>,
    require_signature: bool,
    allow_published_fixture_material: bool,
) -> Result<EvidenceVerificationVerdict> {
    let (tier_0_profiles, tier_0_doc) = load_tier_0_contract_node(spec_artifacts_dir)?;
    let expected_contract_digest = sha256_digest(&canonical_json_value_bytes(&tier_0_doc)?);

    let doc = match parse_strict_json_document(raw_bytes) {
        Ok(doc) => doc,
        Err(err) => {
            return Ok(EvidenceVerificationVerdict {
                valid: false,
                contract_digest_matches: false,
                independent_passing_implementations: 0,
                signature_present: false,
                signature_verified: false,
                expected_contract_digest: Some(expected_contract_digest),
                error_message: Some(err.to_string()),
            });
        }
    };

    if let Err(err) = validate_closed_evidence_document(&doc) {
        return Ok(EvidenceVerificationVerdict {
            valid: false,
            contract_digest_matches: false,
            independent_passing_implementations: 0,
            signature_present: false,
            signature_verified: false,
            expected_contract_digest: Some(expected_contract_digest),
            error_message: Some(err.to_string()),
        });
    }

    let evidence: CoreInteropEvidence = match serde_json::from_value(doc) {
        Ok(ev) => ev,
        Err(err) => {
            return Ok(EvidenceVerificationVerdict {
                valid: false,
                contract_digest_matches: false,
                independent_passing_implementations: 0,
                signature_present: false,
                signature_verified: false,
                expected_contract_digest: Some(expected_contract_digest),
                error_message: Some(err.to_string()),
            });
        }
    };

    let contract_digest_matches = evidence.contract_digest == expected_contract_digest
        && is_non_zero_sha256_digest(&evidence.contract_digest);

    if evidence.schema_version != CORE_INTEROP_EVIDENCE_SCHEMA_VERSION {
        return Ok(fail_evidence_verdict(
            contract_digest_matches,
            0,
            evidence.proof.is_some(),
            &expected_contract_digest,
            format!(
                "unsupported schema_version '{}', expected '1'",
                evidence.schema_version
            ),
        ));
    }
    if evidence.certification_tier != CERTIFICATION_TIER_0 {
        return Ok(fail_evidence_verdict(
            contract_digest_matches,
            0,
            evidence.proof.is_some(),
            &expected_contract_digest,
            format!(
                "certification_tier must equal 'tier_0_core_interop', got '{}'",
                evidence.certification_tier
            ),
        ));
    }
    if !is_non_zero_git_sha40(&evidence.specification_revision) {
        return Ok(fail_evidence_verdict(
            contract_digest_matches,
            0,
            evidence.proof.is_some(),
            &expected_contract_digest,
            "specification_revision must be a non-zero 40-char lowercase hex Git SHA".to_owned(),
        ));
    }
    if !contract_digest_matches {
        return Ok(fail_evidence_verdict(
            false,
            0,
            evidence.proof.is_some(),
            &expected_contract_digest,
            format!(
                "contract_digest '{}' does not match conformance-profiles.json Tier 0 digest '{}'",
                evidence.contract_digest, expected_contract_digest
            ),
        ));
    }
    if evidence.runner.name != "arkret-reference-validator"
        || evidence.runner.version.trim().is_empty()
        || !is_non_zero_sha256_digest(&evidence.runner.runner_artifact_digest)
    {
        return Ok(fail_evidence_verdict(
            true,
            0,
            evidence.proof.is_some(),
            &expected_contract_digest,
            "runner metadata is invalid or carries a zero/malformed runner_artifact_digest"
                .to_owned(),
        ));
    }

    if evidence.implementations.len() < 2 {
        return Ok(fail_evidence_verdict(
            true,
            evidence.implementations.len(),
            evidence.proof.is_some(),
            &expected_contract_digest,
            "evidence requires at least two independent implementations".to_owned(),
        ));
    }

    let mut passing_digests = BTreeSet::new();
    let mut passing_ids = BTreeSet::new();
    for report in &evidence.implementations {
        if let Err(err) = validate_implementation_semantics(report, &tier_0_profiles) {
            return Ok(fail_evidence_verdict(
                true,
                passing_digests.len(),
                evidence.proof.is_some(),
                &expected_contract_digest,
                err.to_string(),
            ));
        }
        if report.runner_result == "pass" {
            passing_digests.insert(report.artifact_digest.clone());
            passing_ids.insert(report.implementation_id.clone());
        }
    }

    if passing_digests.len() < 2 || passing_ids.len() < 2 {
        return Ok(fail_evidence_verdict(
            true,
            passing_digests.len(),
            evidence.proof.is_some(),
            &expected_contract_digest,
            "promotion readiness requires at least two distinct passing implementation_id and artifact_digest entries".to_owned(),
        ));
    }

    let signature_present = evidence.proof.is_some() || evidence.issuer.is_some();
    if require_signature && (evidence.proof.is_none() || evidence.issuer.is_none()) {
        return Ok(fail_evidence_verdict(
            true,
            passing_digests.len(),
            signature_present,
            &expected_contract_digest,
            "signature verification required, but issuer/proof is absent".to_owned(),
        ));
    }

    let mut signature_verified = false;
    if evidence.issuer.is_some() || evidence.proof.is_some() {
        let (Some(issuer), Some(proof)) = (&evidence.issuer, &evidence.proof) else {
            return Ok(fail_evidence_verdict(
                true,
                passing_digests.len(),
                true,
                &expected_contract_digest,
                "issuer and proof must either both be present or both be omitted".to_owned(),
            ));
        };
        if DidCoreId::new(issuer.id.clone()).is_err() {
            return Ok(fail_evidence_verdict(
                true,
                passing_digests.len(),
                true,
                &expected_contract_digest,
                format!("issuer.id '{}' is not a valid DidCoreId", issuer.id),
            ));
        }
        let Ok(vm_url) = DidUrl::new(proof.verification_method.clone()) else {
            return Ok(fail_evidence_verdict(
                true,
                passing_digests.len(),
                true,
                &expected_contract_digest,
                format!(
                    "proof.verification_method '{}' is not a valid DidUrl",
                    proof.verification_method
                ),
            ));
        };
        if issuer.verification_method != proof.verification_method {
            return Ok(fail_evidence_verdict(
                true,
                passing_digests.len(),
                true,
                &expected_contract_digest,
                "issuer.verification_method does not match proof.verification_method".to_owned(),
            ));
        }
        if proof.signature.len() != 86 {
            return Ok(fail_evidence_verdict(
                true,
                passing_digests.len(),
                true,
                &expected_contract_digest,
                format!(
                    "Ed25519 signature must be 86-char unpadded Base64URL, got len {}",
                    proof.signature.len()
                ),
            ));
        }
        let Ok(raw_sig) = base64url_decode(&proof.signature) else {
            return Ok(fail_evidence_verdict(
                true,
                passing_digests.len(),
                true,
                &expected_contract_digest,
                "proof.signature is not valid Base64URL".to_owned(),
            ));
        };
        if raw_sig.len() != 64 || base64url_encode(&raw_sig) != proof.signature {
            return Ok(fail_evidence_verdict(
                true,
                passing_digests.len(),
                true,
                &expected_contract_digest,
                "proof.signature violates 64-byte unpadded Base64URL bijection".to_owned(),
            ));
        }

        let resolved_key = match resolve_evidence_public_key(&vm_url, public_key) {
            Ok(k) => k,
            Err(msg) => {
                return Ok(fail_evidence_verdict(
                    true,
                    passing_digests.len(),
                    true,
                    &expected_contract_digest,
                    msg,
                ));
            }
        };
        let Ok(key_bytes) = resolved_key.ed25519_bytes() else {
            return Ok(fail_evidence_verdict(
                true,
                passing_digests.len(),
                true,
                &expected_contract_digest,
                "supplied public key is not a valid 32-byte Ed25519 key".to_owned(),
            ));
        };

        if !allow_published_fixture_material {
            let did_opt = vm_url
                .as_str()
                .split_once('#')
                .and_then(|(base, _)| Did::new(base.to_owned()).ok());
            if let Err(err) = enforce_formal_test_material_policy(
                Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(&key_bytes)),
                did_opt.as_ref(),
                Some(&vm_url),
                None,
            ) {
                return Ok(fail_evidence_verdict(
                    true,
                    passing_digests.len(),
                    true,
                    &expected_contract_digest,
                    err.to_string(),
                ));
            }
        }

        let mut unsigned_evidence = evidence.clone();
        unsigned_evidence.proof = None;
        let signing_input = build_evidence_signing_input(&unsigned_evidence)?;
        if let Err(err) =
            verify_ed25519_raw_transcript_signature(&signing_input, &proof.signature, &resolved_key)
        {
            return Ok(fail_evidence_verdict(
                true,
                passing_digests.len(),
                true,
                &expected_contract_digest,
                format!("signature_invalid: {err}"),
            ));
        }
        signature_verified = true;
    }

    Ok(EvidenceVerificationVerdict {
        valid: true,
        contract_digest_matches: true,
        independent_passing_implementations: passing_digests.len(),
        signature_present,
        signature_verified,
        expected_contract_digest: Some(expected_contract_digest),
        error_message: None,
    })
}

fn build_evidence_signing_input(unsigned_evidence: &CoreInteropEvidence) -> Result<Vec<u8>> {
    let mut clean = unsigned_evidence.clone();
    clean.proof = None;
    let jcs_bytes = canonical_json_bytes(&clean)?;
    let mut input = Vec::with_capacity(CORE_INTEROP_EVIDENCE_DOMAIN_PREFIX.len() + jcs_bytes.len());
    input.extend_from_slice(CORE_INTEROP_EVIDENCE_DOMAIN_PREFIX);
    input.extend_from_slice(&jcs_bytes);
    Ok(input)
}

fn resolve_evidence_public_key(
    vm_url: &DidUrl,
    supplied: Option<&PublicKeyMaterial>,
) -> std::result::Result<PublicKeyMaterial, String> {
    if let Some(key) = supplied {
        return Ok(key.clone());
    }
    if let Some(rest) = vm_url.as_str().strip_prefix("did:key:") {
        let multibase = rest.split('#').next().unwrap_or(rest);
        decode_ed25519_multibase(multibase)
            .map(|_| PublicKeyMaterial::Ed25519Multibase {
                value: multibase.to_owned(),
            })
            .map_err(|err| format!("invalid did:key issuer verification_method: {err}"))
    } else {
        Err(format!(
            "--public-key is required to verify non-did:key issuer verification_method '{vm_url}'"
        ))
    }
}

fn validate_closed_evidence_document(doc: &Value) -> Result<()> {
    let top = ensure_closed_object(
        doc,
        "core_interop_evidence",
        &[
            "schema_version",
            "certification_tier",
            "specification_revision",
            "contract_digest",
            "generated_at",
            "runner",
            "implementations",
            "issuer",
            "proof",
        ],
    )?;
    if let Some(runner_doc) = top.get("runner") {
        ensure_closed_object(
            runner_doc,
            "core_interop_evidence.runner",
            &["name", "version", "runner_artifact_digest"],
        )?;
    }
    if let Some(impls) = top.get("implementations").and_then(Value::as_array) {
        for (idx, item) in impls.iter().enumerate() {
            validate_closed_implementation_node(
                item,
                &format!("core_interop_evidence.implementations[{idx}]"),
            )?;
        }
    }
    if let Some(issuer_doc) = top.get("issuer") {
        ensure_closed_object(
            issuer_doc,
            "core_interop_evidence.issuer",
            &["id", "verification_method"],
        )?;
    }
    if let Some(proof_doc) = top.get("proof") {
        ensure_closed_object(
            proof_doc,
            "core_interop_evidence.proof",
            &["verification_method", "signature"],
        )?;
    }
    Ok(())
}

fn validate_implementation_semantics(
    report: &ImplementationInteropReport,
    allowed_tier_0_profiles: &BTreeSet<String>,
) -> Result<()> {
    if report.implementation_id.trim().is_empty() || report.implementation_version.trim().is_empty()
    {
        return Err(ValidatorError::Protocol(
            "implementation_id and implementation_version must be non-empty".to_owned(),
        ));
    }
    if !is_non_zero_sha256_digest(&report.artifact_digest) {
        return Err(ValidatorError::Protocol(format!(
            "implementation '{}' carries invalid or zero artifact_digest '{}'",
            report.implementation_id, report.artifact_digest
        )));
    }
    if !is_non_zero_sha256_digest(&report.service_describe_digest) {
        return Err(ValidatorError::Protocol(format!(
            "implementation '{}' carries invalid or zero service_describe_digest '{}'",
            report.implementation_id, report.service_describe_digest
        )));
    }
    if report.client_session_authentication != "rfc9449_dpop" {
        return Err(ValidatorError::Protocol(format!(
            "implementation '{}' must use client_session_authentication='rfc9449_dpop', got '{}'",
            report.implementation_id, report.client_session_authentication
        )));
    }
    if !matches!(report.runner_result.as_str(), "pass" | "fail") {
        return Err(ValidatorError::Protocol(format!(
            "implementation '{}' runner_result must be 'pass' or 'fail', got '{}'",
            report.implementation_id, report.runner_result
        )));
    }
    for claimed in &report.claimed_tier_0_profiles {
        if !allowed_tier_0_profiles.contains(claimed) {
            return Err(ValidatorError::Protocol(format!(
                "implementation '{}' claimed_tier_0_profiles contains non-Tier-0 profile '{claimed}'",
                report.implementation_id
            )));
        }
    }

    let required_set: BTreeSet<&str> = REQUIRED_TIER_0_SUITES.iter().copied().collect();
    let mut seen_suites = BTreeSet::new();
    for suite in &report.suite_results {
        if !seen_suites.insert(suite.suite.as_str()) {
            return Err(ValidatorError::Protocol(format!(
                "implementation '{}' repeats suite '{}'",
                report.implementation_id, suite.suite
            )));
        }
        if !matches!(suite.verdict.as_str(), "pass" | "fail") {
            return Err(ValidatorError::Protocol(format!(
                "suite '{}' verdict must be 'pass' or 'fail'",
                suite.suite
            )));
        }
        if suite.passed_cases.saturating_add(suite.failed_cases) != suite.executed_cases {
            return Err(ValidatorError::Protocol(format!(
                "suite '{}' passed_cases + failed_cases != executed_cases",
                suite.suite
            )));
        }
        if !is_non_zero_sha256_digest(&suite.transcript_digest) {
            return Err(ValidatorError::Protocol(format!(
                "suite '{}' carries invalid or zero transcript_digest '{}'",
                suite.suite, suite.transcript_digest
            )));
        }
    }

    if report.runner_result == "pass" {
        let passed_set: BTreeSet<&str> = report.passed_suites.iter().map(String::as_str).collect();
        if !required_set.is_subset(&passed_set) || !required_set.is_subset(&seen_suites) {
            return Err(ValidatorError::Protocol(format!(
                "passing implementation '{}' must execute and pass all 5 Tier 0 behavioral suites",
                report.implementation_id
            )));
        }
        for suite in &report.suite_results {
            if required_set.contains(suite.suite.as_str())
                && (suite.verdict != "pass" || suite.executed_cases == 0 || suite.failed_cases > 0)
            {
                return Err(ValidatorError::Protocol(format!(
                    "passing implementation '{}' has non-passing Tier 0 suite '{}'",
                    report.implementation_id, suite.suite
                )));
            }
        }
    }
    Ok(())
}

fn fail_evidence_verdict(
    contract_digest_matches: bool,
    passing_count: usize,
    signature_present: bool,
    expected_digest: &str,
    message: String,
) -> EvidenceVerificationVerdict {
    EvidenceVerificationVerdict {
        valid: false,
        contract_digest_matches,
        independent_passing_implementations: passing_count,
        signature_present,
        signature_verified: false,
        expected_contract_digest: Some(expected_digest.to_owned()),
        error_message: Some(message),
    }
}
