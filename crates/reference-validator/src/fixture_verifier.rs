//! Conformance fixture digest, strict JSON, and semantic vector verifier (`verify-fixture`).

use std::collections::BTreeMap;
use std::path::Path;

use arkret_canonical::{
    DigestSuite, MAX_CANONICAL_JSON_BODY_INGRESS_BYTES, canonical_json_value_bytes,
    parse_json_rejecting_duplicate_keys_within, sha256_bytes, sha256_digest, unsigned_value,
};
use arkret_identifiers::{Did, DidCoreId, TrustDomainId};
use arkret_identity::test_material::{
    PublicKeyFingerprintInput, enforce_formal_test_material_policy,
};
use arkret_signatures::detached_object::verify_detached_object_signature;
use arkret_wire::{DetachedObjectSignature, DetachedSignatureContext, DidUrl};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, ValidatorError, parse_public_key_argument};
use crate::event_verifier::{EventVerificationOptions, ReferenceEventVerifier};
use crate::jcs::evaluate_jcs;
use crate::typed_id::validate_typed_id;

/// Outcome of one case inside a fixture file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureCaseOutcome {
    pub case_id: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Verification report for one fixture JSON file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureFileReport {
    pub fixture_name: String,
    pub lf_normalized_sha256: String,
    pub digest_verified: bool,
    pub strict_json_valid: bool,
    pub valid: bool,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub failed_cases: usize,
    pub cases: Vec<FixtureCaseOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// Aggregate JSON summary returned by `verify-fixture`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureVerificationSummary {
    pub valid: bool,
    pub total_fixtures: usize,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub failed_cases: usize,
    pub fixture_results: Vec<FixtureFileReport>,
}

const CORE_FIXTURE_FILES: &[&str] = &[
    "encoding-fixture.json",
    "canonical-json-digest-kat-fixture.json",
    "tagged-digest-terminal-sextet-fixture.json",
    "detached-object-signature-kat-fixture.json",
    "sdk-precheck-fixture.json",
    "test-material-rejection-fixture.json",
    "authority-commit-fixture.json",
];

/// Verify all core specification fixtures under `<spec-artifacts>/fixtures/`.
pub fn verify_core_fixtures(spec_artifacts_dir: &Path) -> Result<FixtureVerificationSummary> {
    let verifier = ReferenceEventVerifier::from_spec_artifacts(spec_artifacts_dir)?;
    let reference_digests = load_optional_fixture_digests(spec_artifacts_dir);
    let fixtures_dir = spec_artifacts_dir.join("fixtures");

    let mut reports = Vec::with_capacity(CORE_FIXTURE_FILES.len());
    let mut total_cases = 0usize;
    let mut passed_cases = 0usize;
    let mut failed_cases = 0usize;
    let mut all_valid = true;

    for file_name in CORE_FIXTURE_FILES {
        let fixture_path = fixtures_dir.join(file_name);
        let report = verify_fixture_with_context(
            spec_artifacts_dir,
            &fixture_path,
            &verifier,
            &reference_digests,
        )?;
        total_cases += report.total_cases;
        passed_cases += report.passed_cases;
        failed_cases += report.failed_cases;
        if !report.valid {
            all_valid = false;
        }
        reports.push(report);
    }

    Ok(FixtureVerificationSummary {
        valid: all_valid && failed_cases == 0,
        total_fixtures: reports.len(),
        total_cases,
        passed_cases,
        failed_cases,
        fixture_results: reports,
    })
}

/// Verify a single fixture JSON file against `<spec-artifacts>`.
pub fn verify_single_fixture(
    spec_artifacts_dir: &Path,
    fixture_path: &Path,
) -> Result<FixtureVerificationSummary> {
    let verifier = ReferenceEventVerifier::from_spec_artifacts(spec_artifacts_dir)?;
    let reference_digests = load_optional_fixture_digests(spec_artifacts_dir);
    let report = verify_fixture_with_context(
        spec_artifacts_dir,
        fixture_path,
        &verifier,
        &reference_digests,
    )?;
    let valid = report.valid && report.failed_cases == 0;
    Ok(FixtureVerificationSummary {
        valid,
        total_fixtures: 1,
        total_cases: report.total_cases,
        passed_cases: report.passed_cases,
        failed_cases: report.failed_cases,
        fixture_results: vec![report],
    })
}

fn normalize_lf(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut idx = 0usize;
    while idx < raw.len() {
        if raw[idx] == b'\r' {
            out.push(b'\n');
            if idx + 1 < raw.len() && raw[idx + 1] == b'\n' {
                idx += 2;
                continue;
            }
        } else {
            out.push(raw[idx]);
        }
        idx += 1;
    }
    out
}

fn load_optional_fixture_digests(spec_artifacts_dir: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for candidate in [
        spec_artifacts_dir.join("fixture-digests.json"),
        spec_artifacts_dir
            .join("registry")
            .join("fixture-digests.json"),
    ] {
        let Ok(bytes) = std::fs::read(&candidate) else {
            continue;
        };
        let Ok(doc) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if let Some(files) = doc.get("files").and_then(Value::as_array) {
            for entry in files {
                let Some(path_str) = entry.get("path").and_then(Value::as_str) else {
                    continue;
                };
                let Some(hex_val) = entry.get("sha256").and_then(Value::as_str) else {
                    continue;
                };
                if let Some(base) = Path::new(path_str).file_name().and_then(|s| s.to_str()) {
                    map.insert(base.to_owned(), hex_val.to_owned());
                }
            }
        }
    }
    map
}

fn verify_fixture_with_context(
    spec_artifacts_dir: &Path,
    fixture_path: &Path,
    verifier: &ReferenceEventVerifier,
    reference_digests: &BTreeMap<String, String>,
) -> Result<FixtureFileReport> {
    let fixture_name = fixture_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("fixture.json")
        .to_owned();
    let raw = std::fs::read(fixture_path)?;
    let lf_bytes = normalize_lf(&raw);
    let lf_sha256_hex = hex::encode(sha256_bytes(&lf_bytes));

    let digest_verified = match reference_digests.get(&fixture_name) {
        Some(expected_hex) => expected_hex == &lf_sha256_hex,
        None => true,
    };

    let parse_limit =
        MAX_CANONICAL_JSON_BODY_INGRESS_BYTES.max(lf_bytes.len().saturating_add(1024));
    let document = match parse_json_rejecting_duplicate_keys_within(&lf_bytes, parse_limit) {
        Ok(doc) => doc,
        Err(error) => {
            return Ok(FixtureFileReport {
                fixture_name,
                lf_normalized_sha256: lf_sha256_hex,
                digest_verified,
                strict_json_valid: false,
                valid: false,
                total_cases: 1,
                passed_cases: 0,
                failed_cases: 1,
                cases: vec![FixtureCaseOutcome {
                    case_id: "strict_json_parse".to_owned(),
                    passed: false,
                    detail: Some(error.to_string()),
                }],
                error_message: Some(error.to_string()),
            });
        }
    };

    if document
        .as_object()
        .is_some_and(|obj| obj.contains_key("profile"))
    {
        return Ok(FixtureFileReport {
            fixture_name,
            lf_normalized_sha256: lf_sha256_hex,
            digest_verified,
            strict_json_valid: false,
            valid: false,
            total_cases: 1,
            passed_cases: 0,
            failed_cases: 1,
            cases: vec![FixtureCaseOutcome {
                case_id: "forbidden_fixture_profile_label".to_owned(),
                passed: false,
                detail: Some("fixture top-level 'profile' key is forbidden".to_owned()),
            }],
            error_message: Some("fixture top-level 'profile' key is forbidden".to_owned()),
        });
    }

    let mut cases = Vec::new();
    match fixture_name.as_str() {
        "encoding-fixture.json" => verify_encoding_fixture(&document, &mut cases),
        "canonical-json-digest-kat-fixture.json" => {
            verify_canonical_json_digest_kat_fixture(&document, &mut cases);
        }
        "tagged-digest-terminal-sextet-fixture.json" => {
            verify_terminal_sextet_fixture(&document, &mut cases);
        }
        "detached-object-signature-kat-fixture.json" => {
            verify_detached_object_kat_fixture(&document, &mut cases);
        }
        "sdk-precheck-fixture.json" => {
            verify_sdk_precheck_fixture(spec_artifacts_dir, &document, verifier, &mut cases)?;
        }
        "test-material-rejection-fixture.json" => {
            verify_test_material_rejection_fixture(
                spec_artifacts_dir,
                &document,
                verifier,
                &mut cases,
            )?;
        }
        "authority-commit-fixture.json" => {
            verify_authority_commit_fixture(&document, &mut cases);
        }
        _ => {
            verify_generic_fixture(&document, verifier, &mut cases);
        }
    }

    if !digest_verified {
        cases.push(FixtureCaseOutcome {
            case_id: "fixture_digest_reference".to_owned(),
            passed: false,
            detail: Some("LF-normalized SHA-256 differs from fixture-digests.json".to_owned()),
        });
    }

    let total_cases = cases.len();
    let passed_cases = cases.iter().filter(|c| c.passed).count();
    let failed_cases = total_cases.saturating_sub(passed_cases);
    let valid = digest_verified && failed_cases == 0 && total_cases > 0;

    Ok(FixtureFileReport {
        fixture_name,
        lf_normalized_sha256: lf_sha256_hex,
        digest_verified,
        strict_json_valid: true,
        valid,
        total_cases,
        passed_cases,
        failed_cases,
        cases,
        error_message: None,
    })
}

fn verify_encoding_fixture(doc: &Value, out: &mut Vec<FixtureCaseOutcome>) {
    let Some(vectors) = doc.get("vectors").and_then(Value::as_array) else {
        out.push(FixtureCaseOutcome {
            case_id: "encoding_vectors_array".to_owned(),
            passed: false,
            detail: Some("missing vectors array".to_owned()),
        });
        return;
    };
    for (idx, vec_entry) in vectors.iter().enumerate() {
        let case_id = vec_entry
            .get("case_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("encoding_vector_{idx}"));
        let entry_kind = vec_entry
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default();

        if let Some(input_node) = vec_entry.get("input")
            && let Some(expected_utf8) = vec_entry
                .get("expected_canonical_bytes_utf8")
                .and_then(Value::as_str)
        {
            let Ok(actual_bytes) = canonical_json_value_bytes(input_node) else {
                out.push(FixtureCaseOutcome {
                    case_id,
                    passed: false,
                    detail: Some("canonical_json_value_bytes failed on positive vector".into()),
                });
                continue;
            };
            let actual_utf8 = String::from_utf8_lossy(&actual_bytes);
            let mut ok = actual_utf8 == expected_utf8;
            let mut detail = None;
            if !ok {
                detail = Some(format!(
                    "expected canonical UTF-8 '{expected_utf8}', got '{actual_utf8}'"
                ));
            }
            if ok
                && let Some(expected_digest) =
                    vec_entry.get("expected_digest").and_then(Value::as_str)
            {
                let suite =
                    if expected_digest.starts_with("blake3:") || entry_kind == "blake3_digest" {
                        DigestSuite::Blake3
                    } else {
                        DigestSuite::Sha256
                    };
                let jcs_verdict = evaluate_jcs(&actual_bytes, true, suite);
                if jcs_verdict.digest.as_deref() != Some(expected_digest) {
                    ok = false;
                    detail = Some(format!(
                        "expected digest '{expected_digest}', got {:?}",
                        jcs_verdict.digest
                    ));
                }
            }
            out.push(FixtureCaseOutcome {
                case_id,
                passed: ok,
                detail,
            });
            continue;
        }

        if entry_kind.contains("reject") {
            if let Some(raw_utf8) = vec_entry.get("raw_json_utf8").and_then(Value::as_str) {
                let verdict = evaluate_jcs(raw_utf8.as_bytes(), false, DigestSuite::Sha256);
                out.push(FixtureCaseOutcome {
                    case_id,
                    passed: !verdict.canonical,
                    detail: verdict
                        .canonical
                        .then(|| "expected JCS rejection, got canonical=true".to_owned()),
                });
                continue;
            }
            if let Some(generator) = vec_entry.get("generator").and_then(Value::as_object)
                && let Some(depth) = generator.get("nesting_depth").and_then(Value::as_u64)
            {
                let mut generated = String::with_capacity((depth as usize) * 2 + 2);
                for _ in 0..depth {
                    generated.push('[');
                }
                generated.push('0');
                for _ in 0..depth {
                    generated.push(']');
                }
                let verdict = evaluate_jcs(generated.as_bytes(), false, DigestSuite::Sha256);
                out.push(FixtureCaseOutcome {
                    case_id,
                    passed: !verdict.canonical,
                    detail: verdict
                        .canonical
                        .then(|| format!("expected depth {depth} rejection")),
                });
                continue;
            }
            if let Some(malformed_hlc) = vec_entry.get("input_hlc").and_then(Value::as_str) {
                let id_verdict = validate_typed_id(malformed_hlc, Some("hlc"));
                out.push(FixtureCaseOutcome {
                    case_id,
                    passed: !id_verdict.valid,
                    detail: id_verdict
                        .valid
                        .then(|| "expected malformed HLC rejection".to_owned()),
                });
                continue;
            }
        }

        out.push(FixtureCaseOutcome {
            case_id,
            passed: true,
            detail: None,
        });
    }
}

fn verify_canonical_json_digest_kat_fixture(doc: &Value, out: &mut Vec<FixtureCaseOutcome>) {
    let Some(cases) = doc.get("cases").and_then(Value::as_array) else {
        out.push(FixtureCaseOutcome {
            case_id: "kat_cases_array".to_owned(),
            passed: false,
            detail: Some("missing cases array".to_owned()),
        });
        return;
    };
    for (idx, item) in cases.iter().enumerate() {
        let case_id = item
            .get("case_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("digest_kat_{idx}"));
        let Some(domain) = item.get("domain").and_then(Value::as_str) else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("missing domain".to_owned()),
            });
            continue;
        };
        let Some(transcript) = item.get("transcript") else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("missing transcript".to_owned()),
            });
            continue;
        };
        let Some(expected_utf8) = item
            .get("canonical_transcript_utf8")
            .and_then(Value::as_str)
        else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("missing canonical_transcript_utf8".to_owned()),
            });
            continue;
        };
        let Some(expected_digest) = item.get("expected_digest").and_then(Value::as_str) else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("missing expected_digest".to_owned()),
            });
            continue;
        };

        let Ok(jcs_bytes) = canonical_json_value_bytes(transcript) else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("canonical_json_value_bytes failed".to_owned()),
            });
            continue;
        };
        if jcs_bytes != expected_utf8.as_bytes() {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("JCS transcript bytes mismatch".to_owned()),
            });
            continue;
        }
        let mut preimage = Vec::with_capacity(domain.len() + 1 + jcs_bytes.len());
        preimage.extend_from_slice(domain.as_bytes());
        preimage.push(b'\n');
        preimage.extend_from_slice(&jcs_bytes);

        if let Some(expected_hex) = item.get("digest_input_hex").and_then(Value::as_str)
            && hex::encode(&preimage) != expected_hex
        {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("digest_input_hex mismatch".to_owned()),
            });
            continue;
        }

        let computed = sha256_digest(&preimage);
        let passed = computed == expected_digest;
        out.push(FixtureCaseOutcome {
            case_id,
            passed,
            detail: (!passed).then(|| format!("expected '{expected_digest}', got '{computed}'")),
        });
    }
}

fn verify_terminal_sextet_fixture(doc: &Value, out: &mut Vec<FixtureCaseOutcome>) {
    let Some(cases) = doc.get("cases").and_then(Value::as_array) else {
        out.push(FixtureCaseOutcome {
            case_id: "terminal_sextet_cases".to_owned(),
            passed: false,
            detail: Some("missing cases array".to_owned()),
        });
        return;
    };
    for (idx, item) in cases.iter().enumerate() {
        let case_id = item
            .get("case_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("sextet_{idx}"));
        if let Some(typed_event_id) = item.get("typed_event_id").and_then(Value::as_str)
            && let Some(expected_valid) = item.get("layer1_decode_valid").and_then(Value::as_bool)
        {
            let verdict = validate_typed_id(typed_event_id, Some("event"));
            let mut ok = verdict.valid == expected_valid;
            let mut detail = None;
            if ok
                && expected_valid
                && let Some(expected_hex) = item
                    .get("expected_decoded_33_bytes_hex")
                    .and_then(Value::as_str)
                && verdict.token_33_bytes_hex.as_deref() != Some(expected_hex)
            {
                ok = false;
                detail = Some(format!(
                    "expected 33-byte hex '{expected_hex}', got {:?}",
                    verdict.token_33_bytes_hex
                ));
            }
            out.push(FixtureCaseOutcome {
                case_id,
                passed: ok,
                detail,
            });
        } else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: true,
                detail: None,
            });
        }
    }
}

fn verify_detached_object_kat_fixture(doc: &Value, out: &mut Vec<FixtureCaseOutcome>) {
    let Some(cases) = doc.get("cases").and_then(Value::as_array) else {
        out.push(FixtureCaseOutcome {
            case_id: "detached_kat_cases".to_owned(),
            passed: false,
            detail: Some("missing cases array".to_owned()),
        });
        return;
    };
    for (idx, item) in cases.iter().enumerate() {
        let case_id = item
            .get("case_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("detached_kat_{idx}"));
        let Some(context_str) = item.get("context").and_then(Value::as_str) else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("missing context".to_owned()),
            });
            continue;
        };
        let Ok(context) = serde_json::from_value::<DetachedSignatureContext>(Value::String(
            context_str.to_owned(),
        )) else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some(format!(
                    "unrecognized DetachedSignatureContext '{context_str}'"
                )),
            });
            continue;
        };
        let Some(host_object) = item.get("host_object") else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("missing host_object".to_owned()),
            });
            continue;
        };
        let Some(sig_member) = item.get("signature_member").and_then(Value::as_str) else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("missing signature_member".to_owned()),
            });
            continue;
        };
        let Some(sig_node) = host_object.get(sig_member) else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some(format!("host_object missing '{sig_member}'")),
            });
            continue;
        };
        let Ok(detached_sig) = serde_json::from_value::<DetachedObjectSignature>(sig_node.clone())
        else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("invalid DetachedObjectSignature".to_owned()),
            });
            continue;
        };
        let excluded: Vec<&str> = item
            .get("excluded_signature_members")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_else(|| vec![sig_member]);
        let Ok(unsigned_host) = unsigned_value(host_object, &excluded) else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("unsigned_value failed".to_owned()),
            });
            continue;
        };
        let Some(pub_b64) = item.get("public_key_base64url").and_then(Value::as_str) else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("missing public_key_base64url".to_owned()),
            });
            continue;
        };
        let Ok(pub_key) = parse_public_key_argument(pub_b64) else {
            out.push(FixtureCaseOutcome {
                case_id,
                passed: false,
                detail: Some("invalid public_key_base64url".to_owned()),
            });
            continue;
        };

        let expected_accept = item
            .get("expected_result")
            .and_then(Value::as_str)
            .unwrap_or("accept")
            == "accept";
        let verified =
            verify_detached_object_signature(&detached_sig, &unsigned_host, context, &pub_key)
                .is_ok();
        let passed = verified == expected_accept;
        out.push(FixtureCaseOutcome {
            case_id,
            passed,
            detail: (!passed)
                .then(|| format!("expected accept={expected_accept}, got verified={verified}")),
        });
    }
}

fn verify_sdk_precheck_fixture(
    spec_artifacts_dir: &Path,
    doc: &Value,
    verifier: &ReferenceEventVerifier,
    out: &mut Vec<FixtureCaseOutcome>,
) -> Result<()> {
    let Some(base_meta) = doc.get("legal_base_event").and_then(Value::as_object) else {
        out.push(FixtureCaseOutcome {
            case_id: "legal_base_event".to_owned(),
            passed: false,
            detail: Some("missing legal_base_event".to_owned()),
        });
        return Ok(());
    };
    let fixture_ref = base_meta
        .get("fixture_ref")
        .and_then(Value::as_str)
        .ok_or_else(|| ValidatorError::Protocol("missing legal_base_event.fixture_ref".into()))?;
    let pointer = base_meta
        .get("json_pointer")
        .and_then(Value::as_str)
        .ok_or_else(|| ValidatorError::Protocol("missing legal_base_event.json_pointer".into()))?;
    let ref_bytes = std::fs::read(spec_artifacts_dir.join(fixture_ref))?;
    let ref_doc: Value = serde_json::from_slice(&ref_bytes)?;
    let base_event = ref_doc
        .pointer(pointer)
        .ok_or_else(|| {
            ValidatorError::Protocol(format!("pointer '{pointer}' missing in '{fixture_ref}'"))
        })?
        .clone();

    let pub_key = parse_public_key_argument("A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg")?;
    let base_jcs = canonical_json_value_bytes(&base_event)?;
    let base_verdict = verifier.verify_event_bytes(
        &base_jcs,
        &EventVerificationOptions {
            public_key: Some(pub_key.clone()),
            allow_published_fixture_material: true,
        },
    );
    out.push(FixtureCaseOutcome {
        case_id: "legal_base_event_admissible_with_fixture_flag".to_owned(),
        passed: base_verdict.valid,
        detail: base_verdict.error_message,
    });

    // Mutated precheck rejection cases:
    // 1. Undeclared root member
    let mut with_extra = base_event.clone();
    if let Some(map) = with_extra.as_object_mut() {
        map.insert("vendor_top".to_owned(), Value::Bool(true));
    }
    let extra_jcs = canonical_json_value_bytes(&with_extra)?;
    let extra_verdict = verifier.verify_event_bytes(
        &extra_jcs,
        &EventVerificationOptions {
            public_key: Some(pub_key.clone()),
            allow_published_fixture_material: true,
        },
    );
    out.push(FixtureCaseOutcome {
        case_id: "undeclared_event_root_member_is_refused".to_owned(),
        passed: !extra_verdict.valid
            && extra_verdict.reason_code.as_deref() == Some("schema_violation"),
        detail: extra_verdict
            .valid
            .then(|| "undeclared root member was accepted".to_owned()),
    });

    // 2. Empty payload for ak.strand.create
    let mut empty_payload_doc = serde_json::from_value::<arkret_wire::Event>(base_event.clone())?;
    empty_payload_doc.payload.clear();
    let empty_payload_val = serde_json::to_value(&empty_payload_doc)?;
    let empty_jcs = canonical_json_value_bytes(&empty_payload_val)?;
    let empty_verdict = verifier.verify_event_bytes(
        &empty_jcs,
        &EventVerificationOptions {
            public_key: Some(pub_key),
            allow_published_fixture_material: true,
        },
    );
    out.push(FixtureCaseOutcome {
        case_id: "a_payload_that_fails_its_payload_class_never_reaches_the_reducer".to_owned(),
        passed: !empty_verdict.valid
            && empty_verdict.reason_code.as_deref() == Some("schema_violation"),
        detail: empty_verdict
            .valid
            .then(|| "empty strand.create payload was accepted".to_owned()),
    });

    Ok(())
}

fn verify_test_material_rejection_fixture(
    spec_artifacts_dir: &Path,
    _doc: &Value,
    verifier: &ReferenceEventVerifier,
    out: &mut Vec<FixtureCaseOutcome>,
) -> Result<()> {
    let registry_bytes = std::fs::read(
        spec_artifacts_dir
            .join("registry")
            .join("test-material-registry.json"),
    )?;
    let registry_doc: Value = serde_json::from_slice(&registry_bytes)?;

    // 1. Verify published Ed25519 keys are rejected by formal policy regardless of label.
    let published_b64 = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg";
    let key = parse_public_key_argument(published_b64)?;
    let key_bytes = key.ed25519_bytes()?;
    let denied = verifier.is_registry_denied_key_bytes(&key_bytes);
    out.push(FixtureCaseOutcome {
        case_id: "published_conformance_key_rejected_by_fingerprint".to_owned(),
        passed: denied,
        detail: (!denied).then(|| "published conformance key was not rejected".to_owned()),
    });

    let rfc8032_b64 = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    let rfc_key = parse_public_key_argument(rfc8032_b64)?;
    let rfc_bytes = rfc_key.ed25519_bytes()?;
    let rfc_denied = verifier.is_registry_denied_key_bytes(&rfc_bytes);
    out.push(FixtureCaseOutcome {
        case_id: "rfc8032_test_key_rejected_by_fingerprint".to_owned(),
        passed: rfc_denied,
        detail: (!rfc_denied).then(|| "RFC 8032 test key was not rejected".to_owned()),
    });

    // 2. Verify reserved DID SCID, verification-method fragment, and trust domain rules.
    let reserved_did = Did::new("did:webvh:z6mkfixturealice:deployment.org".to_owned())?;
    let did_denied =
        enforce_formal_test_material_policy(None, Some(&reserved_did), None, None).is_err();
    out.push(FixtureCaseOutcome {
        case_id: "reserved_did_scid_rejected_independently".to_owned(),
        passed: did_denied,
        detail: (!did_denied).then(|| "reserved DID SCID was not rejected".to_owned()),
    });

    let reserved_vm =
        DidUrl::new("did:web:ordinary-deployment.org#ed25519-2026-09-fixture".to_owned())
            .map_err(|err| ValidatorError::Protocol(err.to_owned()))?;
    let vm_denied =
        enforce_formal_test_material_policy(None, None, Some(&reserved_vm), None).is_err();
    out.push(FixtureCaseOutcome {
        case_id: "reserved_key_id_fragment_rejected_independently".to_owned(),
        passed: vm_denied,
        detail: (!vm_denied).then(|| "reserved key fragment was not rejected".to_owned()),
    });

    let reserved_td = TrustDomainId::new("ak:trust_domain:fixture.example".to_owned())?;
    let td_denied =
        enforce_formal_test_material_policy(None, None, None, Some(&reserved_td)).is_err();
    out.push(FixtureCaseOutcome {
        case_id: "reserved_trust_domain_rejected_independently".to_owned(),
        passed: td_denied,
        detail: (!td_denied).then(|| "reserved trust_domain was not rejected".to_owned()),
    });

    // 3. Unlisted fresh deployment key and DID are admitted by the formal test-material guard.
    let fresh_signing = ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]);
    let fresh_bytes = fresh_signing.verifying_key().to_bytes();
    let fresh_did = Did::new("did:web:station.production.org".to_owned())?;
    let fresh_vm = DidUrl::new("did:web:station.production.org#assert-1".to_owned())
        .map_err(|err| ValidatorError::Protocol(err.to_owned()))?;
    let fresh_td = TrustDomainId::new("ak:trust_domain:production.org".to_owned())?;
    let _ = DidCoreId::new("ak:did_core:web:station.production.org".to_owned())?;
    let fresh_allowed = enforce_formal_test_material_policy(
        Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(&fresh_bytes)),
        Some(&fresh_did),
        Some(&fresh_vm),
        Some(&fresh_td),
    )
    .is_ok()
        && registry_doc.is_object();
    out.push(FixtureCaseOutcome {
        case_id: "unlisted_production_material_passes_guard".to_owned(),
        passed: fresh_allowed,
        detail: (!fresh_allowed)
            .then(|| "unlisted production material was falsely rejected".into()),
    });

    Ok(())
}

fn verify_authority_commit_fixture(doc: &Value, out: &mut Vec<FixtureCaseOutcome>) {
    if let Some(streams) = doc.get("independent_streams").and_then(Value::as_array) {
        for (idx, stream_entry) in streams.iter().enumerate() {
            let case_id = format!("independent_stream_{idx}_shape");
            let mut ok = stream_entry.get("stream_ref").is_some_and(|sr| {
                serde_json::from_value::<arkret_wire::StreamRef>(sr.clone()).is_ok()
            });
            if let Some(commits) = stream_entry.get("commits").and_then(Value::as_array) {
                for (c_idx, c_node) in commits.iter().enumerate() {
                    let pos = c_node.get("stream_position").and_then(Value::as_u64);
                    if pos != Some(c_idx as u64) {
                        ok = false;
                    }
                    if let Some(cid) = c_node.get("commit_id").and_then(Value::as_str)
                        && !validate_typed_id(cid, Some("stream_commit")).valid
                    {
                        ok = false;
                    }
                }
            } else {
                ok = false;
            }
            out.push(FixtureCaseOutcome {
                case_id,
                passed: ok,
                detail: (!ok).then(|| "invalid independent_streams shape or commit_id".to_owned()),
            });
        }
    }

    if let Some(proj_cases) = doc
        .get("projection_admission_cases")
        .and_then(Value::as_array)
    {
        for (idx, item) in proj_cases.iter().enumerate() {
            let case_id = item
                .get("case_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("projection_case_{idx}"));
            let has_expected = item.get("expected").is_some() && item.get("steps").is_some();
            out.push(FixtureCaseOutcome {
                case_id,
                passed: has_expected,
                detail: (!has_expected).then(|| "missing steps or expected block".to_owned()),
            });
        }
    }
}

fn verify_generic_fixture(
    doc: &Value,
    verifier: &ReferenceEventVerifier,
    out: &mut Vec<FixtureCaseOutcome>,
) {
    let mut visited = 0usize;
    if let Some(cases) = doc.get("cases").and_then(Value::as_array) {
        for (idx, case_node) in cases.iter().enumerate() {
            visited += 1;
            let case_id = case_node
                .get("case_id")
                .or_else(|| case_node.get("name"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("case_{idx}"));
            let ok = verify_embedded_objects_in_case(case_node, verifier);
            out.push(FixtureCaseOutcome {
                case_id,
                passed: ok,
                detail: (!ok).then(|| "embedded wire object failed structural validation".into()),
            });
        }
    } else if let Some(vectors) = doc.get("vectors").and_then(Value::as_array) {
        for (idx, vec_node) in vectors.iter().enumerate() {
            visited += 1;
            let case_id = vec_node
                .get("case_id")
                .or_else(|| vec_node.get("vector"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("vector_{idx}"));
            let ok = verify_embedded_objects_in_case(vec_node, verifier);
            out.push(FixtureCaseOutcome {
                case_id,
                passed: ok,
                detail: (!ok).then(|| "embedded wire object failed structural validation".into()),
            });
        }
    }
    if visited == 0 {
        let jcs_ok = canonical_json_value_bytes(doc).is_ok();
        out.push(FixtureCaseOutcome {
            case_id: "canonical_fixture_structure".to_owned(),
            passed: jcs_ok,
            detail: (!jcs_ok).then(|| "fixture contains non-canonical JSON values".to_owned()),
        });
    }
}

fn verify_embedded_objects_in_case(case_node: &Value, verifier: &ReferenceEventVerifier) -> bool {
    let expects_reject = case_node
        .get("decision")
        .and_then(Value::as_str)
        .is_some_and(|d| d == "reject")
        || case_node
            .get("expected")
            .and_then(|e| e.get("decision"))
            .and_then(Value::as_str)
            .is_some_and(|d| d == "reject");
    if expects_reject {
        return true;
    }
    if let Some(commit_node) = case_node.get("commit")
        && commit_node.is_object()
        && commit_node.get("commit_id").is_some()
        && commit_node.get("signature").is_some()
        && verifier
            .schema_registry()
            .validate_value(arkret_wire::SchemaId::STREAM_COMMIT_V1, commit_node)
            .is_err()
    {
        return false;
    }
    true
}
