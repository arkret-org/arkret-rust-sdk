//! Execute the published witness coverage vectors through the native verifier.
use arkret_wire::Did;
use serde_json::Value;

use crate::resolvers::*;

fn cases() -> Vec<Value> {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/did-webvh-witness-fixture.json")
            .unwrap();
    fixture["coverage_cases"].as_array().unwrap().clone()
}

#[test]
fn published_history_coverage() {
    let cases = cases();
    assert!(cases.len() >= 10);
    for case in cases {
        let name = case["case_id"].as_str().unwrap();
        let entries = case["did_log_entries"].as_array().unwrap();
        let records = case["did_witness_json"].as_array().unwrap();
        let did = Did::new(entries[0]["state"]["id"].as_str().unwrap()).unwrap();
        let cutoff = usize::try_from(case["cutoff"].as_u64().unwrap()).unwrap();
        let result = match case["mode"].as_str().unwrap() {
            "recovery" => {
                let chain = verify_did_webvh_v1_chain(&did, entries).unwrap();
                verify_recovery_witnesses(chain, records, cutoff)
            }
            "online" if case.get("at").is_some() => {
                let log = entries
                    .iter()
                    .map(Value::to_string)
                    .collect::<Vec<_>>()
                    .join("\n");
                let bytes = serde_json::to_vec(records).unwrap();
                let full =
                    verify_did_webvh_v1_online_history_bytes(&did, log.as_bytes(), Some(&bytes))
                        .unwrap();
                let at = case["at"].as_str().unwrap().parse().unwrap();
                verify_did_webvh_v1_history_and_witness_records_at(
                    &did,
                    entries,
                    &full.matched_witness_records,
                    at,
                    false,
                )
                .map(|cut| {
                    assert_eq!(
                        cut.log.head_version_id, case["expected_version_id"],
                        "{name}"
                    );
                    assert_eq!(cut.matched_witness_records, *records);
                })
            }
            "online" => {
                verify_did_webvh_v1_online_witness_records(&did, entries, records).map(|_| ())
            }
            "frozen" => {
                assert_eq!(cutoff, entries.len());
                verify_did_webvh_v1_chain_and_witness_records(&did, entries, records).map(|v| {
                    assert_eq!(v.matched_witness_records, *records, "{name}");
                })
            }
            _ => panic!("unknown verification mode for {name}"),
        };
        assert_eq!(
            result.as_ref().err().map(|e| e.reason_code()),
            case["expected_reason_code"].as_str(),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn online_normalizes_only_matched_originals_while_frozen_requires_log_order() {
    let case = cases()
        .into_iter()
        .find(|v| v["case_id"] == "coverage_cases_partial_rotation")
        .unwrap();
    let entries = case["did_log_entries"].as_array().unwrap();
    let records = case["did_witness_json"].as_array().unwrap();
    let did = Did::new(entries[0]["state"]["id"].as_str().unwrap()).unwrap();
    let mut input = records.clone();
    input.reverse();
    assert_eq!(
        verify_did_webvh_v1_chain_and_witness_records(&did, entries, &input)
            .unwrap_err()
            .reason_code(),
        "webvh_witness_proof_invalid"
    );
    let mut candidate = records[0].clone();
    candidate["versionId"] = Value::from("4-unpublished");
    input.push(candidate);
    let result = verify_did_webvh_v1_online_witness_records(&did, entries, &input).unwrap();
    assert_eq!(&result.matched_witness_records, records);
    // A hosted registration lookup first checks the principal log and then
    // authenticates online witness bytes before freezing the matched prefix.
    let log = entries
        .iter()
        .map(|entry| serde_json::to_string(entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let verified = verify_did_webvh_v1_log_bytes(&did, log.as_bytes()).unwrap();
    assert!(verified.requires_witnesses().unwrap());
    let witnesses = serde_json::to_vec(&input).unwrap();
    let online =
        verify_did_webvh_v1_online_history_bytes(&did, log.as_bytes(), Some(&witnesses)).unwrap();
    assert_eq!(&online.matched_witness_records, records);
    verify_did_webvh_v1_log_and_witness_records(
        &did,
        &verified.raw_entries,
        &online.matched_witness_records,
    )
    .unwrap();
    assert_eq!(result.witness_sets.len(), 3);
    assert_eq!(
        result.witness_sets[0].verified_witnesses,
        result.witness_sets[1].verified_witnesses
    );
    assert_ne!(
        result.witness_sets[1].verified_witnesses,
        result.witness_sets[2].verified_witnesses
    );
    input[0]["proof"][0]["proofValue"] = Value::from("zinvalid");
    assert_eq!(
        verify_did_webvh_v1_online_witness_records(&did, entries, &input)
            .unwrap_err()
            .reason_code(),
        "webvh_witness_proof_invalid"
    );
}
