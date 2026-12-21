use super::*;

#[test]
fn native_webvh_deactivation_contract_cases() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/did-webvh-v1-fixture.json")
            .unwrap();
    let cases = fixture["deactivation_kats"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for case in cases {
        let name = case["case_id"].as_str().unwrap();
        let did = Did::new(case["did"].as_str().unwrap().to_owned()).unwrap();
        let entries = case["entries"].as_array().unwrap();
        let error = verify_did_webvh_v1_chain(&did, entries).unwrap_err();
        match case["expected"].as_str().unwrap() {
            "deactivated" => {
                assert_eq!(
                    error.error_code(),
                    Some(arkret_wire::ErrorCode::DidRevoked),
                    "{name}"
                );
                let before: Timestamp =
                    serde_json::from_value(case["historical_before"].clone()).unwrap();
                let prefix = verify_did_webvh_v1_history_at(&did, entries, before, false).unwrap();
                assert_eq!(prefix.entries.len(), entries.len() - 1, "{name}");
                let witnessed = verify_did_webvh_v1_history_and_witness_records_at(
                    &did,
                    entries,
                    &[],
                    before,
                    false,
                )
                .unwrap();
                assert_eq!(witnessed.log, prefix, "{name}");
                let bytes = |rows: &[Value]| {
                    rows.iter()
                        .map(Value::to_string)
                        .collect::<Vec<_>>()
                        .join("\n")
                        .into_bytes()
                };
                let log_url = DidWebvhResolver::log_url(&did).unwrap();
                let response = |rows: &[Value]| DidWebvhLogHttpResponse {
                    url: log_url.clone(),
                    content_type: "application/jsonl".into(),
                    body: bytes(rows),
                };
                let document = || DidWebvhDocumentHttpResponse {
                    url: DidWebvhResolver::document_url(&did).unwrap(),
                    content_type: "application/did+json".into(),
                    body: serde_json::to_vec(&entries[0]["state"]).unwrap(),
                };
                let mut resolver = DidWebvhResolver::new();
                resolver
                    .insert_verified(&did, document(), response(&entries[..1]), None)
                    .unwrap();
                assert_eq!(
                    resolver
                        .insert_verified(&did, document(), response(entries), None)
                        .unwrap_err()
                        .error_code(),
                    Some(arkret_wire::ErrorCode::DidRevoked),
                    "{name}"
                );
                assert!(
                    resolver
                        .insert_verified(&did, document(), response(&entries[..1]), None)
                        .is_err(),
                    "{name}"
                );
                assert_eq!(
                    resolver.resolve_did(&did).unwrap_err().error_code(),
                    Some(arkret_wire::ErrorCode::DidRevoked),
                    "{name}"
                );
                assert_eq!(
                    Some(prefix.head_version_id.as_str()),
                    entries[entries.len() - 2]["versionId"].as_str(),
                    "{name}"
                );
                for boundary in ["terminal_at", "historical_after"] {
                    let at: Timestamp = serde_json::from_value(case[boundary].clone()).unwrap();
                    assert_eq!(
                        verify_did_webvh_v1_history_at(&did, entries, at, false)
                            .unwrap_err()
                            .error_code(),
                        Some(arkret_wire::ErrorCode::DidRevoked),
                        "{name}: {boundary}"
                    );
                }
            }
            "invalid_under_arkret_active_key_profile" => {
                assert_ne!(
                    error.error_code(),
                    Some(arkret_wire::ErrorCode::DidRevoked),
                    "{name}"
                );
                assert!(
                    error
                        .to_string()
                        .contains("entry must explicitly declare updateKeys"),
                    "{error}"
                );
            }
            "terminal_not_final" => {
                assert_ne!(
                    error.error_code(),
                    Some(arkret_wire::ErrorCode::DidRevoked),
                    "{name}"
                );
                assert!(
                    error
                        .to_string()
                        .contains("invalid terminal WebVH deactivation entry"),
                    "{error}"
                );
            }
            other => panic!("unknown WebVH conformance case {other}"),
        }
    }
}
