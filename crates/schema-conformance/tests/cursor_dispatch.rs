//! Bind the SDK cursor authority to the published continuation boundaries.
use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_schema_conformance::spec_json_artifact;
use arkret_server::cursor::CursorPurpose;
use arkret_server::{
    CursorAuthority, CursorAuthorityError, CursorBindingContext, cursor_filter_digest,
};
use arkret_wire::{DidCoreId, OperationSpecificError, ReasonCode, ServiceOperationId};
use serde_json::json;

fn context(operation: &str) -> CursorBindingContext {
    CursorBindingContext::new(
        "chain",
        Some("device".into()),
        DidCoreId::new("ak:did_core:web:local.example").unwrap(),
        cursor_filter_digest(&json!({"operation": operation})).unwrap(),
    )
}

#[test]
fn cursor_consumers_use_the_published_triad_and_reject_cross_operation_handles() {
    let mapping = spec_json_artifact("registry/operations-error-mapping.json").unwrap();
    let mut operations = BTreeSet::new();
    let mut consumers = BTreeSet::new();
    for row in mapping["operations"].as_array().unwrap() {
        let name = row["operation"].as_str().unwrap();
        let specific = row["operation_specific"].as_array().unwrap();
        let op = ServiceOperationId::from_wire(name).unwrap();
        assert!(operations.insert(op.as_str()), "{name}");
        let expected = specific.contains(&json!("cursor_expired"));
        for (wire, reason) in [
            ("cursor_invalid", ReasonCode::CursorInvalid),
            (
                "cursor_integrity_invalid",
                ReasonCode::CursorIntegrityInvalid,
            ),
            ("cursor_expired", ReasonCode::CursorExpired),
        ] {
            assert_eq!(specific.contains(&json!(wire)), expected, "{name}: {wire}");
            assert_eq!(
                op.operation_specific_errors()
                    .contains(&OperationSpecificError::Reason(reason)),
                expected,
                "{name}: {wire}"
            );
        }
        if expected {
            assert!(consumers.insert(name));
        }
    }
    assert_eq!(operations.len(), ServiceOperationId::ALL.len());
    assert_eq!(consumers.len(), 29);
    assert!(consumers.contains("ak.gate.account.erasure_request.resource.get.v1"));
    for &operation in &consumers {
        let scope = context(operation);
        let (token, row) = CursorAuthority::mint_stream(scope.clone(), json!(17), 60_000).unwrap();
        let cursor = CursorAuthority::decode_stream(&token).unwrap();
        for &other in &consumers {
            let actual = CursorAuthority::resolve_stream(&cursor, &context(other), Some(&row));
            if operation == other {
                assert_eq!(actual, Ok(json!(17)));
            } else {
                assert_eq!(
                    actual,
                    Err(CursorAuthorityError::IntegrityInvalid),
                    "{operation} -> {other}"
                );
            }
        }
    }
}

#[test]
fn cursor_edge_cases_check_structure_before_expiry_and_expiry_before_binding() {
    let fixture = spec_json_artifact("fixtures/protocol-edge-cases-fixture.json").unwrap();
    let scope = context("ak.gate.account.erasure_request.resource.get.v1");
    let (token, row) = CursorAuthority::mint_stream(scope.clone(), json!(17), 60_000).unwrap();
    let baseline = CursorAuthority::decode_stream(&token).unwrap();
    let mut checked = BTreeSet::new();
    for case in fixture["cursor_dispatch"].as_array().unwrap() {
        let id = case["case_id"].as_str().unwrap();
        let input = &case["input"];
        // Target concealment runs before the SDK codec. Current permission
        // checks after a successful binding also belong to the application.
        if input["visible"] == false {
            assert_eq!(case["expected"], "not_found");
            continue;
        }
        let mut cursor = baseline.clone();
        let mut expected = scope.clone();
        if input["valid"] == false {
            cursor.h.clear();
        }
        if let Some(ttl) = input["ttl"].as_i64() {
            cursor.issued_at = Timestamp::from_millisecond(row.expires_at_ms - ttl).unwrap();
        }
        if input["issuer"] == "foreign" {
            expected.service_id = DidCoreId::new("ak:did_core:web:foreign.example").unwrap();
        }
        if let Some(chain) = input["chain"].as_str() {
            expected.binding_subject = chain.into();
        }
        let binding = (input["handle"] != "unknown").then_some(&row);
        let now = row.expires_at_ms + input["now"].as_i64().unwrap_or(99) - 100;
        let actual = CursorAuthority::validate_binding(
            &cursor,
            &CursorPurpose::Stream,
            &expected,
            binding,
            now,
        );
        match case["expected"].as_str().unwrap() {
            "cursor_invalid" => assert!(
                matches!(actual, Err(CursorAuthorityError::ParamInvalid(_))),
                "{id}"
            ),
            "cursor_expired" => assert_eq!(actual, Err(CursorAuthorityError::Expired), "{id}"),
            "cursor_integrity_invalid" => {
                assert_eq!(actual, Err(CursorAuthorityError::IntegrityInvalid), "{id}")
            }
            "resume" => assert_eq!(actual, Ok(()), "{id}"),
            "capability_denied" => {
                assert_eq!(input["authorized"], false);
                assert_eq!(actual, Ok(()), "{id}: binding must reach authorization");
            }
            other => panic!("unexpected cursor outcome {other} for {id}"),
        }
        assert!(checked.insert(id));
    }
    assert_eq!(checked.len(), 9);
}
