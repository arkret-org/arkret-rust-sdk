//! Executable consumer for the spec fixture
//! `fixtures/cursor-negative-fixture.json`
//! (`ak.vector.encoding.reject_invalid_cursor.core.v1`).
//!
//! Every case is a plausible-looking `ak:cursor:` token that the issuing
//! service MUST reject before advancing any server-side state
//! (conformance-vectors.md §1.16). The positive opaqueness contract lives in
//! `ak.vector.encoding.cursor_opaque.core.v1`; this suite pins the rejection
//! surface of [`arkret_server::cursor::Cursor::decode`] to the spec vectors so
//! the SDK's self-authored negative tests can no longer drift from the
//! published rejection semantics.

use arkret_schema_conformance::spec_json_artifact;
use arkret_server::cursor::Cursor;
use arkret_server::{CursorAuthority, CursorAuthorityError};
use arkret_wire::{ErrorCode, Problem, ReasonCode, RecoveryClass, WireError};

const FIXTURE_PATH: &str = "fixtures/cursor-negative-fixture.json";
const VECTOR_ID: &str = "ak.vector.encoding.reject_invalid_cursor.core.v1";

#[test]
fn cursor_negative_fixture_cases_all_reject() {
    let fixture =
        spec_json_artifact(FIXTURE_PATH).expect("embedded cursor-negative fixture must load");
    let vectors = fixture["vectors"]
        .as_array()
        .expect("fixture vectors must be an array");
    assert_eq!(vectors.len(), 1, "fixture carries exactly one vector");
    let [vector] = vectors.as_slice() else {
        unreachable!()
    };
    assert_eq!(vector["vector"].as_str(), Some(VECTOR_ID));

    let cases = vector["cases"].as_array().expect("vector cases");
    assert_eq!(cases.len(), 15, "case inventory pinned to the spec fixture");

    for case in cases {
        let name = case["case_id"].as_str().expect("case_id");
        let token = case["input_cursor"].as_str().expect("case input_cursor");
        let reason = case["expected_reason_code"]
            .as_str()
            .expect("case expected_reason_code");

        // Check the generic decoder first so a stream-only purpose check
        // cannot mask a broken TTL check in the barrier vector.
        let (selector, code, status, recovery) = match Cursor::decode(token) {
            Err(WireError::Protocol(_)) => (
                ReasonCode::CURSOR_INVALID,
                ErrorCode::InvalidRequest,
                400,
                RecoveryClass::FailTerminalNoRetry,
            ),
            Err(WireError::ProtocolCode {
                code: ErrorCode::StreamResyncRequired,
                ..
            }) => (
                ReasonCode::CURSOR_EXPIRED,
                ErrorCode::StreamResyncRequired,
                409,
                RecoveryClass::ResyncStateAndRebase,
            ),
            other => panic!("case {name}: unexpected cursor decode result {other:?}"),
        };
        assert_eq!(selector, reason, "case {name}");
        if name != "barrier_ttl_exceeds_cap" {
            let authority = CursorAuthority::decode_stream(token);
            assert!(
                matches!(
                    (reason, &authority),
                    (
                        ReasonCode::CURSOR_INVALID,
                        Err(CursorAuthorityError::ParamInvalid(_))
                    ) | (
                        ReasonCode::CURSOR_EXPIRED,
                        Err(CursorAuthorityError::Expired)
                    )
                ),
                "case {name}: unexpected stream authority result {authority:?}"
            );
        }
        let problem = Problem::from_code(selector, "cursor rejected");
        problem
            .validate()
            .unwrap_or_else(|err| panic!("case {name}: {err}"));
        assert_eq!(problem.diagnostic_code(), reason, "case {name}");
        assert_eq!(problem.error_code(), Some(code), "case {name}");
        assert_eq!(problem.status, status, "case {name}");
        assert_eq!(problem.recovery_class, recovery, "case {name}");
    }
}

/// Guard: the case list itself is pinned so a silently shrunk fixture cannot
/// pass as full coverage.
#[test]
fn cursor_negative_fixture_case_inventory_is_pinned() {
    let fixture =
        spec_json_artifact(FIXTURE_PATH).expect("embedded cursor-negative fixture must load");
    let [vector] = fixture["vectors"].as_array().unwrap().as_slice() else {
        panic!("expected one cursor vector");
    };
    assert_eq!(vector["vector"], VECTOR_ID);
    let mut names: Vec<String> = vector["cases"]
        .as_array()
        .expect("vector cases")
        .iter()
        .map(|case| case["case_id"].as_str().expect("case_id").to_owned())
        .collect();
    names.sort();
    let mut expected = [
        "oversized_token",
        "invalid_base64url",
        "malformed_json",
        "duplicate_json_key",
        "non_nfc_string",
        "inline_positions_rejected",
        "unknown_public_field_rejected",
        "unsupported_version",
        "handle_too_short",
        "non_canonical_timestamp",
        "negative_ttl",
        "stream_ttl_exceeds_cap",
        "barrier_ttl_exceeds_cap",
        "expired",
        "missing_millisecond_fraction",
    ];
    expected.sort();
    assert_eq!(names, expected);
}
