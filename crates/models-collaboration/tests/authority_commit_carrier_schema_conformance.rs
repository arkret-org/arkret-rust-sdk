//! Authority Event ingress DTOs stay isomorphic to their canonical schema fragments.

use std::fs;
use std::path::PathBuf;

use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
};
use arkret_models_crypto::EndpointLivenessAttestation;
use arkret_models_identity::{
    AccountDeviceEventAuthorization, AuthenticatedServiceResolution, DidBindingEvidenceKind,
    DidBindingEvidenceReceipt, ForwardAccountDeviceSignerEvidence,
    ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence, W3cDidDocument,
    normalized_did_document_digest,
};
use arkret_models_kernel::authority_commit::{
    CommittedEventSubmission, DirectConversationFoundingDependencyMissingProblem,
    PeerAuthorityForwardEventRequestBody, PeerAuthorityForwardMlsRequestBody,
    SelfAuthoritySubmitRequestBody,
};
use arkret_schema::ProtocolSchemaRegistry;
use arkret_schema_conformance::schema_registry_from_spec_artifacts;
use arkret_wire::{
    AccountId, ApprovalSignature, Did, DidCoreId, DidUrl, ErrorCode, EventAdmissionSubmission,
    EventId, MlsCommitSubmission, WireError,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn artifacts_dir() -> PathBuf {
    arkret_schema_conformance::default_spec_artifacts_dir()
        .expect("the arkret artifacts checkout must be reachable")
}

fn schema_value(file: &str) -> Value {
    let path = artifacts_dir().join("schemas").join(file);
    serde_json::from_str(
        &fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display())),
    )
    .expect("schema artifact must be valid JSON")
}

fn validate_fragment(file: &str, fragment: &str, value: &Value) {
    let mut registry: ProtocolSchemaRegistry =
        schema_registry_from_spec_artifacts(artifacts_dir()).unwrap();
    let schema = schema_value(file);
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    let schema_id = format!("test:{file}{}", fragment.replace('#', "@"));
    registry
        .register_fragment(schema_id.clone(), schema, fragment)
        .unwrap();
    registry
        .validate_value(&schema_id, value)
        .unwrap_or_else(|error| panic!("{file}{fragment} rejected value: {error}"));
}

fn schema_rejects(file: &str, fragment: &str, value: &Value) -> bool {
    let mut registry: ProtocolSchemaRegistry =
        schema_registry_from_spec_artifacts(artifacts_dir()).unwrap();
    let schema = schema_value(file);
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    let schema_id = format!("test:{file}{}", fragment.replace('#', "@"));
    registry
        .register_fragment(schema_id.clone(), schema, fragment)
        .unwrap();
    registry.validate_value(&schema_id, value).is_err()
}

fn assert_schema_and_serde<T>(file: &str, fragment: &str, value: Value)
where
    T: DeserializeOwned + serde::Serialize,
{
    validate_fragment(file, fragment, &value);
    let parsed: T = serde_json::from_value(value.clone()).expect("SDK must accept schema value");
    assert_eq!(serde_json::to_value(parsed).unwrap(), value);
}

fn approved_event_submission() -> Value {
    let fixture_path = artifacts_dir()
        .join("fixtures")
        .join("approval-signature-kat-fixture.json");
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    fixture["event_id_invariance"]["submission_with_evidence"].clone()
}

#[test]
fn event_submission_sidecar_and_both_endpoint_unions_reuse_one_shape() {
    let submission = approved_event_submission();
    assert_schema_and_serde::<EventAdmissionSubmission>(
        "service-operation-dtos.schema.json",
        "#/$defs/EventAdmissionSubmission",
        submission.clone(),
    );
    assert_schema_and_serde::<SelfAuthoritySubmitRequestBody>(
        "authority-commit-operations.schema.json",
        "#/$defs/self_submit_request_body",
        submission.clone(),
    );
    assert_schema_and_serde::<PeerAuthoritySubmitRequestBody>(
        "authority-commit-operations.schema.json",
        "#/$defs/peer_submit_request_body",
        json!({"submission_kind": "authority_forward", "event_submission": submission}),
    );

    let approval = approved_event_submission()["approval_signatures"][0].clone();
    assert_schema_and_serde::<ApprovalSignature>("approval-signature.schema.json", "#", approval);
}

#[test]
fn direct_conversation_dependency_problem_is_closed() {
    let problem = json!({
        "type": "https://arkret.org/problems/dependency_missing",
        "title": "Dependency missing",
        "status": 409,
        "detail": "exact founding dependency is not locally available",
        "missing_dependencies": [
            {"kind": "committed_event", "event_id": "ak:event:ASo6zC5lXw3GKOieKXlXJYfKoQKng4sYXtvdUAaE9WRB"}
        ]
    });
    assert_schema_and_serde::<DirectConversationFoundingDependencyMissingProblem>(
        "authority-commit-operations.schema.json",
        "#/$defs/direct_conversation_founding_dependency_missing_problem",
        problem,
    );
}

#[test]
fn peer_registered_unit_rejection_has_no_open_or_cross_branch_form() {
    let value = json!({
        "submission_kind": "registered_atomic_unit",
        "outcome": {
            "unit_kind": "direct_conversation_founding",
            "status": "rejected",
            "reason_code": "dependency_missing",
            "missing_dependencies": [
                {"kind": "service_verification_method", "verification_method": "did:web:station.example#authority"}
            ]
        }
    });
    assert_schema_and_serde::<PeerAuthoritySubmitResponseBody>(
        "authority-commit-operations.schema.json",
        "#/$defs/peer_submit_response_body",
        value.clone(),
    );

    let mut mixed = value;
    mixed["outcome"]["commit"] = json!({});
    assert!(serde_json::from_value::<PeerAuthoritySubmitResponseBody>(mixed).is_err());

    let cross_branch = json!({
        "submission_kind": "committed_replication",
        "unit": {"unit_kind": "direct_conversation_founding"}
    });
    assert!(serde_json::from_value::<PeerAuthoritySubmitRequestBody>(cross_branch).is_err());
}

#[test]
fn empty_approval_sidecar_and_unknown_union_members_fail_closed() {
    let mut submission = approved_event_submission();
    submission["approval_signatures"] = json!([]);
    let parsed: EventAdmissionSubmission = serde_json::from_value(submission).unwrap();
    assert!(parsed.validate().is_err());

    let unknown = json!({"submission_kind": "future_branch", "event_submission": {}});
    assert!(serde_json::from_value::<PeerAuthoritySubmitRequestBody>(unknown).is_err());
}

const PEER_SCHEMA: &str = "authority-commit-operations.schema.json";

fn source_commit_for(submission: &Value) -> Value {
    let event = &submission["event"];
    json!({
        "commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
        "stream_ref": event["scope_ref"],
        "stream_position": 0,
        "previous_commit_id": null,
        "event_id": event["event_id"],
        "governance_generation": "0",
        "authority_ref": event["event_id"],
        "committed_at": "2026-09-20T00:00:00.000Z",
        "signature": {
            "verification_method": "did:web:station.example#authority",
            "created_at": "2026-09-20T00:00:00.000Z",
            "signature": "A".repeat(86)
        }
    })
}

fn replication_item() -> Value {
    let mut submission = approved_event_submission();
    submission
        .as_object_mut()
        .unwrap()
        .remove("approval_signatures");
    let source_commit = source_commit_for(&submission);
    json!({"event_submission": submission, "source_commit": source_commit})
}

#[test]
fn committed_replication_keeps_event_and_commit_but_omits_private_approval() {
    let source = approved_event_submission();
    let submission: EventAdmissionSubmission = serde_json::from_value(source.clone()).unwrap();
    let commit = serde_json::from_value(source_commit_for(&source)).unwrap();
    let replica =
        CommittedEventSubmission::from_source_submission(&submission, commit, None, None, None);
    assert_eq!(
        serde_json::to_value(&replica.event_submission).unwrap(),
        json!({"event": source["event"]})
    );
    assert_eq!(
        serde_json::to_value(&replica.source_commit).unwrap(),
        source_commit_for(&source)
    );
    replica.validate().unwrap();
    validate_fragment(
        PEER_SCHEMA,
        "#/$defs/committed_event_submission",
        &serde_json::to_value(&replica).unwrap(),
    );

    let mut leaked = serde_json::to_value(&replica).unwrap();
    leaked["event_submission"]["approval_signatures"] = source["approval_signatures"].clone();
    assert!(schema_rejects(
        PEER_SCHEMA,
        "#/$defs/committed_event_submission",
        &leaked,
    ));
    let parsed: CommittedEventSubmission = serde_json::from_value(leaked.clone()).unwrap();
    assert!(matches!(
        parsed.validate(),
        Err(WireError::ProtocolCode {
            code: ErrorCode::SchemaViolation,
            ..
        })
    ));
    let peer: PeerAuthoritySubmitRequestBody = serde_json::from_value(json!({
        "submission_kind": "committed_replication",
        "replications": [leaked]
    }))
    .unwrap();
    assert!(peer.validate().is_err());
}

#[test]
fn replicated_mls_commit_requires_only_its_immutable_genesis_ref() {
    let fixture_path = artifacts_dir()
        .join("fixtures")
        .join("mls-cross-station-welcome-replication-fixture.json");
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let item = fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "mls_commit_item_with_welcomes_valid")
        .unwrap()["instance"]
        .clone();
    let parsed: CommittedEventSubmission = serde_json::from_value(item.clone()).unwrap();
    parsed.validate().unwrap();
    validate_fragment(PEER_SCHEMA, "#/$defs/committed_event_submission", &item);

    let mut missing = item;
    missing.as_object_mut().unwrap().remove("genesis_event_id");
    assert!(schema_rejects(
        PEER_SCHEMA,
        "#/$defs/committed_event_submission",
        &missing,
    ));
    let parsed: CommittedEventSubmission = serde_json::from_value(missing).unwrap();
    assert_eq!(
        parsed.validate().unwrap_err().error_code(),
        Some(ErrorCode::SchemaViolation)
    );

    let mut non_commit = replication_item();
    non_commit["genesis_event_id"] = json!("ak:event:ASo6zC5lXw3GKOieKXlXJYfKoQKng4sYXtvdUAaE9WRB");
    assert!(schema_rejects(
        PEER_SCHEMA,
        "#/$defs/committed_event_submission",
        &non_commit,
    ));
    let parsed: CommittedEventSubmission = serde_json::from_value(non_commit).unwrap();
    assert_eq!(
        parsed.validate().unwrap_err().error_code(),
        Some(ErrorCode::SchemaViolation)
    );
}

fn replication_request(count: usize) -> Value {
    json!({
        "submission_kind": "committed_replication",
        "replications": (0..count).map(|index| {
            let mut item = replication_item();
            item["source_commit"]["stream_position"] = json!(index);
            if index > 0 {
                item["source_commit"]["previous_commit_id"] =
                    json!("ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4");
            }
            item
        }).collect::<Vec<_>>()
    })
}

/// A malformed shape must be refused by the canonical schema and by
/// the SDK DTO independently; neither side may be the only guard.
fn assert_rejected_by_schema_and_dto<T: DeserializeOwned>(fragment: &str, value: &Value) {
    assert!(
        schema_rejects(PEER_SCHEMA, fragment, value),
        "schema {fragment} accepted invalid shape: {value}"
    );
    assert!(
        serde_json::from_value::<T>(value.clone()).is_err(),
        "SDK DTO accepted invalid shape for {fragment}: {value}"
    );
}

#[test]
fn committed_replication_carries_only_source_submission_and_commit() {
    let request = replication_request(2);
    assert_schema_and_serde::<PeerAuthoritySubmitRequestBody>(
        PEER_SCHEMA,
        "#/$defs/peer_submit_request_body",
        request.clone(),
    );
    let parsed: PeerAuthoritySubmitRequestBody = serde_json::from_value(request.clone()).unwrap();
    parsed.validate().unwrap();
    assert!(matches!(
        parsed,
        PeerAuthoritySubmitRequestBody::CommittedReplication(_)
    ));

    let mut wrong_event_ref = request.clone();
    wrong_event_ref["replications"][0]["source_commit"]["event_id"] =
        json!("ak:event:AdP2S6y0Ms7yp9-GNvXZ3sVfvTEo8mtnV3G_RfApIOn0");
    serde_json::from_value::<PeerAuthoritySubmitRequestBody>(wrong_event_ref)
        .unwrap()
        .validate()
        .unwrap_err();

    let fragment = "#/$defs/peer_submit_request_body";
    let mut missing_commit = request.clone();
    missing_commit["replications"][0]
        .as_object_mut()
        .unwrap()
        .remove("source_commit");
    assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitRequestBody>(fragment, &missing_commit);

    let mut cross_branch = request;
    cross_branch["event_submission"] = approved_event_submission();
    assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitRequestBody>(fragment, &cross_branch);

    for count in [0, 101] {
        let value = replication_request(count);
        assert!(schema_rejects(PEER_SCHEMA, fragment, &value));
        serde_json::from_value::<PeerAuthoritySubmitRequestBody>(value)
            .unwrap()
            .validate()
            .unwrap_err();
    }
}

#[test]
fn committed_replication_rejects_duplicate_or_non_increasing_stream_coordinates() {
    let base = replication_request(2);
    let item0 = base["replications"][0].clone();
    let item1 = base["replications"][1].clone();

    // Duplicate (stream_ref, stream_position)
    let dup = serde_json::from_value::<PeerAuthoritySubmitRequestBody>(json!({
        "submission_kind": "committed_replication",
        "replications": [item0.clone(), item0]
    }))
    .unwrap();
    assert!(dup.validate().is_err());

    // Non-increasing (decreasing) stream_position within the same stream_ref
    let regressed = serde_json::from_value::<PeerAuthoritySubmitRequestBody>(json!({
        "submission_kind": "committed_replication",
        "replications": [item1, item0]
    }))
    .unwrap();
    assert!(regressed.validate().is_err());

    // Interleaved strictly-increasing positions across distinct streams are accepted
    let mut other_stream0 = item0.clone();
    let other_realm = "ak:realm:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9";
    other_stream0["event_submission"]["event"]["scope_ref"] =
        json!({"kind": "realm", "realm_id": other_realm});
    other_stream0["source_commit"]["stream_ref"] =
        json!({"kind": "realm", "realm_id": other_realm});
    let interleaved = serde_json::from_value::<PeerAuthoritySubmitRequestBody>(json!({
        "submission_kind": "committed_replication",
        "replications": [item0, other_stream0, item1]
    }))
    .unwrap();
    interleaved.validate().unwrap();
}

#[test]
fn committed_replication_outcomes_are_same_order_rows_without_echo() {
    let outcome = json!({
        "submission_kind": "committed_replication",
        "replication_outcomes": [
            {"status": "stored"},
            {"status": "duplicate"},
            {"status": "rejected", "reason_code": "dependency_missing"}
        ]
    });
    assert_schema_and_serde::<PeerAuthoritySubmitResponseBody>(
        PEER_SCHEMA,
        "#/$defs/peer_submit_response_body",
        outcome.clone(),
    );
    let parsed: PeerAuthoritySubmitResponseBody = serde_json::from_value(outcome).unwrap();
    let three: PeerAuthoritySubmitRequestBody =
        serde_json::from_value(replication_request(3)).unwrap();
    parsed.validate_for_request(&three).unwrap();
    let two: PeerAuthoritySubmitRequestBody =
        serde_json::from_value(replication_request(2)).unwrap();
    parsed.validate_for_request(&two).unwrap_err();

    let fragment = "#/$defs/peer_submit_response_body";
    for row in [
        json!({"status": "rejected"}),
        json!({"status": "stored", "reason_code": "dependency_missing"}),
        json!({"status": "accepted"}),
    ] {
        let value =
            json!({"submission_kind": "committed_replication", "replication_outcomes": [row]});
        assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitResponseBody>(fragment, &value);
    }
    let empty = json!({"submission_kind": "committed_replication", "replication_outcomes": []});
    assert!(schema_rejects(PEER_SCHEMA, fragment, &empty));
    serde_json::from_value::<PeerAuthoritySubmitResponseBody>(empty)
        .unwrap()
        .validate()
        .unwrap_err();
}

const DEVICE_FRAGMENT: &str = "ak:device:0196419b-0000-7000-8000-000000000001";

fn producer_device_evidence() -> ForwardAccountDeviceSignerEvidence {
    evidence_and_resolution().0
}
fn evidence_and_resolution() -> (
    ForwardAccountDeviceSignerEvidence,
    AuthenticatedServiceResolution,
) {
    let did = Did::new("did:web:station.example").unwrap();
    let document: W3cDidDocument = serde_json::from_value(json!({
        "id": did,
        "verificationMethod": [],
        "service": [{
            "id": "did:web:station.example#service",
            "type": "ArkretService",
            "service_kind": "station",
            "serviceEndpoint": "https://station.example/"
        }]
    }))
    .unwrap();
    let digest = normalized_did_document_digest(&document).unwrap();
    let version = format!(
        "synthetic-jcs-sha256:{}",
        digest.as_str().trim_start_matches("sha256:")
    );
    let at = arkret_canonical::Timestamp::from_utc_calendar(2026, 9, 24, 0, 0, 0).unwrap();
    (
        ForwardAccountDeviceSignerEvidence {
            endpoint_liveness_attestation: EndpointLivenessAttestation {
                endpoint_bundle_id: arkret_wire::EndpointAuthBundleId::new(format!(
                    "ak:endpoint_bundle:sha256:{}",
                    "c".repeat(64)
                ))
                .unwrap(),
                device_authorize_event_id: EventId::new(
                    "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e",
                )
                .unwrap(),
                attested_at: at,
                expires_at: at + jiff::SignedDuration::from_secs(30),
                owner_transfer_acceptance_intent_digest: None,
                verification_method: DidUrl::new("did:web:station.example#signing-1").unwrap(),
                signature: arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap(),
            },
            service_resolution_index: 0,
            event_authorization: AccountDeviceEventAuthorization {
                event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [41; 32]),
                verification_method: DidUrl::new(format!(
                    "did:webvh:z6mkfixture:alice.example#{DEVICE_FRAGMENT}"
                ))
                .unwrap(),
                destination_service_id: DidCoreId::new("ak:did_core:web:governor.example").unwrap(),
                forward_body_digest: arkret_wire::Hash::new(
                    arkret_canonical::canonical_sha256(&json!({"fixture":true})).unwrap(),
                )
                .unwrap(),
                authorization_ref: arkret_wire::CommittedEventRef {
                    event_id: EventId::new("ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e")
                        .unwrap(),
                    commit_id: arkret_wire::StreamCommitId::from_digest([42; 32]),
                    stream_ref: arkret_wire::StreamRef::Realm {
                        realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                            arkret_canonical::DigestSuite::Sha256,
                            [43; 32],
                        )),
                    },
                    stream_position: 2,
                },
                revision: arkret_wire::CurrentRevision {
                    commit_id: arkret_wire::StreamCommitId::from_digest([44; 32]),
                    stream_position: 3,
                },
                governance_generation: 0,
                accepted_at: at,
            },
        },
        AuthenticatedServiceResolution {
            service_id: arkret_wire::project_did_to_core_id(&did).unwrap(),
            service_kind: "station".to_owned(),
            method_history_evidence: ResolutionMethodHistoryEvidence::DidWebDocument {
                boundary: ResolutionMethodEvidenceBoundary {
                    from_method_history_head: digest.to_string(),
                    to_method_history_head: digest.to_string(),
                    from_version_id: version.clone(),
                    to_version_id: version,
                },
                evidence: DidBindingEvidenceReceipt {
                    kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                    method: "web".to_owned(),
                    document_digest: digest,
                    method_proofs: vec![],
                },
            },
            normalized_did_document: document.try_into().unwrap(),
        },
    )
}

/// The fixture Account submission re-signed (structurally) under `fragment`.
fn submission_signed_with(fragment: &str) -> Value {
    let mut submission = approved_event_submission();
    let method = submission["event"]["producer_proof"]["verification_method"]
        .as_str()
        .unwrap()
        .to_owned();
    let controller = method.split_once('#').unwrap().0;
    submission["event"]["producer_proof"]["verification_method"] =
        json!(format!("{controller}#{fragment}"));
    submission
}

fn forward(submission: &Value, evidence: Option<&Value>) -> Value {
    let mut value = json!({"submission_kind": "authority_forward", "event_submission": submission});
    if let Some(evidence) = evidence {
        value["producer_device_evidence"] = evidence.clone();
        value["service_resolutions"] = json!([evidence_and_resolution().1]);
    }
    value
}

/// Top-level members serialize in schema property order.
fn assert_member_order(text: &str, members: &[&str]) {
    let positions = members
        .iter()
        .map(|member| text.find(&format!("\"{member}\":")).unwrap())
        .collect::<Vec<_>>();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
}

fn presence_violation(value: Value) -> bool {
    serde_json::from_value::<PeerAuthoritySubmitRequestBody>(value)
        .unwrap()
        .validate()
        .unwrap_err()
        .error_code()
        == Some(ErrorCode::SchemaViolation)
}

#[test]
fn human_device_producer_requires_producer_device_evidence() {
    let evidence = serde_json::to_value(producer_device_evidence()).unwrap();
    let human = submission_signed_with(DEVICE_FRAGMENT);

    assert!(presence_violation(forward(&human, None)));

    let carried = forward(&human, Some(&evidence));
    validate_fragment(PEER_SCHEMA, "#/$defs/peer_submit_request_body", &carried);
    let parsed: PeerAuthoritySubmitRequestBody = serde_json::from_value(carried.clone()).unwrap();
    parsed.validate().unwrap();
    let key = serde_json::from_value(json!("0196419b-0000-7000-8000-000000000001")).unwrap();
    assert!(parsed.http_body().into_submission(Some(key)).is_err());
    assert_eq!(serde_json::to_value(&parsed).unwrap(), carried);
    assert_member_order(
        &serde_json::to_string(&parsed).unwrap(),
        &[
            "submission_kind",
            "event_submission",
            "producer_device_evidence",
        ],
    );
    let PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request) = parsed else {
        panic!("authority_forward Event branch expected");
    };
    let producer = request.account_device_producer().unwrap().unwrap();
    assert_eq!(producer.device_id.as_str(), DEVICE_FRAGMENT);
    assert_eq!(
        serde_json::to_value(&producer.account_id).unwrap(),
        human["event"]["actor_id"]["account_id"]
    );

    let submission: EventAdmissionSubmission = serde_json::from_value(human).unwrap();
    assert_eq!(
        PeerAuthorityForwardEventRequestBody::new(submission.clone(), None, None, None, vec![])
            .unwrap_err()
            .error_code(),
        Some(ErrorCode::SchemaViolation)
    );
    PeerAuthorityForwardEventRequestBody::new(
        submission,
        None,
        None,
        Some(producer_device_evidence()),
        vec![evidence_and_resolution().1],
    )
    .unwrap();
}

#[test]
fn non_device_producer_forbids_producer_device_evidence() {
    let evidence = serde_json::to_value(producer_device_evidence()).unwrap();
    let account_key = approved_event_submission();
    assert!(presence_violation(forward(&account_key, None)));
    assert!(presence_violation(forward(&account_key, Some(&evidence))));

    // The actual signer is `executed_by`: a Service executor signing under an
    // `ak:device:`-shaped fragment is still not a human device producer.
    let mut delegated = submission_signed_with(DEVICE_FRAGMENT);
    delegated["event"]["executed_by"] =
        json!({"kind": "service", "service_id": "ak:did_core:web:station.example"});
    serde_json::from_value::<PeerAuthoritySubmitRequestBody>(forward(&delegated, None))
        .unwrap()
        .validate()
        .unwrap();
    assert!(presence_violation(forward(&delegated, Some(&evidence))));

    // Conversely an Account executor makes a Service-authored Event human.
    let mut executed = submission_signed_with(DEVICE_FRAGMENT);
    executed["event"]["executed_by"] = executed["event"]["actor_id"].clone();
    executed["event"]["actor_id"] =
        json!({"kind": "service", "service_id": "ak:did_core:web:station.example"});
    assert!(presence_violation(forward(&executed, None)));
    serde_json::from_value::<PeerAuthoritySubmitRequestBody>(forward(&executed, Some(&evidence)))
        .unwrap()
        .validate()
        .unwrap();

    // A device-shaped fragment that is not a canonical device id is malformed.
    let malformed = submission_signed_with("ak:device:not-a-uuid");
    assert!(presence_violation(forward(&malformed, None)));
    assert!(presence_violation(forward(&malformed, Some(&evidence))));
}

#[test]
fn mls_approval_supplement_matches_normative_transcript() {
    use arkret_models_kernel::authority_commit::mls_approval_comparison_digest;
    let fixtures = artifacts_dir().join("fixtures");
    let fixture = |name: &str| -> Value {
        serde_json::from_slice(&fs::read(fixtures.join(name)).unwrap()).unwrap()
    };
    let kat = fixture("approval-signature-kat-fixture.json");
    let approval = &kat["mls_commit_approval"];
    let cases = fixture("mls-cross-station-welcome-replication-fixture.json");
    let replica = &cases["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == approval["source_replication_case"])
        .unwrap()["instance"];
    let mut body = json!({"commit_event":replica["event_submission"]["event"],
        "welcomes":replica["welcomes"], "mls_group_state_material":approval["mls_group_state_material"], "idempotency_key":approval["short_key"]});
    let short_unit: MlsCommitSubmission = serde_json::from_value(body.clone()).unwrap();
    let short_digest = arkret_canonical::canonical_sha256(&short_unit).unwrap();
    let comparison_digest = mls_approval_comparison_digest(&short_unit).unwrap();
    let approval_sig = approval["approval_signature"].clone();
    body["idempotency_key"] = approval["supplement_key"].clone();
    body["approval_signatures"] = json!([approval_sig]);
    let accepted_unit: MlsCommitSubmission = serde_json::from_value(body).unwrap();
    assert_ne!(
        arkret_canonical::canonical_sha256(&accepted_unit).unwrap(),
        short_digest
    );
    assert_eq!(
        mls_approval_comparison_digest(&accepted_unit).unwrap(),
        comparison_digest
    );
}

#[test]
fn mls_forward_presence_follows_the_commit_event_producer() {
    let evidence = producer_device_evidence();
    let material =
        arkret_models_kernel::authority_commit::MlsGroupStateMaterial::from_bytes(&[0, 1], &[2, 3]);
    let submission_for = |submission: Value| -> MlsCommitSubmission {
        let mut commit_event = submission["event"].clone();
        commit_event["kind"] = json!("ak.mls.commit");
        serde_json::from_value(json!({
            "commit_event": commit_event,
            "welcomes": [],
            "idempotency_key": "0196419b-0000-7000-8000-000000000001"
        }))
        .unwrap()
    };
    let human = submission_for(submission_signed_with(DEVICE_FRAGMENT));
    let error: WireError = PeerAuthorityForwardMlsRequestBody::new(
        human.clone().for_origin_forward(None),
        material.clone(),
        None,
        None,
        vec![],
    )
    .unwrap_err();
    assert_eq!(error.error_code(), Some(ErrorCode::SchemaViolation));
    let request = PeerAuthorityForwardMlsRequestBody::new(
        human.for_origin_forward(None),
        material.clone(),
        None,
        Some(evidence.clone()),
        vec![evidence_and_resolution().1],
    )
    .unwrap();
    PeerAuthoritySubmitRequestBody::AuthorityForwardMls(request.clone())
        .validate()
        .unwrap();
    assert_member_order(
        &serde_json::to_string(&request).unwrap(),
        &[
            "submission_kind",
            "mls_submission",
            "mls_group_state_material",
            "producer_device_evidence",
        ],
    );

    let original =
        arkret_models_kernel::authority_commit::authority_forward_retry_bytes(&request).unwrap();
    let mut probe = request;
    probe.producer_device_evidence = None;
    let bytes = |body: &PeerAuthorityForwardMlsRequestBody| {
        arkret_models_kernel::authority_commit::authority_forward_retry_bytes(body).unwrap()
    };
    assert_eq!(bytes(&probe), original);
    probe.mls_group_state_material =
        arkret_models_kernel::authority_commit::MlsGroupStateMaterial::from_bytes(&[0, 1], &[2, 4]);
    assert_ne!(bytes(&probe), original);

    let account_key = submission_for(approved_event_submission());
    assert_eq!(
        PeerAuthorityForwardMlsRequestBody::new(
            account_key.clone().for_origin_forward(None),
            material.clone(),
            None,
            None,
            vec![],
        )
        .unwrap_err()
        .error_code(),
        Some(ErrorCode::SchemaViolation)
    );
    assert_eq!(
        PeerAuthorityForwardMlsRequestBody::new(
            account_key.for_origin_forward(None),
            material,
            None,
            Some(evidence),
            vec![evidence_and_resolution().1],
        )
        .unwrap_err()
        .error_code(),
        Some(ErrorCode::SchemaViolation)
    );
}

#[test]
fn producer_device_evidence_exists_only_on_authority_forward() {
    let evidence = serde_json::to_value(producer_device_evidence()).unwrap();
    let fragment = "#/$defs/peer_submit_request_body";
    let mut replication = replication_request(1);
    replication["producer_device_evidence"] = evidence.clone();
    assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitRequestBody>(fragment, &replication);

    let unit = json!({
        "submission_kind": "registered_atomic_unit",
        "unit": {"unit_kind": "direct_conversation_founding"},
        "producer_device_evidence": evidence
    });
    assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitRequestBody>(fragment, &unit);
}

fn welcome_delivery() -> Value {
    let fixture_path = artifacts_dir()
        .join("fixtures")
        .join("keypackage-lifecycle-fixture.json");
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|case| {
            let instance = &case["instance"];
            instance.get("producer_proof").map(|_| instance.clone())
        })
        .unwrap()
}

#[test]
fn replicated_welcomes_are_refused_for_a_non_commit_event() {
    let mut request = replication_request(1);
    request["replications"][0]["welcomes"] = json!([welcome_delivery()]);
    assert!(schema_rejects(
        PEER_SCHEMA,
        "#/$defs/peer_submit_request_body",
        &request
    ));
    assert!(presence_violation(request));

    let mut empty = replication_request(1);
    empty["replications"][0]["welcomes"] = json!([]);
    assert!(schema_rejects(
        PEER_SCHEMA,
        "#/$defs/peer_submit_request_body",
        &empty
    ));
    assert!(presence_violation(empty));
}

#[test]
fn genesis_material_is_refused_for_a_non_genesis_event() {
    let mut value = forward(&approved_event_submission(), None);
    value["mls_group_state_material"] =
        json!({"group_info_base64url": "AAEAAQ", "ratchet_tree_base64url": "AQIDBA"});
    assert!(schema_rejects(
        PEER_SCHEMA,
        "#/$defs/peer_submit_request_body",
        &value
    ));
    assert!(presence_violation(value));
}

#[test]
fn genesis_material_is_canonical_bounded_base64url() {
    use arkret_models_kernel::authority_commit::MlsGroupStateMaterial;

    let material = MlsGroupStateMaterial::from_bytes(&[0, 1, 0, 1], &[1, 2, 3, 4]);
    validate_fragment(
        PEER_SCHEMA,
        "#/$defs/mls_group_state_material",
        &serde_json::to_value(&material).unwrap(),
    );
    assert_eq!(
        material.decode().unwrap(),
        (vec![0, 1, 0, 1], vec![1, 2, 3, 4])
    );
    for bad in ["", "AAEAAQ==", "AAE+AQ"] {
        let candidate = MlsGroupStateMaterial {
            group_info_base64url: bad.to_owned(),
            ratchet_tree_base64url: "AQIDBA".to_owned(),
        };
        assert_eq!(
            candidate.validate().unwrap_err().error_code(),
            Some(ErrorCode::SchemaViolation),
            "{bad}"
        );
    }
}

#[test]
fn genesis_material_members_bound_the_pair_to_the_group_state_material_response() {
    use arkret_models_kernel::authority_commit::{
        MLS_GROUP_STATE_MATERIAL_MAX_BLOB_BYTES, MlsGroupStateMaterial,
    };

    let largest = MlsGroupStateMaterial::from_bytes(
        &vec![0; MLS_GROUP_STATE_MATERIAL_MAX_BLOB_BYTES],
        &vec![0; MLS_GROUP_STATE_MATERIAL_MAX_BLOB_BYTES],
    );
    assert_eq!(largest.group_info_base64url.len(), 5_592_406);
    let (group_info, ratchet_tree) = largest.decode().unwrap();
    assert_eq!(group_info.len() + ratchet_tree.len(), 8_388_608);
    for (over_group_info, over_tree) in [(true, false), (false, true)] {
        let one_more = |over: bool| {
            let bytes = MLS_GROUP_STATE_MATERIAL_MAX_BLOB_BYTES + usize::from(over);
            arkret_wire::base64url::base64url_encode(vec![0; bytes])
        };
        let candidate = MlsGroupStateMaterial {
            group_info_base64url: one_more(over_group_info),
            ratchet_tree_base64url: one_more(over_tree),
        };
        assert_eq!(
            candidate.validate().unwrap_err().error_code(),
            Some(ErrorCode::SchemaViolation)
        );
    }
}

#[test]
fn clear_forwarding_accepts_an_explicit_empty_source_list_without_normalizing_its_signed_body() {
    let evidence = serde_json::to_value(producer_device_evidence()).unwrap();
    let mut value = forward(&submission_signed_with(DEVICE_FRAGMENT), Some(&evidence));
    value["content_backup_sources"] = json!([]);
    assert_schema_and_serde::<PeerAuthoritySubmitRequestBody>(
        PEER_SCHEMA,
        "#/$defs/peer_submit_request_body",
        value.clone(),
    );
    let request: PeerAuthorityForwardEventRequestBody = serde_json::from_value(value).unwrap();
    request.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&request).unwrap()["content_backup_sources"],
        json!([])
    );
}

#[test]
fn backup_sources_reject_present_null_on_forward_carriers() {
    let mut single = json!({"submission_kind":"authority_forward", "event_submission":approved_event_submission()});
    assert!(serde_json::from_value::<PeerAuthorityForwardEventRequestBody>(single.clone()).is_ok());
    single["content_backup_sources"] = Value::Null;
    assert!(schema_rejects(
        PEER_SCHEMA,
        "#/$defs/peer_submit_request_body",
        &single
    ));
    assert!(serde_json::from_value::<PeerAuthorityForwardEventRequestBody>(single).is_err());
}

/// Byte binding only: native Agent delegation, Service history and the RFC path
/// remain independently mandatory. Both signatures here are real Ed25519.
#[test]
fn recovery_origin_binds_actual_controller_and_independent_event_leaf_keys() {
    use arkret_models_crypto::{ContentRecoveryBinding, ContentRecoverySourceAttestation};
    use arkret_models_kernel::authority_commit::{
        AccountDeviceHistoricalSignerFact, HistoricalProducerSignerFact,
    };
    use arkret_models_kernel::content_history::ContentRecoverySource;
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    use ed25519_dalek::Signer as _;

    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let pending: arkret_models_crypto::ContentRecoveryPreparation =
        serde_json::from_value(fixture["recovery_preparation_encoding"]["pending"].clone())
            .unwrap();
    let origin = evidence_and_resolution().1;
    let mut replacement = pending.replacement.clone();
    let mut account = replacement.actor_id.as_account_id().unwrap().clone();
    account.station_id = origin.service_id.clone();
    replacement.actor_id = arkret_wire::ActorId::account(account);
    let inventory_digest = arkret_wire::Hash::new(
        arkret_canonical::canonical_sha256(
            &fixture["recovery_preparation_encoding"]["empty_inventory"],
        )
        .unwrap(),
    )
    .unwrap();
    let leaf_key = ed25519_dalek::SigningKey::from_bytes(&[82; 32]);
    replacement.signature_key_base64url =
        arkret_canonical::base64url_encode(leaf_key.verifying_key().as_bytes());
    let controller = replacement.actor_id.clone();
    let resource = arkret_wire::ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
        controller.as_account_id().unwrap().station_id.clone(),
    ));
    assert_eq!(
        origin.service_id,
        controller.as_account_id().unwrap().station_id
    );
    let scope = pending.pcr_cut.stream_ref.clone();
    let scope: arkret_wire::ScopeRef =
        serde_json::from_value(serde_json::to_value(scope).unwrap()).unwrap();
    let at: arkret_canonical::Timestamp = "2026-11-08T00:00:02.000Z".parse().unwrap();
    let base = pending.pcr_cut.event_id.clone();
    let binding = ContentRecoveryBinding {
        replacement: replacement.clone(),
        authorization_event_ref: replacement.authorization_event_ref.clone(),
        base_group_state_ref: base.clone(),
        expected_epoch: 1,
        inventory_digest: inventory_digest.clone(),
    };
    let wire = hex_to_bytes(
        fixture["public_recovery_wire"]["public_message_hex"]
            .as_str()
            .unwrap(),
    );
    let mut event = arkret_wire::test_support::raw_event_for_actor_at(
        "ak.mls.commit", scope.clone(), resource,
        json!({"base_group_state_event_id":base,"previous_epoch":"1","commit_base64url":arkret_canonical::base64url_encode(wire),"recovery_binding":binding}), at,
    ).unwrap();
    event.executed_by = Some(controller.clone());
    event.authorization_ref = Some(pending.pcr_cut.event_id.clone().into());
    let arkret_wire::EndpointId::Device { device_id } = &replacement.endpoint else {
        panic!("Human replacement expected")
    };
    let method = DidUrl::new(format!("did:webvh:z6mkfixture:alice.example#{device_id}")).unwrap();
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::from_seed([81; 32], method.as_str()),
        SignEventOptions::new().with_created_at(at),
    )
    .unwrap();
    let event = authored.into_event();
    event
        .verify_producer_proof_self_consistency(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let mut unsigned = json!({"event_id":event.event_id,"replacement":replacement,"effective_scope":scope,"base_group_state_event_id":base,"previous_epoch":"1","inventory_digest":inventory_digest,"verification_method":method,"attested_at":"2026-11-08T00:00:01.000Z","expires_at":"2026-11-08T00:05:01.000Z"});
    let mut bytes = b"ak.mls.recovery_source.v1\n".to_vec();
    bytes.extend(arkret_canonical::canonical_json_bytes(&unsigned).unwrap());
    let signature = ed25519_dalek::SigningKey::from_bytes(&[93; 32]).sign(&bytes);
    unsigned["signature"] = json!({"verification_method":"did:web:station.example#signing-1","signature":arkret_canonical::base64url_encode(signature.to_bytes())});
    let source = ContentRecoverySource {
        attestation: serde_json::from_value::<ContentRecoverySourceAttestation>(unsigned).unwrap(),
        origin_resolution: origin,
    };
    assert_eq!(source.signing_payload_bytes().unwrap(), bytes);
    source.validate_submission_binding(&event).unwrap();
    let mut authorization = pending.pcr_cut;
    authorization.event_id = replacement.authorization_event_ref.clone();
    let fact = AccountDeviceHistoricalSignerFact {
        endpoint_bundle_id: arkret_wire::EndpointAuthBundleId::new(format!(
            "ak:endpoint_bundle:sha256:{}",
            "c".repeat(64)
        ))
        .unwrap(),
        event_id: event.event_id.clone(),
        actor: controller,
        device_id: match replacement.endpoint {
            arkret_wire::EndpointId::Device { device_id } => device_id,
            _ => panic!("Human replacement expected"),
        },
        verification_method: method,
        key: arkret_models_identity::ResolvedSignerKey {
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(
                    ed25519_dalek::SigningKey::from_bytes(&[81; 32])
                        .verifying_key()
                        .as_bytes(),
                ),
            )
            .unwrap(),
            revision_anchor: arkret_wire::CurrentRevision {
                commit_id: authorization.commit_id.clone(),
                stream_position: authorization.stream_position,
            },
            authorization_ref: authorization,
            governance_generation: 0,
        },
        accepted_at: at - jiff::SignedDuration::from_hours(1),
    };
    assert_ne!(
        fact.key.public_key_base64url.as_str(),
        replacement.signature_key_base64url
    );
    fact.validate_event_binding(&event, arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    source
        .validate_original_binding(
            &event,
            at,
            &HistoricalProducerSignerFact::AccountDevice(fact.clone()),
        )
        .unwrap();
    let mut wrong = fact;
    wrong.key.authorization_ref.event_id =
        EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [97; 32]);
    assert!(
        source
            .validate_original_binding(
                &event,
                at,
                &HistoricalProducerSignerFact::AccountDevice(wrong)
            )
            .is_err()
    );
    let mut wrong = source;
    wrong.attestation.replacement.actor_id = event.actor_id.clone();
    assert!(wrong.validate_submission_binding(&event).is_err());
}

fn hex_to_bytes(value: &str) -> Vec<u8> {
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn service_terminal_grant_fact_binds_realm_governance_and_effect() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/applet-management-source-fixture.json",
    )
    .unwrap();
    let source = &fixture["governance_delivery_kats"]["source_rows"][1];
    let full = arkret_wire::CommittedEventFullView {
        event: serde_json::from_value(source["event"].clone()).unwrap(),
        commit: serde_json::from_value(source["commit"].clone()).unwrap(),
    };
    let fact: arkret_models_kernel::authority_commit::ServiceHistoricalSignerFact =
        serde_json::from_value(source["producer_signer_fact"].clone()).unwrap();
    assert!(matches!(
        fact.key.effective_scope,
        arkret_wire::ScopeRef::Realm { .. }
    ));
    assert_eq!(
        full.event.scope_ref,
        arkret_wire::ScopeRef::realm(full.event.require_realm_id().unwrap())
    );
    fact.validate_commit_binding(&full, arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let mut foreign = fact;
    foreign.key.effective_scope = arkret_wire::ScopeRef::Realm {
        realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [91; 32],
        )),
    };
    assert!(
        foreign
            .validate_event_binding(&full.event, arkret_canonical::DigestSuite::Sha256)
            .is_err()
    );
    // The actual native installation/issuer/once-effect qualification remains
    // outside this model's structural committed-fact check.
}

#[test]
fn organization_bootstrap_reuses_the_existing_forward_without_a_human_descriptor() {
    let fixture_path = artifacts_dir().join("fixtures/content-bound-event-id-fixture.json");
    let fixture: Value = serde_json::from_str(&fs::read_to_string(fixture_path).unwrap()).unwrap();
    let case = |name: &str| {
        fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["case_id"] == name)
            .unwrap()["complete_wire_event"]
            .clone()
    };
    let organization = case("organization_governed_pcr_genesis_derives_a_distinct_realm");
    let human = case("principal_control_realm_id_is_event_derived_and_nonzero_nibble_rejected");
    let evidence = serde_json::to_value(producer_device_evidence()).unwrap();
    let request = forward(&json!({"event":organization}), Some(&evidence));
    validate_fragment(
        "authority-commit-operations.schema.json",
        "#/$defs/peer_submit_request_body",
        &request,
    );
    let parsed: PeerAuthorityForwardEventRequestBody =
        serde_json::from_value(request.clone()).unwrap();
    parsed.validate().unwrap();
    assert!(parsed.is_organization_pcr_genesis_candidate());
    assert!(!parsed.is_native_pcr_candidate());
    // The shared decoder enforces the same local PCR shape without turning
    // byte-local authoring into submission/proof or Organization admission.
    for name in [
        "organization_governed_pcr_genesis_derives_a_distinct_realm",
        "principal_control_realm_id_is_event_derived_and_nonzero_nibble_rejected",
    ] {
        let mut unsigned = case(name);
        unsigned.as_object_mut().unwrap().remove("producer_proof");
        let decoded: arkret_wire::Event = serde_json::from_value(unsigned.clone()).unwrap();
        assert!(decoded.producer_proof.is_none());
        assert_eq!(serde_json::to_value(decoded).unwrap(), unsigned);
    }
    for field in ["executed_by", "authorization_ref"] {
        let mut orphaned = request["event_submission"]["event"].clone();
        orphaned.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<arkret_wire::Event>(orphaned).is_err());
    }
    for original in [&organization, &human] {
        let mut explicit_null = original.clone();
        explicit_null["payload"]["object"]["founding_device_descriptor"] = Value::Null;
        assert!(serde_json::from_value::<arkret_wire::Event>(explicit_null).is_err());
    }
    let mut no_executor_evidence = request.clone();
    no_executor_evidence
        .as_object_mut()
        .unwrap()
        .remove("producer_device_evidence");
    let absent: PeerAuthorityForwardEventRequestBody =
        serde_json::from_value(no_executor_evidence).unwrap();
    assert!(!absent.is_organization_pcr_genesis_candidate());
    assert!(absent.validate().is_err());
    // A schema/candidate result is not independent Organization authority.
    let mut borrowed = request.clone();
    borrowed["event_submission"]["event"]["payload"]["object"]["founding_device_descriptor"] =
        human["payload"]["object"]["founding_device_descriptor"].clone();
    assert!(schema_rejects(
        "authority-commit-operations.schema.json",
        "#/$defs/peer_submit_request_body",
        &borrowed
    ));
    assert!(serde_json::from_value::<PeerAuthorityForwardEventRequestBody>(borrowed).is_err());
    let mut missing = human;
    missing["payload"]["object"]
        .as_object_mut()
        .unwrap()
        .remove("founding_device_descriptor");
    assert!(serde_json::from_value::<arkret_wire::Event>(missing).is_err());
    let mut root_as_producer = request;
    root_as_producer["event_submission"]["event"]["producer_proof"]["verification_method"] =
        json!("did:webvh:z6mkfixtureorgexecutor:org.example#organization-control");
    root_as_producer
        .as_object_mut()
        .unwrap()
        .remove("producer_device_evidence");
    let parsed: PeerAuthorityForwardEventRequestBody =
        serde_json::from_value(root_as_producer).unwrap();
    assert!(!parsed.is_organization_pcr_genesis_candidate());
    assert!(parsed.validate().is_err());
}

#[test]
fn session_anchor_is_bound_to_the_forward_and_excluded_from_replication() {
    use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
    use arkret_models_kernel::authority_commit::{
        SelfAuthoritySubmitRequestBody, authority_forward_body_digest,
        authority_forward_retry_bytes,
    };
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let evidence = serde_json::to_value(producer_device_evidence()).unwrap();
    let mut original = forward(&submission_signed_with(DEVICE_FRAGMENT), Some(&evidence));
    let unanchored: PeerAuthoritySubmitRequestBody =
        serde_json::from_value(original.clone()).unwrap();
    let anchor = serde_json::json!("2026-12-01T09:00:00.000Z");
    original["session_anchor_at"] = anchor.clone();
    let anchored: PeerAuthoritySubmitRequestBody =
        serde_json::from_value(original.clone()).unwrap();
    anchored.validate().unwrap();
    assert_eq!(serde_json::to_value(&anchored).unwrap(), original);
    assert_ne!(
        authority_forward_body_digest(&unanchored).unwrap(),
        authority_forward_body_digest(&anchored).unwrap(),
    );
    assert_ne!(
        authority_forward_retry_bytes(&unanchored).unwrap(),
        authority_forward_retry_bytes(&anchored).unwrap(),
    );
    original["session_anchor_at"] = Value::Null;
    assert!(serde_json::from_value::<PeerAuthoritySubmitRequestBody>(original.clone()).is_err());
    let mut local = original["event_submission"].clone();
    local["session_anchor_at"] = anchor.clone();
    assert!(serde_json::from_value::<SelfAuthoritySubmitRequestBody>(local).is_err());
    let mut replica = json!({"submission_kind":"registered_atomic_unit",
        "unit":fixture["compensation_replica"]["replica"]});
    let parsed: PeerAuthoritySubmitRequestBody = serde_json::from_value(replica.clone()).unwrap();
    parsed.validate().unwrap();
    let key = serde_json::from_value(json!("0196419b-0000-7000-8000-000000000001")).unwrap();
    assert!(parsed.http_body().into_submission(Some(key)).is_err());
    replica["session_anchor_at"] = anchor;
    assert!(serde_json::from_value::<PeerAuthoritySubmitRequestBody>(replica).is_err());
}

#[test]
fn timeout_compensation_is_internal_only() {
    use arkret_models_collaboration::authority_commit::{
        PeerAuthoritySubmitHttpBody, PeerAuthoritySubmitResponseBody,
    };
    use arkret_models_kernel::authority_commit::{
        MembershipCompensationUnitSubmission, SelfAuthoritySubmitHttpBody,
        SelfAuthoritySubmitResponseBody,
    };
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let unit = &fixture["post_join_allocation"]["internal_compensation"];
    let internal: MembershipCompensationUnitSubmission =
        serde_json::from_value(unit.clone()).unwrap();
    internal.validate().unwrap();
    assert!(serde_json::from_value::<SelfAuthoritySubmitHttpBody>(unit.clone()).is_err());
    let ordinary = &unit["event_submission"];
    let local: SelfAuthoritySubmitHttpBody = serde_json::from_value(ordinary.clone()).unwrap();
    assert!(local.into_submission(None).is_err());
    let peer: PeerAuthoritySubmitHttpBody =
        serde_json::from_value(forward(ordinary, None)).unwrap();
    assert!(peer.into_submission(None).is_err());
    for attempt in [
        json!({"submission_kind":"authority_forward","atomic_submission":unit}),
        json!({"submission_kind":"authority_forward","atomic_submission":unit,
        "producer_device_evidence":producer_device_evidence()}),
    ] {
        assert!(serde_json::from_value::<PeerAuthoritySubmitHttpBody>(attempt).is_err());
    }
    let outcome = json!({"unit_kind":"membership_compensation","status":"committed",
        "commit":fixture["compensation_replica"]["replica"]["committed_event"]["source_commit"]});
    assert!(serde_json::from_value::<SelfAuthoritySubmitResponseBody>(outcome.clone()).is_err());
    assert!(
        serde_json::from_value::<PeerAuthoritySubmitResponseBody>(json!({
            "submission_kind":"authority_forward","response_body":outcome
        }))
        .is_err()
    );
}

#[test]
fn compensated_replication_requires_original_public_fact_and_hides_the_opening() {
    use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
    use arkret_models_kernel::authority_commit::MembershipCompensationFederationSubmission;
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let original = fixture["compensation_replica"]["replica"].clone();
    let replica: MembershipCompensationFederationSubmission =
        serde_json::from_value(original.clone()).unwrap();
    replica.validate().unwrap();
    assert_eq!(serde_json::to_value(&replica).unwrap(), original);
    let mut changed = original.clone();
    changed["membership_compensation_evidence"] = fixture["post_join_allocation"]["internal_compensation"]["membership_compensation_evidence"].clone();
    assert!(serde_json::from_value::<MembershipCompensationFederationSubmission>(changed).is_err());
    let mut changed = original.clone();
    changed["committed_event"]["producer_signer_fact"]["compensation_basis_digest"] =
        json!(format!("sha256:{}", "00".repeat(32)));
    assert!(
        serde_json::from_value::<MembershipCompensationFederationSubmission>(changed)
            .unwrap()
            .validate()
            .is_err()
    );
    let ordinary: PeerAuthoritySubmitRequestBody = serde_json::from_value(json!({
        "submission_kind": "committed_replication", "replications": [original["committed_event"]]
    }))
    .unwrap();
    assert!(ordinary.validate().is_err());
}

#[test]
fn historical_timeout_uses_the_bound_service_result_only() {
    use arkret_models_identity::{SignerKeyQueryResponseWire, SignerKeysQueryRequestBody};
    use arkret_models_kernel::authority_commit::MembershipCompensationSignerFact;
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let replica = &fixture["compensation_replica"];
    let original = &replica["replica"]["committed_event"];
    let full = arkret_wire::CommittedEventFullView {
        event: serde_json::from_value(original["event_submission"]["event"].clone()).unwrap(),
        commit: serde_json::from_value(original["source_commit"].clone()).unwrap(),
    };
    let pair = &replica["client_results"]["service"];
    let mut request: SignerKeysQueryRequestBody =
        serde_json::from_value(pair["request"].clone()).unwrap();
    let wire: SignerKeyQueryResponseWire =
        serde_json::from_value(pair["response"].clone()).unwrap();
    assert!(wire.clone().bind(&request).is_err());
    // Authentication supplies the reader independently of the signed Event.
    request.recipient_account_id = Some(AccountId::new(
        "ak:did_core:web:reader.example".parse().unwrap(),
        "ak:did_core:web:home.example".parse().unwrap(),
    ));
    assert_eq!(serde_json::to_value(&request).unwrap(), pair["request"]);
    let bound = wire.bind(&request).unwrap();
    let fact = MembershipCompensationSignerFact::from_historical_result(&bound, 0, &full).unwrap();
    assert_eq!(
        serde_json::to_value(fact).unwrap(),
        original["producer_signer_fact"]
    );
    let mut wrong = bound;
    wrong.stream_ref = arkret_wire::StreamRef::Realm {
        realm_id: arkret_wire::RealmId::from_event_id(&full.event.event_id),
    };
    assert!(MembershipCompensationSignerFact::from_historical_result(&wrong, 0, &full).is_err());
    let mut device = fixture["ordinary_account_history"]["response"].clone();
    device["resolutions"][0]["principal_kind"] = json!("compensation_account_device");
    device["resolutions"][0]["compensation_basis_digest"] =
        original["producer_signer_fact"]["compensation_basis_digest"].clone();
    assert!(serde_json::from_value::<SignerKeyQueryResponseWire>(device).is_err());
}

#[test]
fn private_compensation_opening_matches_governor_commitment() {
    use arkret_models_kernel::authority_commit::MembershipCompensationOpening;
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let joined = &fixture["post_join_allocation"];
    let case = &fixture["compensation_replica"];
    let mut opening: MembershipCompensationOpening = serde_json::from_value(json!({
        "nonce": case["private_nonce"],
        "join_commit_id": joined["accepted_join_ref"],
        "member_event": fixture["reserved_member_event"],
        "mls_join_admission_receipt": joined["claim"]["mls_join_admission_receipt"],
        "compensation_submission": joined["internal_compensation"],
    }))
    .unwrap();
    // Verify the signed originals as supplied, without repairing IDs or
    // recomputing receipt fields in the test.
    assert_eq!(
        opening.basis_digest().unwrap().as_str(),
        case["replica"]["committed_event"]["producer_signer_fact"]["compensation_basis_digest"]
            .as_str()
            .unwrap()
    );
    let mut wrong_digest = opening.clone();
    let unit = &mut wrong_digest.compensation_submission;
    unit.membership_compensation_evidence
        .mls_join_timeout_compensation
        .active_leaf_count = 1;
    assert!(wrong_digest.basis_digest().is_err());
    let mut changed_id = opening.clone();
    changed_id
        .compensation_submission
        .event_submission
        .event
        .event_id = opening.member_event.event_id.clone();
    assert!(changed_id.basis_digest().is_err());
    let mut changed_leave = opening.clone();
    changed_leave
        .compensation_submission
        .event_submission
        .event
        .payload = opening.member_event.payload.clone();
    assert!(changed_leave.basis_digest().is_err());
    let mut changed_executor = opening.clone();
    changed_executor
        .compensation_submission
        .event_submission
        .event
        .executed_by = None;
    assert!(changed_executor.basis_digest().is_err());
    opening
        .compensation_submission
        .membership_compensation_evidence
        .mls_join_timeout_compensation
        .checked_at = opening.mls_join_admission_receipt.receipt.issued_at;
    assert!(opening.basis_digest().is_err());
}

#[test]
fn direct_founding_resolution_dictionary_is_exact_and_in_first_use_order() {
    use arkret_models_kernel::authority_commit::validate_forward_resolution_order;
    let (_, row) = evidence_and_resolution();
    let one = std::slice::from_ref(&row);
    validate_forward_resolution_order([0, 0, 0, 0], one).unwrap();
    assert!(validate_forward_resolution_order([0, 0, 0, 0], &[]).is_err());
    assert!(validate_forward_resolution_order([0, 0, 1, 0], one).is_err());
    let duplicate = [row.clone(), row];
    assert!(validate_forward_resolution_order([0, 1, 0, 0], &duplicate).is_err());
    assert!(validate_forward_resolution_order([0, 0, 0, 0], &duplicate).is_err());
    assert!(validate_forward_resolution_order([1, 0, 0, 1], &duplicate).is_err());
}
