//! Authority Event ingress DTOs stay isomorphic to their canonical schema fragments.

use std::fs;
use std::path::PathBuf;

use arkret_models_collaboration::authority_commit::{
    CommittedEventSubmission, DirectConversationFoundingDependencyMissingProblem,
    PeerAuthorityForwardEventRequestBody, PeerAuthorityForwardMlsRequestBody,
    PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
    SelfAuthoritySubmitRequestBody,
};
use arkret_models_crypto::{
    DeviceAuthorizationWindow, DeviceStatus, ForwardDeviceProjectionAttestation,
    ForwardDeviceProjectionAttestationCore,
};
use arkret_models_identity::{
    AuthenticatedServiceResolution, DidBindingEvidenceKind, DidBindingEvidenceReceipt, DidDocument,
    ForwardAccountDeviceSignerEvidence, ResolutionMethodEvidenceBoundary,
    ResolutionMethodHistoryEvidence, normalized_did_document_digest,
};
use arkret_schema::ProtocolSchemaRegistry;
use arkret_schema_conformance::schema_registry_from_spec_artifacts;
use arkret_wire::{
    AccountId, ApprovalSignature, DeviceId, Did, DidCoreId, DidKey, DidUrl, ErrorCode,
    EventAdmissionSubmission, EventId, MlsCommitSubmission, NonEmptyString, ProtocolSignature,
    WireError,
};
use chrono::{TimeZone as _, Utc};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn artifacts_dir() -> PathBuf {
    arkret_schema_conformance::default_spec_artifacts_dir()
        .expect("the arkret-spec artifacts checkout must be reachable")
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
        json!({"branch": "authority_forward", "event_submission": submission}),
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
        "details": {"missing_dependencies": [
            {"kind": "committed_event", "event_id": "ak:event:ASo6zC5lXw3GKOieKXlXJYfKoQKng4sYXtvdUAaE9WRB"}
        ]}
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
        "branch": "registered_atomic_unit",
        "outcome": {
            "unit_kind": "direct_conversation_founding",
            "status": "rejected",
            "reason_code": "dependency_missing",
            "details": {"missing_dependencies": [
                {"kind": "service_verification_method", "verification_method": "did:web:station.example#authority"}
            ]}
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
        "branch": "committed_replication",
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

    let unknown = json!({"branch": "future_branch", "event_submission": {}});
    assert!(serde_json::from_value::<PeerAuthoritySubmitRequestBody>(unknown).is_err());
}

const PEER_SCHEMA: &str = "authority-commit-operations.schema.json";

fn source_commit_for(submission: &Value) -> Value {
    let event = &submission["event"];
    json!({
        "commit_id": "ak:realm_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
        "realm_id": event["realm_id"],
        "stream_ref": event["scope_ref"],
        "stream_position": 0,
        "previous_commit_ref": null,
        "event_ref": event["event_id"],
        "governance_generation": "0",
        "authority_ref": event["event_id"],
        "committed_at": "2026-09-20T00:00:00.000Z",
        "signature": {
            "context": "ak.realm_commit_signature.v1",
            "signature_algorithm": "Ed25519",
            "verification_method": "did:web:station.example#authority",
            "signed_digest": format!("sha256:{}", "4".repeat(64)),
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
        "branch": "committed_replication",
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
        .find(|case| case["name"] == "mls_commit_item_with_welcomes_valid")
        .unwrap()["instance"]
        .clone();
    let parsed: CommittedEventSubmission = serde_json::from_value(item.clone()).unwrap();
    parsed.validate().unwrap();
    validate_fragment(PEER_SCHEMA, "#/$defs/committed_event_submission", &item);

    let mut missing = item;
    missing.as_object_mut().unwrap().remove("genesis_event_ref");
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
    non_commit["genesis_event_ref"] =
        json!("ak:event:ASo6zC5lXw3GKOieKXlXJYfKoQKng4sYXtvdUAaE9WRB");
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
        "branch": "committed_replication",
        "replications": (0..count).map(|_| replication_item()).collect::<Vec<_>>()
    })
}

/// A retired or malformed shape must be refused by the canonical schema and by
/// the SDK DTO independently; neither side may be the only guard.
fn assert_rejected_by_schema_and_dto<T: DeserializeOwned>(fragment: &str, value: &Value) {
    assert!(
        schema_rejects(PEER_SCHEMA, fragment, value),
        "schema {fragment} accepted retired shape: {value}"
    );
    assert!(
        serde_json::from_value::<T>(value.clone()).is_err(),
        "SDK DTO accepted retired shape for {fragment}: {value}"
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
    wrong_event_ref["replications"][0]["source_commit"]["event_ref"] =
        json!("ak:event:AdP2S6y0Ms7yp9-GNvXZ3sVfvTEo8mtnV3G_RfApIOn0");
    serde_json::from_value::<PeerAuthoritySubmitRequestBody>(wrong_event_ref)
        .unwrap()
        .validate()
        .unwrap_err();

    let fragment = "#/$defs/peer_submit_request_body";
    // Retired 09-20 request shape: processing mode + submissions[] of
    // {committed_event:{event_submission,source_commit}, recipient_witnesses}.
    let item = replication_item();
    let retired = json!({
        "branch": "committed_replication",
        "processing": "per_item",
        "submissions": [{
            "committed_event": item,
            "recipient_witnesses": [{
                "realm_id": item["source_commit"]["realm_id"],
                "member_id": "ak:actor:ASo6zC5lXw3GKOieKXlXJYfKoQKng4sYXtvdUAaE9WRB",
                "membership_event_ref": item["source_commit"]["event_ref"],
                "recipient_service_id": "ak:did_core:web:peer.example"
            }]
        }]
    });
    assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitRequestBody>(fragment, &retired);

    let mut stray_processing = request.clone();
    stray_processing["processing"] = json!("per_item");
    assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitRequestBody>(
        fragment,
        &stray_processing,
    );

    let mut stray_witness = request.clone();
    stray_witness["replications"][0]["recipient_witnesses"] = json!([]);
    assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitRequestBody>(fragment, &stray_witness);

    let wrapped = json!({
        "branch": "committed_replication",
        "replications": [{"committed_event": replication_item()}]
    });
    assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitRequestBody>(fragment, &wrapped);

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
fn committed_replication_outcomes_are_same_order_rows_without_echo() {
    let outcome = json!({
        "branch": "committed_replication",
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
    let committed_ref = json!({
        "event_id": "ak:event:ASo6zC5lXw3GKOieKXlXJYfKoQKng4sYXtvdUAaE9WRB",
        "commit_id": "ak:realm_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4"
    });
    let retired = json!({
        "branch": "committed_replication",
        "results": [{"status": "stored", "index": 0, "committed_ref": committed_ref}]
    });
    assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitResponseBody>(fragment, &retired);
    for row in [
        json!({"status": "stored", "index": 0}),
        json!({"status": "duplicate", "committed_ref": committed_ref}),
        json!({"status": "rejected", "reason_code": "dependency_missing", "index": 0}),
        json!({"status": "rejected"}),
        json!({"status": "stored", "reason_code": "dependency_missing"}),
        json!({"status": "accepted"}),
    ] {
        let value = json!({"branch": "committed_replication", "replication_outcomes": [row]});
        assert_rejected_by_schema_and_dto::<PeerAuthoritySubmitResponseBody>(fragment, &value);
    }
    let empty = json!({"branch": "committed_replication", "replication_outcomes": []});
    assert!(schema_rejects(PEER_SCHEMA, fragment, &empty));
    serde_json::from_value::<PeerAuthoritySubmitResponseBody>(empty)
        .unwrap()
        .validate()
        .unwrap_err();
}

const DEVICE_FRAGMENT: &str = "ak:device:0196419b-0000-7000-8000-000000000001";

fn producer_device_evidence() -> ForwardAccountDeviceSignerEvidence {
    let did = Did::new("did:web:station.example").unwrap();
    let document: DidDocument = serde_json::from_value(json!({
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
    let at = Utc.with_ymd_and_hms(2026, 9, 24, 0, 0, 0).unwrap();
    ForwardAccountDeviceSignerEvidence {
        device_projection_attestation: ForwardDeviceProjectionAttestation {
            attestation: ForwardDeviceProjectionAttestationCore {
                account_id: AccountId::new(
                    DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
                    arkret_wire::project_did_to_core_id(&did).unwrap(),
                ),
                device_id: DeviceId::new(DEVICE_FRAGMENT).unwrap(),
                device_signing_key_did: DidKey::new(
                    "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuVkhY7g94pVQyG98x",
                )
                .unwrap(),
                hpke_key: NonEmptyString::new("hpke-1").unwrap(),
                device_authorize_event_id: EventId::new(
                    "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e",
                )
                .unwrap(),
                event_authorization: arkret_models_crypto::AccountDeviceEventAuthorization {
                    event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [41; 32]),
                    verification_method: DidUrl::new(format!(
                        "did:webvh:z6mkfixture:alice.example#{DEVICE_FRAGMENT}"
                    ))
                    .unwrap(),
                    destination_service_id: DidCoreId::new("ak:did_core:web:governor.example")
                        .unwrap(),
                    forward_body_digest: arkret_wire::Hash::new(
                        arkret_canonical::canonical_sha256(&json!({"fixture":true})).unwrap(),
                    )
                    .unwrap(),
                    authorization_ref: arkret_wire::CommittedEventRef {
                        event_id: EventId::new(
                            "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e",
                        )
                        .unwrap(),
                        commit_id: arkret_wire::RealmCommitId::from_digest([42; 32]),
                        stream_ref: arkret_wire::CommitStreamRef::Realm {
                            realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                                arkret_canonical::DigestSuite::Sha256,
                                [43; 32],
                            )),
                        },
                        stream_position: 2,
                    },
                    revision: arkret_wire::CurrentRevision {
                        commit_id: arkret_wire::RealmCommitId::from_digest([44; 32]),
                        stream_position: 3,
                    },
                    governance_generation: 0,
                    accepted_at: at,
                },
                authorized_generation_ref: 1,
                device_status: DeviceStatus::Active,
                authorization_window: DeviceAuthorizationWindow {
                    not_before: at,
                    expires_at: None,
                },
                attested_at: at,
                expires_at: at + chrono::Duration::minutes(5),
            },
            proof: ProtocolSignature {
                verification_method: DidUrl::new("did:web:station.example#signing-1").unwrap(),
                created_at: at,
                jws: "eyJhbGciOiJFZDI1NTE5In0..AA".to_owned(),
            },
        },
        service_resolution: AuthenticatedServiceResolution {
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
            normalized_did_document: document,
        },
    }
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
    let mut value = json!({"branch": "authority_forward", "event_submission": submission});
    if let Some(evidence) = evidence {
        value["producer_device_evidence"] = evidence.clone();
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
    assert_eq!(serde_json::to_value(&parsed).unwrap(), carried);
    assert_member_order(
        &serde_json::to_string(&parsed).unwrap(),
        &["branch", "event_submission", "producer_device_evidence"],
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
        PeerAuthorityForwardEventRequestBody::new(submission.clone(), None, None, None)
            .unwrap_err()
            .error_code(),
        Some(ErrorCode::SchemaViolation)
    );
    PeerAuthorityForwardEventRequestBody::new(
        submission,
        None,
        None,
        Some(producer_device_evidence()),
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
    use arkret_models_collaboration::authority_commit::mls_approval_comparison_digest;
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
        .find(|case| case["name"] == approval["source_replication_case"])
        .unwrap()["instance"];
    let mut body = json!({"commit_event":replica["event_submission"]["event"],
        "welcomes":replica["welcomes"], "idempotency_key":approval["short_key"]});
    for digest in ["short_unit_digest", "accepted_unit_digest"] {
        let unit: MlsCommitSubmission = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(
            arkret_canonical::canonical_sha256(&unit).unwrap(),
            approval[digest]
        );
        assert_eq!(
            mls_approval_comparison_digest(&unit).unwrap(),
            approval["retry_comparison_digest"]
        );
        body["idempotency_key"] = approval["supplement_key"].clone();
        body["approval_signatures"] = json!([approval["approval_signature"]]);
    }
}

#[test]
fn mls_forward_presence_follows_the_commit_event_producer() {
    let evidence = producer_device_evidence();
    let material = arkret_models_collaboration::authority_commit::MlsGroupStateMaterial::from_bytes(
        &[0, 1],
        &[2, 3],
    );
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
    )
    .unwrap_err();
    assert_eq!(error.error_code(), Some(ErrorCode::SchemaViolation));
    let request = PeerAuthorityForwardMlsRequestBody::new(
        human.for_origin_forward(None),
        material.clone(),
        None,
        Some(evidence.clone()),
    )
    .unwrap();
    PeerAuthoritySubmitRequestBody::AuthorityForwardMls(request.clone())
        .validate()
        .unwrap();
    assert_member_order(
        &serde_json::to_string(&request).unwrap(),
        &[
            "branch",
            "mls_submission",
            "mls_group_state_material",
            "producer_device_evidence",
        ],
    );

    let original =
        arkret_models_collaboration::authority_commit::authority_forward_retry_bytes(&request)
            .unwrap();
    let mut probe = request.clone();
    probe.producer_device_evidence = None;
    let bytes = |body: &PeerAuthorityForwardMlsRequestBody| {
        arkret_models_collaboration::authority_commit::authority_forward_retry_bytes(body).unwrap()
    };
    assert_eq!(bytes(&probe), original);
    probe.mls_group_state_material =
        arkret_models_collaboration::authority_commit::MlsGroupStateMaterial::from_bytes(
            &[0, 1],
            &[2, 4],
        );
    assert_ne!(bytes(&probe), original);

    let account_key = submission_for(approved_event_submission());
    assert_eq!(
        PeerAuthorityForwardMlsRequestBody::new(
            account_key.clone().for_origin_forward(None),
            material.clone(),
            None,
            None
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
            Some(evidence)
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
        "branch": "registered_atomic_unit",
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
    use arkret_models_collaboration::authority_commit::MlsGroupStateMaterial;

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
    use arkret_models_collaboration::authority_commit::{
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

fn audit_fixture() -> Value {
    serde_json::from_str(
        &fs::read_to_string(
            artifacts_dir().join("fixtures/registered-atomic-unit-and-watch-audit-fixture.json"),
        )
        .unwrap(),
    )
    .unwrap()
}

#[test]
fn registered_audit_carriers_roundtrip_the_actual_spec_schema() {
    use arkret_models_collaboration::authority_commit::{
        AuditPairedEventUnitSubmission, PeerAuthorityForwardAtomicRequestBody,
    };
    use arkret_models_collaboration::strand_watch_operations::{
        WatchAuditReadRequestBody, WatchAuditReadResponseBody,
    };
    for case in audit_fixture()["schema_validation_cases"]
        .as_array()
        .unwrap()
    {
        if case["expect_valid"] != true {
            continue;
        }
        let value = case["instance"].clone();
        let reference = case["schema_ref"].as_str().unwrap();
        let (file, fragment) = reference
            .strip_prefix("schemas/")
            .unwrap()
            .split_once('#')
            .unwrap();
        let fragment = format!("#{fragment}");
        match reference {
            refid if refid.ends_with("/audit_paired_event_unit_submission") => {
                assert_schema_and_serde::<AuditPairedEventUnitSubmission>(file, &fragment, value)
            }
            refid if refid.ends_with("/peer_submit_request_body") => {
                assert_schema_and_serde::<PeerAuthorityForwardAtomicRequestBody>(
                    file, &fragment, value,
                )
            }
            refid if refid.ends_with("/watch_audit_read_request_body") => {
                assert_schema_and_serde::<WatchAuditReadRequestBody>(file, &fragment, value)
            }
            refid if refid.ends_with("/watch_audit_read_response_body") => {
                assert_schema_and_serde::<WatchAuditReadResponseBody>(file, &fragment, value)
            }
            _ => panic!("unhandled positive audit schema vector {reference}"),
        }
    }
}

#[test]
fn audit_pair_validates_direction_target_and_producer_for_real_event_digests() {
    use arkret_models_collaboration::authority_commit::{
        AuditPairedEventUnitSubmission, is_audit_paired_event_slot,
    };
    for name in ["closed_watch_pair"] {
        let fixture = audit_fixture();
        let case = fixture["schema_validation_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap();
        let pair: AuditPairedEventUnitSubmission =
            serde_json::from_value(case["instance"].clone()).unwrap();
        pair.validate().unwrap();
        assert!(is_audit_paired_event_slot(&pair.events[0].event).unwrap());
        assert!(is_audit_paired_event_slot(&pair.events[1].event).unwrap());
        let mut reversed = pair.clone();
        reversed.events.swap(0, 1);
        assert!(reversed.validate().is_err());
        let mut mutated = pair.clone();
        mutated.events[1].event.semantic_refs.clear();
        assert!(mutated.validate().is_err());
        let mut wrong_writer = pair.clone();
        wrong_writer.events[1].event.actor_id = pair.events[0].event.actual_signer().clone();
        wrong_writer.events[1].event.payload.insert(
            "target_ref".to_owned(),
            json!(pair.events[0].event.realm_id),
        );
        assert!(wrong_writer.validate().is_err());
    }
}

#[test]
fn audited_read_derives_selector_only_from_the_signed_intent() {
    use arkret_models_collaboration::strand_watch_operations::{
        PeerWatchAuditReadRequestBody, WatchAuditReadRequestBody,
    };
    let fixture = audit_fixture();
    let case = fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "closed_audited_read")
        .unwrap();
    let request: WatchAuditReadRequestBody =
        serde_json::from_value(case["instance"].clone()).unwrap();
    request.validate().unwrap();
    let selector = request.selector().unwrap();
    assert_eq!(selector.realm_id, request.audit_submission.event.realm_id);
    assert_ne!(
        selector.watcher_actor_id,
        request.audit_submission.event.actor_id
    );
    let peer = PeerWatchAuditReadRequestBody {
        audit_submission: request.audit_submission.clone(),
        producer_device_evidence: None,
        producer_agent_evidence: None,
    };
    assert!(peer.validate_carrier_shape().is_err());
    let mut unsigned = case["instance"].clone();
    unsigned["watcher_actor_id"] = json!(request.audit_submission.event.actor_id);
    assert!(serde_json::from_value::<WatchAuditReadRequestBody>(unsigned).is_err());
}

#[test]
fn atomic_forward_slot_bindings_share_one_origin_cut_and_whole_body_digest() {
    use arkret_models_collaboration::authority_commit::{
        PeerAuthorityForwardAtomicRequestBody, authority_forward_body_digest,
    };
    let fixture = audit_fixture();
    let case = fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| {
            case["schema_ref"]
                .as_str()
                .is_some_and(|reference| reference.ends_with("/peer_submit_request_body"))
                && case["expect_valid"] == true
        })
        .unwrap();
    let mut request: PeerAuthorityForwardAtomicRequestBody =
        serde_json::from_value(case["instance"].clone()).unwrap();
    let digest = authority_forward_body_digest(&request).unwrap();
    for (slot, evidence) in request
        .atomic_submission
        .events
        .iter()
        .zip(&mut request.atomic_producer_evidence)
    {
        let mut source = producer_device_evidence();
        let producer = slot.event.account_device_producer().unwrap().unwrap();
        let core = &mut source.device_projection_attestation.attestation;
        core.account_id = producer.account_id;
        core.device_id = producer.device_id;
        core.event_authorization.event_id = slot.event.event_id.clone();
        core.event_authorization.verification_method = slot
            .event
            .producer_proof
            .as_ref()
            .unwrap()
            .verification_method
            .clone();
        core.event_authorization.forward_body_digest = digest.clone();
        *evidence =
            arkret_models_collaboration::authority_commit::AtomicSlotProducerEvidence::Device {
                producer_device_evidence: source,
            };
    }
    request.validate().unwrap();
    let mut wrong_event = request.clone();
    if let arkret_models_collaboration::authority_commit::AtomicSlotProducerEvidence::Device {
        producer_device_evidence,
    } = &mut wrong_event.atomic_producer_evidence[1]
    {
        producer_device_evidence
            .device_projection_attestation
            .attestation
            .event_authorization
            .event_id = request.atomic_submission.events[0].event.event_id.clone();
    }
    assert!(wrong_event.validate().is_err());
    let mut mixed_cut = request;
    if let arkret_models_collaboration::authority_commit::AtomicSlotProducerEvidence::Device {
        producer_device_evidence,
    } = &mut mixed_cut.atomic_producer_evidence[1]
    {
        producer_device_evidence
            .device_projection_attestation
            .attestation
            .event_authorization
            .governance_generation += 1;
    }
    assert!(mixed_cut.validate().is_err());
}

/// Shape fixture only; these placeholders never establish accepted source authority.
#[test]
fn retired_managed_forward_source_is_rejected() {
    let mut forbidden = replication_request(1);
    forbidden["producer_managed_provenance"] = json!({});
    assert!(schema_rejects(
        "authority-commit-operations.schema.json",
        "#/$defs/peer_submit_request_body",
        &forbidden
    ));
    assert!(serde_json::from_value::<PeerAuthoritySubmitRequestBody>(forbidden).is_err());
}

#[test]
fn backup_sources_reject_present_null_on_forward_carriers() {
    let mut single =
        json!({"branch":"authority_forward", "event_submission":approved_event_submission()});
    assert!(serde_json::from_value::<PeerAuthorityForwardEventRequestBody>(single.clone()).is_ok());
    single["content_backup_sources"] = Value::Null;
    assert!(schema_rejects(
        PEER_SCHEMA,
        "#/$defs/peer_submit_request_body",
        &single
    ));
    assert!(serde_json::from_value::<PeerAuthorityForwardEventRequestBody>(single).is_err());

    use arkret_models_collaboration::authority_commit::PeerAuthorityForwardAtomicRequestBody;
    let fixture = audit_fixture();
    let case = fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| {
            case["schema_ref"]
                .as_str()
                .is_some_and(|r| r.ends_with("/peer_submit_request_body"))
                && case["expect_valid"] == true
        })
        .unwrap();
    let mut pair = case["instance"].clone();
    assert!(serde_json::from_value::<PeerAuthorityForwardAtomicRequestBody>(pair.clone()).is_ok());
    pair["content_backup_sources"] = Value::Null;
    assert!(schema_rejects(
        PEER_SCHEMA,
        "#/$defs/peer_submit_request_body",
        &pair
    ));
    assert!(serde_json::from_value::<PeerAuthorityForwardAtomicRequestBody>(pair).is_err());
}

/// Byte binding only: native Agent delegation, Service history and the RFC path
/// remain independently mandatory. Both signatures here are real Ed25519.
#[test]
fn recovery_origin_binds_actual_controller_and_independent_event_leaf_keys() {
    use arkret_models_collaboration::authority_commit::{
        AccountDeviceHistoricalSignerFact, HistoricalProducerSignerFact,
    };
    use arkret_models_collaboration::content_history::ContentRecoverySource;
    use arkret_models_crypto::{ContentRecoveryBinding, ContentRecoverySourceAttestation};
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    use ed25519_dalek::Signer as _;

    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let pending: arkret_models_crypto::ContentRecoveryPreparation =
        serde_json::from_value(fixture["recovery_preparation_encoding"]["pending"].clone())
            .unwrap();
    let origin = producer_device_evidence().service_resolution;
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
    let at: chrono::DateTime<Utc> = "2026-11-08T00:00:02.000Z".parse().unwrap();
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
        json!({"base_group_state_ref":base,"previous_epoch":"1","commit_base64url":arkret_canonical::base64url_encode(wire),"recovery_binding":binding}), at,
    ).unwrap();
    event.executed_by = Some(controller.clone());
    event.authorization_ref = Some(pending.pcr_cut.event_id.clone().into());
    let arkret_wire::MlsWelcomeRecipientEndpoint::Device { device_id } = &replacement.endpoint
    else {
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
    let mut unsigned = json!({"event_ref":event.event_id,"replacement":replacement,"effective_scope":scope,"base_group_state_ref":base,"previous_epoch":"1","inventory_digest":inventory_digest,"verification_method":method,"attested_at":"2026-11-08T00:00:01.000Z","expires_at":"2026-11-08T00:05:01.000Z"});
    let mut bytes = b"ak.mls.recovery_source.v1\n".to_vec();
    bytes.extend(arkret_canonical::canonical_json_bytes(&unsigned).unwrap());
    let signature = ed25519_dalek::SigningKey::from_bytes(&[93; 32]).sign(&bytes);
    unsigned["signature"] = json!({"kid":"did:web:station.example#signing-1","signature_algorithm":"Ed25519","signature":arkret_canonical::base64url_encode(signature.to_bytes())});
    let source = ContentRecoverySource {
        attestation: serde_json::from_value::<ContentRecoverySourceAttestation>(unsigned).unwrap(),
        origin_resolution: origin,
    };
    assert_eq!(source.signing_payload_bytes().unwrap(), bytes);
    source.validate_submission_binding(&event).unwrap();
    let mut authorization = pending.pcr_cut;
    authorization.event_id = replacement.authorization_event_ref.clone();
    let fact = AccountDeviceHistoricalSignerFact {
        event_id: event.event_id.clone(),
        actor: controller,
        device_id: match replacement.endpoint {
            arkret_wire::MlsWelcomeRecipientEndpoint::Device { device_id } => device_id,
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
            revision: arkret_wire::CurrentRevision {
                commit_id: authorization.commit_id.clone(),
                stream_position: authorization.stream_position,
            },
            authorization_ref: authorization,
            governance_generation: 0,
        },
        accepted_at: at - chrono::Duration::hours(1),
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
    let fact: arkret_models_collaboration::authority_commit::ServiceHistoricalSignerFact =
        serde_json::from_value(source["producer_signer_fact"].clone()).unwrap();
    assert!(matches!(
        fact.key.effective_scope,
        arkret_wire::ScopeRef::Realm { .. }
    ));
    assert_eq!(
        full.event.scope_ref,
        arkret_wire::ScopeRef::realm(full.event.realm_id.clone())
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
            .find(|case| case["name"] == name)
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
fn remote_membership_compensation_uses_the_original_conditional_delegation() {
    use arkret_models_collaboration::authority_commit::{
        PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
        SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
    };
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let original = &fixture["post_join_allocation"]["compensation_forward"];
    let body: PeerAuthoritySubmitRequestBody = serde_json::from_value(original.clone()).unwrap();
    let self_request: SelfAuthoritySubmitRequestBody =
        serde_json::from_value(original["atomic_submission"].clone()).unwrap();
    body.validate().unwrap();
    assert_eq!(serde_json::to_value(&body).unwrap(), *original);
    for status in ["committed", "duplicate"] {
        let mut reply = serde_json::json!({
            "branch": "authority_forward",
            "response_body": {
                "unit_kind": "membership_compensation",
                "status": status,
                "commit": fixture["compensation_replica"]["replica"]["committed_event"]["source_commit"],
            }
        });
        let response: PeerAuthoritySubmitResponseBody =
            serde_json::from_value(reply.clone()).unwrap();
        response.validate_for_request(&body).unwrap();
        assert_eq!(serde_json::to_value(response).unwrap(), reply);
        let local: SelfAuthoritySubmitResponseBody =
            serde_json::from_value(reply["response_body"].clone()).unwrap();
        local.validate_for_request(&self_request).unwrap();
        reply["response_body"]["unit_kind"] = serde_json::json!("unknown_unit");
        assert!(serde_json::from_value::<PeerAuthoritySubmitResponseBody>(reply).is_err());
    }
    let mut changed = original.clone();
    changed["atomic_submission"]["event_submission"]["event"]["executed_by"] =
        fixture["reserved_member_event"]["actor_id"].clone();
    let other: PeerAuthoritySubmitRequestBody = serde_json::from_value(changed).unwrap();
    assert!(other.validate().is_err());
}

#[test]
fn compensated_replication_requires_original_public_fact_and_hides_the_opening() {
    use arkret_models_collaboration::authority_commit::{
        MembershipCompensationFederationSubmission, PeerAuthoritySubmitRequestBody,
    };
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let original = fixture["compensation_replica"]["replica"].clone();
    let replica: MembershipCompensationFederationSubmission =
        serde_json::from_value(original.clone()).unwrap();
    replica.validate().unwrap();
    assert_eq!(serde_json::to_value(&replica).unwrap(), original);
    let mut changed = original.clone();
    changed["membership_compensation_evidence"] = fixture["post_join_allocation"]["compensation_forward"]["atomic_submission"]["membership_compensation_evidence"].clone();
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
        "branch": "committed_replication", "replications": [original["committed_event"]]
    }))
    .unwrap();
    assert!(ordinary.validate().is_err());
}

#[test]
fn private_compensation_opening_matches_governor_commitment() {
    use arkret_models_collaboration::authority_commit::MembershipCompensationOpening;
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let joined = &fixture["post_join_allocation"];
    let case = &fixture["compensation_replica"];
    let mut opening: MembershipCompensationOpening = serde_json::from_value(json!({
        "nonce": case["private_nonce"],
        "join_commit_ref": joined["accepted_join_ref"],
        "member_event": fixture["reserved_member_event"],
        "mls_join_admission_receipt": joined["claim"]["mls_join_admission_receipt"],
        "compensation_submission": joined["compensation_forward"]["atomic_submission"],
    }))
    .unwrap();
    assert_eq!(
        opening.basis_digest().unwrap().as_str(),
        case["replica"]["committed_event"]["producer_signer_fact"]["compensation_basis_digest"]
            .as_str()
            .unwrap()
    );
    opening
        .compensation_submission
        .membership_compensation_evidence
        .terminal_certificate
        .certified_at = opening.mls_join_admission_receipt.issued_at;
    assert!(opening.basis_digest().is_err());
}
