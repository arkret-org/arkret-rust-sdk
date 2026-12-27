use arkret_wire::{
    AcceptedDeviceIssuePossessionPurpose, AcceptedDevicePossessionProofContext, Base64UrlString,
};
use serde_json::json;

use super::*;

const DEVICE: &str = "ak:device:01964137-0000-7000-8000-000000000001";
const PRINCIPAL: &str = "ak:did_core:web:alice.example";
const AUDIENCE: &str = "ak:did_core:web:station.example";
const REQUEST: &str = "ak:request:01970000-0000-7000-8000-000000000021";
const AUTHORIZATION: &str = "ak:event:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g";
const VERIFICATION_METHOD: &str = "did:web:alice.example#runtime-1";

#[test]
fn evaluation_sample_must_be_canonical_when_present() {
    let mut value = json!({
        "active": false, "status": "revoked",
        "proof_required": false, "one_time_use_consumed": false
    });
    let response: SessionGrantValidationResponseBody =
        serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(response).unwrap(), value);
    for invalid in [json!(null), json!("2026-01-01T00:00:00Z")] {
        value["evaluated_at"] = invalid;
        assert!(
            serde_json::from_value::<SessionGrantValidationResponseBody>(value.clone()).is_err()
        );
    }
}

fn unsigned_agent_request() -> AgentSessionGrantSigningInput {
    AgentSessionGrantSigningInput::new(
        arkret_wire::AccountId::new(
            DidCoreId::new(PRINCIPAL).unwrap(),
            DidCoreId::new(AUDIENCE).unwrap(),
        ),
        vec!["ak.self.committed_event.read.scan.v1".to_owned()],
        EventId::new(AUTHORIZATION).unwrap(),
        RequestedAgentSessionGrantScope {
            realm_ids: Vec::new(),
            strand_ids: Vec::new(),
            track_names: Vec::new(),
        },
        AgentSessionGrantTarget {
            holder_jkt: "A".repeat(43),
            issuer_id: DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            canonical_target_uri: "https://station.example/session-grants".to_owned(),
        },
        AgentSessionGrantProofInput {
            challenge: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            audience_id: DidCoreId::new(AUDIENCE).unwrap(),
            issued_at: "2026-08-15T00:00:00Z".parse().unwrap(),
            expires_at: "2026-08-15T00:04:00Z".parse().unwrap(),
            verification_method: DidUrl::new(VERIFICATION_METHOD).unwrap(),
        },
    )
    .unwrap()
}

fn signed_agent_request() -> AgentSessionGrantRequestBody {
    let unsigned = unsigned_agent_request();
    match unsigned
        .attach_signature(NonEmptyString::new("A".repeat(86)).unwrap())
        .unwrap()
    {
        SessionGrantRequestBody::Agent(request) => request,
        other => panic!("attach_signature must produce the Agent branch, got {other:?}"),
    }
}

/// The signed body and the pre-signature builder must agree byte for byte:
/// The Spec pins `agent_key_authorization_ref` to the `ak:event:` form, and
/// `SessionGrantHolderBinding::AgentRuntime` names that same accepted
/// `ak.agent.key.authorize` Event. Typing it here is what lets an issuer
/// carry the ref across without reparsing a free-form string, and a value
/// outside that form is not representable at all.
#[test]
fn the_agent_key_authorization_ref_is_an_event_id() {
    let request = unsigned_agent_request()
        .attach_signature(NonEmptyString::new("c2ln".to_owned()).unwrap())
        .unwrap();
    let SessionGrantRequestBody::Agent(request) = request else {
        panic!("the Agent branch is the one that was built");
    };
    request.validate().unwrap();

    let mut encoded = serde_json::to_value(&request).unwrap();
    assert_eq!(
        encoded["agent_key_authorization_event_id"],
        json!(AUTHORIZATION)
    );
    encoded.as_object_mut().unwrap().insert(
        "agent_key_authorization_event_id".to_owned(),
        json!("not-an-id"),
    );
    assert!(serde_json::from_value::<AgentSessionGrantRequestBody>(encoded).is_err());
}

#[test]
fn agent_request_rejects_another_station_or_signer_even_after_rehashing() {
    let mut request = signed_agent_request();
    request.agent_account_id.station_id = "ak:did_core:web:elsewhere.example".parse().unwrap();
    request.proof.request_canonical_digest = request.canonical_request_digest().unwrap();
    assert!(request.validate().is_err());

    let mut request = signed_agent_request();
    request.proof.verification_method = DidUrl::new("did:web:elsewhere.example#runtime-1").unwrap();
    request.proof.request_canonical_digest = request.canonical_request_digest().unwrap();
    assert!(request.validate().is_err());
}

#[test]
fn agent_approval_references_are_canonical_and_bound_to_the_signed_intent() {
    let first = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]);
    let second = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [2; 32]);
    let original = unsigned_agent_request().canonical_request_digest().unwrap();
    let unsigned = unsigned_agent_request()
        .with_approval_evidence_refs(vec![first.clone()])
        .unwrap();
    assert_ne!(unsigned.canonical_request_digest().unwrap(), original);
    let SessionGrantRequestBody::Agent(mut signed) = unsigned
        .attach_signature(NonEmptyString::new("A".repeat(86)).unwrap())
        .unwrap()
    else {
        unreachable!()
    };
    signed.validate().unwrap();
    signed.approval_evidence_refs = Some(vec![second.clone()]);
    assert!(signed.validate().is_err());
    assert!(
        unsigned_agent_request()
            .with_approval_evidence_refs(Vec::new())
            .is_err()
    );
    assert!(
        unsigned_agent_request()
            .with_approval_evidence_refs(vec![first.clone(), first.clone()])
            .is_err()
    );
    assert!(
        unsigned_agent_request()
            .with_approval_evidence_refs(vec![second, first])
            .is_err()
    );
    let mut value = serde_json::to_value(signed_agent_request()).unwrap();
    value["approval_evidence_event_ids"] = Value::Null;
    assert!(serde_json::from_value::<AgentSessionGrantRequestBody>(value).is_err());
}

#[test]
fn agent_session_request_rejects_device_id() {
    let mut encoded = serde_json::to_value(signed_agent_request()).unwrap();
    assert!(encoded.get("device_id").is_none());
    encoded["device_id"] = json!(DEVICE);
    assert!(serde_json::from_value::<AgentSessionGrantRequestBody>(encoded).is_err());
}

/// the verifier recomputes this digest from the request it received.
#[test]
fn agent_request_digest_matches_the_pre_signature_transcript() {
    let unsigned = unsigned_agent_request();
    let expected = unsigned.canonical_request_digest().unwrap();
    let signed = signed_agent_request();
    assert_eq!(signed.proof.request_canonical_digest, expected);
    assert_eq!(signed.canonical_request_digest().unwrap(), expected);
    signed.validate().unwrap();
}

#[test]
fn agent_request_rejects_a_proof_bound_to_another_request() {
    let mut request = signed_agent_request();
    request.requested_scope = vec!["ak.self.events.command.submit.v1".to_owned()];
    assert!(request.validate().is_err());
}

/// `proof_kind` and `signature` are the two members the transcript treats
/// asymmetrically: the kind is covered, the signature is not.
#[test]
fn agent_proof_signing_bytes_cover_every_member_but_the_signature() {
    let proof = signed_agent_request().proof;
    let bytes = proof.canonical_signing_bytes().unwrap();
    let transcript = String::from_utf8(bytes.clone()).unwrap();
    assert!(transcript.contains("\"proof_kind\":\"agent_key_proof\""));
    assert!(!transcript.contains("\"signature\""));
    let mut other = proof;
    other.signature = "Q".repeat(86);
    assert_eq!(other.canonical_signing_bytes().unwrap(), bytes);
}

#[test]
fn agent_proof_window_is_bounded_at_both_ends() {
    let proof = signed_agent_request().proof;
    proof
        .validate_at("2026-08-15T00:02:00Z".parse().unwrap())
        .unwrap();
    assert!(
        proof
            .validate_at("2026-08-15T00:04:00Z".parse().unwrap())
            .is_err()
    );
    assert!(
        proof
            .validate_at("2026-08-14T23:59:00Z".parse().unwrap())
            .is_err()
    );
    proof
        .validate_at("2026-08-14T23:59:45Z".parse().unwrap())
        .unwrap();
}

fn recovery_value() -> Value {
    json!({
        "credential_class": "recovery_session",
        "request_id": REQUEST,
        "principal_id": PRINCIPAL,
        "device_id": DEVICE,
        "audience_id": AUDIENCE
    })
}

fn human_issue_value() -> Value {
    let mut value = recovery_value();
    let object = value.as_object_mut().unwrap();
    object.remove("credential_class");
    object.insert(
        "accepted_device_possession_proof".to_owned(),
        json!({ "unused": true }),
    );
    value
}

/// The untagged union must not let the recovery body fall through into a
/// returning-human issuance, which carries different authority.
#[test]
fn issuance_union_separates_the_recovery_branch() {
    let body: SessionGrantRequestBody = serde_json::from_value(recovery_value()).unwrap();
    assert!(matches!(body, SessionGrantRequestBody::Recovery(_)));
    body.validate().unwrap();
    assert_eq!(serde_json::to_value(&body).unwrap(), recovery_value());
    // A body with the human proof member is not a recovery request, and a
    // malformed proof leaves no branch to fall into.
    assert!(serde_json::from_value::<SessionGrantRequestBody>(human_issue_value()).is_err());
}

#[test]
fn issuance_union_accepts_only_the_three_registered_branches() {
    let request_id = RequestId::new(REQUEST).unwrap();
    let principal_id = DidCoreId::new(PRINCIPAL).unwrap();
    let device_id = DeviceId::new(DEVICE).unwrap();
    let audience_id = DidCoreId::new(AUDIENCE).unwrap();
    let holder_jkt = "A".repeat(43);
    let proof = AcceptedDeviceIssuePossessionProof {
        context: AcceptedDevicePossessionProofContext::V1,
        purpose: AcceptedDeviceIssuePossessionPurpose::SessionGrantIssue,
        request_id: request_id.clone(),
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        account_handoff_grant_digest: Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
        account_id: AccountId::new(principal_id.clone(), audience_id.clone()),
        device_id: device_id.clone(),
        audience_id: audience_id.clone(),
        holder_jkt: holder_jkt.clone(),
        session_intent_digest: human_session_grant_intent_digest(
            &request_id,
            &principal_id,
            &device_id,
            &audience_id,
            &holder_jkt,
        )
        .unwrap(),
        issued_at: "2026-08-15T00:00:00Z".parse().unwrap(),
        expires_at: "2026-08-15T00:04:00Z".parse().unwrap(),
        verification_method: DidUrl::new("did:web:alice.example#device-1").unwrap(),
        signature: Base64UrlString::new(arkret_wire::base64url::base64url_encode([7u8; 64]))
            .unwrap(),
    };
    let human = SessionGrantRequestBody::Human(HumanSessionGrantRequestBody {
        accepted_device_possession_proof: proof,
    });
    for body in [
        human,
        SessionGrantRequestBody::Agent(signed_agent_request()),
        serde_json::from_value(recovery_value()).unwrap(),
    ] {
        body.validate().unwrap();
        let parsed: SessionGrantRequestBody =
            serde_json::from_value(serde_json::to_value(&body).unwrap()).unwrap();
        parsed.validate().unwrap();
    }
}

#[test]
fn refresh_union_separates_human_and_agent_branches() {
    let mut agent = json!({
        "agent_account_id": {"principal_id": PRINCIPAL, "station_id": AUDIENCE},
        "agent_key_authorization_event_id": AUTHORIZATION,
        "agent_session_refresh_proof": {
            "context": "ak.agent_session_refresh_proof.v1",
            "request_canonical_digest": format!("sha256:{}", "1".repeat(64)),
            "audience_id": AUDIENCE,
            "issued_at": "2026-08-15T00:00:00.000Z",
            "expires_at": "2026-08-15T00:04:00.000Z",
            "verification_method": VERIFICATION_METHOD,
            "signature": "A".repeat(86)
        }
    });
    agent["agent_session_refresh_proof"]["request_canonical_digest"] = serde_json::to_value(
        crate::session_grant_bodies::agent_session_refresh_request_digest(
            &SessionGrantSecret::from_bytes([42; 32]),
            &arkret_wire::AccountId::new(PRINCIPAL.parse().unwrap(), AUDIENCE.parse().unwrap()),
            &AUTHORIZATION.parse().unwrap(),
            &AUDIENCE.parse().unwrap(),
            &DidUrl::new(VERIFICATION_METHOD).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let body: SessionGrantRefreshRequestBody = serde_json::from_value(agent.clone()).unwrap();
    assert!(matches!(body, SessionGrantRefreshRequestBody::Agent(_)));
    body.validate(&SessionGrantSecret::from_bytes([42; 32]))
        .unwrap();
    assert_eq!(serde_json::to_value(&body).unwrap(), agent);

    // Agent MLS endpoints have no Device; an Agent refresh naming one is
    // invalid rather than read as the human branch.
    let mut with_device = agent.clone();
    with_device["device_id"] = json!(DEVICE);
    assert!(serde_json::from_value::<SessionGrantRefreshRequestBody>(with_device).is_err());

    // The human branch carries an accepted-device proof instead, so the
    // two branches never accept each other's body.
    let mut crossed = agent;
    let object = crossed.as_object_mut().unwrap();
    object.remove("agent_session_refresh_proof");
    object.insert(
        "accepted_device_possession_proof".to_owned(),
        json!({ "unused": true }),
    );
    assert!(serde_json::from_value::<SessionGrantRefreshRequestBody>(crossed).is_err());
}
