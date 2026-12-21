use arkret_wire::{Audience, DidCoreId, DidUrl, EventId, RealmId, ScopeRef, test_support};
use serde_json::json;

use super::*;

fn alice() -> DidCoreId {
    DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap()
}

fn bob() -> DidCoreId {
    DidCoreId::new("ak:did_core:webvh:z6mkfixture:bob.example").unwrap()
}

fn station() -> DidCoreId {
    DidCoreId::new("ak:did_core:web:station.example").unwrap()
}

fn consent_id() -> ConsentId {
    ConsentId::new("ak:consent:0198ff00-0000-7000-8000-000000000001").unwrap()
}

fn holder_actor_id() -> ActorId {
    ActorId::account(AccountId::new(bob(), station()))
}

fn fixture_proof() -> PayloadProof {
    PayloadProof {
        verification_method: DidUrl::new("did:web:alice.example#device-1").unwrap(),
        payload_digest: None,
        created_at: Timestamp::from_parts(1_800_000_000, 0).unwrap(),
        domain: Some("ak:trust_domain:station.example".to_owned()),
        audience: Some(Audience::Single(
            "ak:did_core:web:station.example".to_owned(),
        )),
        proof_purpose: None,
        signature: Some(arkret_canonical::base64url_encode([7; 64])),
        jws: None,
    }
}

fn consent_event(kind: EventKind, payload: Value) -> EventAdmissionSubmission {
    let realm_id = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x21; 32],
    ));
    let at = Timestamp::from_parts(1_800_000_000, 0).unwrap();
    let event = test_support::raw_event_for_actor_at(
        kind.as_str(),
        ScopeRef::Realm { realm_id },
        holder_actor_id(),
        payload,
        at,
    )
    .unwrap();
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let did = arkret_wire::Did::new("did:webvh:z6mkfixture:bob.example").unwrap();
    let signer = arkret_signatures::Ed25519PayloadSigner::from_did_key_seed(
        [37; 32],
        did.clone(),
        DidUrl::new(format!("{did}#device-1")).unwrap(),
    );
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new().with_created_at(at),
    )
    .unwrap();
    EventAdmissionSubmission::new(authored.into_event())
}

fn request_consent_value() -> Value {
    json!({
        "requester_actor_id": {
            "kind": "account",
            "account_id": {
                "principal_id": alice(),
                "station_id": station()
            }
        },
        "holder_account_id": {
            "principal_id": bob(),
            "station_id": station()
        },
        "purpose": "voice_call",
        "expires_at": "2026-09-08T00:00:00.000Z",
        "proofs": [fixture_proof()]
    })
}

fn update_consent_value(decision: &str, kind: EventKind) -> Value {
    json!({
        "consent_id": consent_id(),
        "decision": decision,
        "actor_id": holder_actor_id(),
        "consent_event": consent_event(kind, json!({"peer":{"kind":"actor","actor_id":holder_actor_id()},"expected_commit_id":null,"permissions":[{"consent_scope":"voice_call"}]})),
        "signature": fixture_proof()
    })
}

#[test]
fn request_consent_body_round_trips_and_is_closed() {
    let value = request_consent_value();
    let parsed: MimiRequestConsentRequestBody =
        serde_json::from_value(value.clone()).expect("closed request body");
    parsed.validate().expect("one requester proof is present");
    assert_eq!(parsed.purpose, MimiConsentPurpose::VoiceCall);
    assert!(parsed.strand_id.is_none());
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("policy_revision".to_owned(), json!(7));
    assert!(serde_json::from_value::<MimiRequestConsentRequestBody>(unknown).is_err());

    for required in [
        "requester_actor_id",
        "holder_account_id",
        "purpose",
        "proofs",
    ] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(required);
        assert!(
            serde_json::from_value::<MimiRequestConsentRequestBody>(missing).is_err(),
            "{required} must not become optional"
        );
    }
}

#[test]
fn request_consent_transcript_binds_the_holder_and_purpose() {
    let body: MimiRequestConsentRequestBody =
        serde_json::from_value(request_consent_value()).unwrap();
    let mut unsigned = body;
    unsigned.proofs = Vec::new();
    let mut proof = fixture_proof();
    proof.payload_digest = Some(unsigned.payload_digest().unwrap());

    let bytes = unsigned
        .unsigned_proof_binding_bytes(&proof.unsigned())
        .expect("canonical transcript");
    assert_eq!(
        unsigned.proof_binding_bytes(&fixture_proof()).unwrap(),
        bytes
    );
    let prefix = format!(
        "{}\n",
        ProofContextId::MIMI_REQUEST_CONSENT_REQUEST_PROOF_V1
    );
    let transcript: Value =
        serde_json::from_slice(bytes.strip_prefix(prefix.as_bytes()).unwrap()).unwrap();
    assert_eq!(
        transcript["context"],
        json!(ProofContextId::MIMI_REQUEST_CONSENT_REQUEST_PROOF_V1)
    );
    assert_eq!(
        transcript["operation_id"],
        json!(ServiceOperationId::PEER_MIMI_CONSENT_COMMAND_REQUEST_V1)
    );
    assert_eq!(transcript["purpose"], json!("voice_call"));
    assert_eq!(
        transcript["issuer"],
        serde_json::to_value(&unsigned.requester_actor_id).unwrap()
    );

    // The unsigned digest covers `holder_account_id`, so a swapped holder
    // cannot reuse a proof frozen on the original correlation.
    let mut swapped = unsigned;
    swapped.holder_account_id.principal_id =
        DidCoreId::new("ak:did_core:webvh:z6mkfixture:mallory.example").unwrap();
    assert!(
        swapped
            .unsigned_proof_binding_bytes(&proof.unsigned())
            .is_err()
    );
}

#[test]
fn update_consent_body_round_trips_and_is_closed() {
    let value = update_consent_value("accept", EventKind::ConsentReplace);
    let parsed: MimiUpdateConsentRequestBody =
        serde_json::from_value(value.clone()).expect("closed request body");
    parsed
        .validate_consent_event()
        .expect("the original signed replacement matches decision=accept");
    assert_eq!(parsed.decision, MimiConsentDecision::Accept);
    assert!(parsed.reason.is_none());
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("policy_revision".to_owned(), json!(7));
    assert!(serde_json::from_value::<MimiUpdateConsentRequestBody>(unknown).is_err());

    for required in [
        "consent_id",
        "decision",
        "actor_id",
        "consent_event",
        "signature",
    ] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(required);
        assert!(
            serde_json::from_value::<MimiUpdateConsentRequestBody>(missing).is_err(),
            "{required} must not become optional"
        );
    }
}

#[test]
fn all_decisions_carry_a_complete_replacement_without_native_correlation() {
    for decision in ["accept", "deny", "revoke"] {
        let mut body: MimiUpdateConsentRequestBody =
            serde_json::from_value(update_consent_value(decision, EventKind::ConsentReplace))
                .unwrap();
        body.validate_consent_event().unwrap();
        body.consent_id =
            ConsentId::new("ak:consent:0198ff00-0000-7000-8000-000000000002").unwrap();
        body.validate_consent_event().unwrap();
        body.consent_event.event.kind = EventKind::MessageCreate;
        assert!(body.validate_consent_event().is_err());
    }
}

#[test]
fn mimi_removal_cannot_synthesize_a_decision_from_never_written() {
    use arkret_wire::ConsentScope;

    let peer = holder_actor_id();
    for decision in [MimiConsentDecision::Deny, MimiConsentDecision::Revoke] {
        let mut request: MimiUpdateConsentRequestBody =
            serde_json::from_value(update_consent_value("accept", EventKind::ConsentReplace))
                .unwrap();
        request.decision = decision;
        request.consent_event = consent_event(
            EventKind::ConsentReplace,
            json!({
                "peer":{"kind":"actor","actor_id":peer},
                "expected_commit_id":null,
                "permissions":[]
            }),
        );
        request.validate_consent_event().unwrap();
        assert!(
            request
                .validate_replacement_for(&peer, ConsentScope::VoiceCall, None)
                .is_err(),
            "deny/revoke requires an existing correlated permission",
        );
    }
}

#[test]
fn mimi_removal_cannot_synthesize_a_decision_when_another_scope_exists() {
    use arkret_wire::{ConsentScope, CurrentRevision, StreamCommitId};

    use crate::call_invitation::{
        ConsentCurrentSelector, ConsentCurrentSelectorKind, CurrentConsent,
    };
    use crate::consent_operations::ConsentValue;

    let peer = holder_actor_id();
    let revision = CurrentRevision {
        commit_id: StreamCommitId::from_digest([19; 32]),
        stream_position: 9,
    };
    let permissions = json!([{"consent_scope":"presence","constraints":[],"reason":""}]);
    for decision in [MimiConsentDecision::Deny, MimiConsentDecision::Revoke] {
        let mut request: MimiUpdateConsentRequestBody =
            serde_json::from_value(update_consent_value("accept", EventKind::ConsentReplace))
                .unwrap();
        request.decision = decision;
        request.consent_event = consent_event(
            EventKind::ConsentReplace,
            json!({
                "peer":{"kind":"actor","actor_id":peer},
                "expected_commit_id":revision.commit_id,
                "permissions":permissions
            }),
        );
        let current = CurrentConsent {
            selector: ConsentCurrentSelector {
                kind: ConsentCurrentSelectorKind::Consent,
                peer_id: peer.clone(),
            },
            revision: revision.clone(),
            value: ConsentValue {
                permissions: serde_json::from_value(permissions.clone()).unwrap(),
            },
        };
        request.validate_consent_event().unwrap();
        assert!(
            request
                .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&current))
                .is_err(),
            "an unrelated stored scope cannot supply the correlated precondition",
        );
    }
}

#[test]
fn mimi_replacement_binds_exact_current_and_preserves_unrelated_optional_members() {
    use arkret_wire::{ConsentScope, CurrentRevision, StreamCommitId};

    use crate::call_invitation::{
        ConsentCurrentSelector, ConsentCurrentSelectorKind, CurrentConsent,
    };
    use crate::consent_operations::ConsentValue;
    let mut request: MimiUpdateConsentRequestBody =
        serde_json::from_value(update_consent_value("accept", EventKind::ConsentReplace)).unwrap();
    let peer = holder_actor_id();
    let revision = CurrentRevision {
        commit_id: StreamCommitId::from_digest([17; 32]),
        stream_position: 7,
    };
    let current=CurrentConsent{selector:ConsentCurrentSelector{kind:ConsentCurrentSelectorKind::Consent,peer_id:peer.clone()},revision:revision.clone(),value:ConsentValue{permissions:serde_json::from_value(json!([{"consent_scope":"voice_call","expires_at":"2020-01-01T00:00:00.000Z"},{"consent_scope":"presence","constraints":[],"reason":""}])).unwrap()}};
    let replacement = |permissions: Value| json!({"peer":{"kind":"actor","actor_id":peer},"expected_commit_id":revision.commit_id,"permissions":permissions});
    request.consent_event = consent_event(
        EventKind::ConsentReplace,
        replacement(
            json!([{"consent_scope":"voice_call"},{"consent_scope":"presence","constraints":[],"reason":""}]),
        ),
    );
    request
        .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&current))
        .unwrap();
    request.decision = MimiConsentDecision::Revoke;
    request.consent_event = consent_event(
        EventKind::ConsentReplace,
        replacement(json!([{"consent_scope":"presence","constraints":[],"reason":""}])),
    );
    request
        .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&current))
        .unwrap();
    request.decision = MimiConsentDecision::Deny;
    request
        .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&current))
        .unwrap();
    request.decision = MimiConsentDecision::Revoke;
    request.consent_event = consent_event(
        EventKind::ConsentReplace,
        replacement(json!([{"consent_scope":"presence","reason":""}])),
    );
    assert!(
        request
            .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&current))
            .is_err()
    );
    request.consent_event = consent_event(
        EventKind::ConsentReplace,
        replacement(json!([{"consent_scope":"presence","constraints":[],"reason":""}])),
    );
    let mut later_read_coordinate = current;
    later_read_coordinate.revision.stream_position += 1;
    request
        .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&later_read_coordinate))
        .unwrap();
    assert_eq!(later_read_coordinate.revision.stream_position, 8);
    let mut stale = later_read_coordinate;
    stale.revision.commit_id = StreamCommitId::from_digest([18; 32]);
    assert!(
        request
            .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&stale))
            .is_err()
    );
    assert!(
        request
            .validate_replacement_for(&peer, ConsentScope::VoiceCall, None)
            .is_err()
    );
}

#[test]
fn update_consent_transcript_binds_the_correlation_and_decision() {
    let body: MimiUpdateConsentRequestBody =
        serde_json::from_value(update_consent_value("accept", EventKind::ConsentReplace)).unwrap();
    let mut proof = fixture_proof();
    proof.payload_digest = Some(body.payload_digest().unwrap());

    let bytes = body
        .unsigned_signature_binding_bytes(&proof.unsigned())
        .expect("canonical transcript");
    assert_eq!(body.signature_binding_bytes().unwrap(), bytes);
    let prefix = format!("{}\n", ProofContextId::MIMI_UPDATE_CONSENT_REQUEST_PROOF_V1);
    let transcript: Value =
        serde_json::from_slice(bytes.strip_prefix(prefix.as_bytes()).unwrap()).unwrap();
    assert_eq!(
        transcript["context"],
        json!(ProofContextId::MIMI_UPDATE_CONSENT_REQUEST_PROOF_V1)
    );
    assert_eq!(
        transcript["operation_id"],
        json!(ServiceOperationId::PEER_MIMI_CONSENT_COMMAND_UPDATE_V1)
    );
    assert_eq!(transcript["consent_id"], json!(body.consent_id));
    assert_eq!(transcript["decision"], json!("accept"));

    // The signing input's digest is part of the transcript contract: a
    // digest that no longer matches the unsigned body is refused rather
    // than silently re-derived.
    let mut stale = proof;
    stale.payload_digest = Some(Hash::new(format!("sha256:{}", "cd".repeat(32))).unwrap());
    assert!(
        body.unsigned_signature_binding_bytes(&stale.unsigned())
            .is_err()
    );
}

#[test]
fn consent_rejects_extra_digest_and_alternate_signature_encodings() {
    let request: MimiRequestConsentRequestBody =
        serde_json::from_value(request_consent_value()).unwrap();
    let mut proof = fixture_proof();
    proof.payload_digest = Some(request.payload_digest().unwrap());
    assert!(request.proof_binding_bytes(&proof).is_err());
    proof.payload_digest = None;
    let signature = proof.signature.take().unwrap();
    proof.jws = Some(format!("eyJhbGciOiJFZERTQSJ9..{signature}"));
    assert!(request.proof_binding_bytes(&proof).is_err());
    proof.jws = None;
    proof.signature = Some(arkret_canonical::base64url_encode([0; 63]));
    assert!(request.proof_binding_bytes(&proof).is_err());
}
