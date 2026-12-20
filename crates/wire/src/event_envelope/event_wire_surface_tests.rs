//! Guard the compact producer Event surface. Authority ordering lives in
//! `StreamCommit`, independently for Realm and Sidecar streams.

use serde_json::json;

use super::*;
use crate::{AccountId, DidUrl, ProducerEventProof};

fn realm() -> RealmId {
    RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x65; 32],
    ))
}

fn realm_scope() -> ScopeRef {
    ScopeRef::Realm { realm_id: realm() }
}

fn alice() -> ActorId {
    ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        DidCoreId::new("ak:did_core:webvh:z6mkfixturestation").unwrap(),
    ))
}

fn producer_proof() -> ProducerEventProof {
    ProducerEventProof {
        verification_method: DidUrl::new("did:webvh:z6mkfixture:alice.example#key-1").unwrap(),
        created_at: "2026-04-26T00:00:00.000Z".parse().unwrap(),
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some("A".repeat(86)),
        jws: None,
    }
}

fn base_event() -> Event {
    Event::new_at(
        "ak.message.create",
        realm_scope(),
        alice(),
        json!({"body": "hello"}),
        "2026-04-26T00:00:00.000Z".parse().unwrap(),
    )
    .unwrap()
}

const SHA256: arkret_canonical::DigestSuite = arkret_canonical::DigestSuite::Sha256;

#[test]
fn ghost_event_requires_a_same_realm_gateway_and_binds_its_key() {
    let mut event = base_event();
    event.actor_id = ActorId::ghost(crate::RealmGhostId::from_creation(
        realm(),
        &EventId::from_digest(SHA256, [18; 32]),
    ));
    assert!(serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).is_err());
    event.executed_by = Some(ActorId::realm(
        crate::RealmActorId::new(
            realm(),
            DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        )
        .unwrap(),
    ));
    event.applet_id =
        Some(AppletId::new("ak:applet:01904100-0000-7000-8000-cccccccccccc").unwrap());
    event.authorization_ref = Some(
        AuthorizationRef::new("ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM").unwrap(),
    );
    event.external_ref = Some(
        [
            ("protocol".into(), json!("slack")),
            ("instance_id".into(), json!("T123")),
            ("location_id".into(), json!("C123")),
        ]
        .into_iter()
        .collect(),
    );
    let signed = with_consistent_proof(event, "did:webvh:z6mkfixture:gateway.example#key-1");
    let decoded: Event = serde_json::from_value(serde_json::to_value(&signed).unwrap()).unwrap();
    assert!(decoded.actor_id.signing_principal_id().is_none());
    assert_eq!(decoded.ghost_gateway(), Some(decoded.actual_signer()));
    assert!(
        decoded
            .verify_producer_proof_self_consistency(SHA256)
            .is_ok()
    );
    let mut wrong = decoded.clone();
    wrong.executed_by = Some(ActorId::service(
        DidCoreId::new("ak:did_core:web:gateway.example").unwrap(),
    ));
    assert!(serde_json::from_value::<Event>(serde_json::to_value(&wrong).unwrap()).is_err());
}

#[test]
fn call_event_scope_is_closed_in_wire_and_authoring() {
    let mut base = base_event();
    let sidecar_realm = ScopeRef::Realm {
        realm_id: RealmId::from_event_id(&EventId::from_digest(SHA256, [0x31; 32])),
    };
    for kind in [
        EventKind::CallCreate,
        EventKind::CallState,
        EventKind::CallRecordingStart,
    ] {
        base.kind = kind;
        base.scope_ref = realm_scope();
        let value = serde_json::to_value(&base).unwrap();
        let _: Event = serde_json::from_value(value).unwrap();
        let mut private = base.clone();
        private.scope_ref = sidecar_realm.clone();
        serde_json::from_value::<Event>(serde_json::to_value(&private).unwrap()).unwrap();
        for rejected in [
            ScopeRef::RealmGenesis,
            ScopeRef::RealmControl { realm_id: realm() },
        ] {
            let mut wrong = base.clone();
            wrong.scope_ref = rejected;
            let value = serde_json::to_value(&wrong).unwrap();
            assert!(serde_json::from_value::<Event>(value).is_err());
            assert_eq!(
                wrong
                    .validate_for_submit_structural()
                    .unwrap_err()
                    .error_code(),
                Some(crate::ErrorCode::SchemaViolation)
            );
            assert!(crate::AuthoredEvent::finalize_with_digest_suite(wrong, SHA256).is_err());
        }
    }
    base.kind = EventKind::MessageCreate;
    base.scope_ref = sidecar_realm;
    let _: Event = serde_json::from_value(serde_json::to_value(&base).unwrap()).unwrap();
}

fn with_consistent_proof(mut event: Event, verification_method: &str) -> Event {
    let mut proof = producer_proof();
    proof.verification_method = DidUrl::new(verification_method).unwrap();
    event.producer_proof = Some(proof);
    event
}

fn self_consistency_code(event: &Event) -> crate::ErrorCode {
    event
        .verify_producer_proof_self_consistency(SHA256)
        .unwrap_err()
        .error_code()
        .expect("self-consistency failures carry an active error code")
}

const DEVICE: &str = "ak:device:0196419b-0000-7000-8000-000000000001";

#[test]
fn agent_participation_submit_binds_private_outcome_and_revision() {
    use crate::{ActorPrivateEventSubmitRequestBody, ActorPrivateEventSubmitResponseBody};
    let event = Event::new_at(
        "ak.agent.participation.set",
        realm_scope(),
        alice(),
        json!({
            "agent_id": "ak:did_core:web:agent.example",
            "target_scope": {"kind":"realm", "realm_id":realm()},
            "selection": {
                "message_creation_allowed": true,
                "reaction_addition_allowed": false,
                "reaction_removal_allowed": false,
                "third_party_mention_delivery_allowed": true,
                "acting_on_behalf_allowed": false
            },
            "expected_server_revision": "7"
        }),
        "2026-04-26T00:00:00.000Z".parse().unwrap(),
    )
    .unwrap();
    let request = ActorPrivateEventSubmitRequestBody::new(with_consistent_proof(
        event,
        &format!("did:webvh:z6mkfixture:alice.example#{DEVICE}"),
    ));
    let request: ActorPrivateEventSubmitRequestBody =
        serde_json::from_value(serde_json::to_value(request).unwrap()).unwrap();
    request.validate().unwrap();
    let outcome = json!({
        "event_kind": "ak.agent.participation.set",
        "accepted_event_id": request.event.event_id,
        "revision": "8"
    });
    let response: ActorPrivateEventSubmitResponseBody =
        serde_json::from_value(outcome.clone()).unwrap();
    response.validate_for_request(&request).unwrap();
    assert_eq!(serde_json::to_value(&response).unwrap(), outcome);
    for malformed in [
        json!(7),
        json!("07"),
        json!("8"),
        json!("9223372036854775807"),
    ] {
        let mut changed = request.clone();
        changed
            .event
            .payload
            .insert("expected_server_revision".into(), malformed);
        assert!(response.validate_for_request(&changed).is_err());
    }
    let mut numeric = outcome;
    numeric["revision"] = json!(8);
    assert!(serde_json::from_value::<ActorPrivateEventSubmitResponseBody>(numeric).is_err());
}

#[test]
fn self_consistent_account_key_proof_has_no_device_producer() {
    let event = with_consistent_proof(base_event(), "did:webvh:z6mkfixture:alice.example#key-1");
    assert_eq!(
        event
            .verify_producer_proof_self_consistency(SHA256)
            .unwrap(),
        None
    );
}

#[test]
fn self_consistent_human_device_proof_returns_the_exact_device() {
    let event = with_consistent_proof(
        base_event(),
        &format!("did:webvh:z6mkfixture:alice.example#{DEVICE}"),
    );
    let producer = event
        .verify_producer_proof_self_consistency(SHA256)
        .unwrap()
        .expect("an ak:device: fragment on an Account signer is a human-device producer");
    assert_eq!(producer.device_id.as_str(), DEVICE);
    assert_eq!(Some(&producer.account_id), event.actor_id.as_account_id());
}

#[test]
fn self_consistency_binds_the_executor_not_the_actor() {
    let service = ActorId::service(DidCoreId::new("ak:did_core:web:svc.example").unwrap());
    let mut event = base_event();
    event.executed_by = Some(service);
    let executed = with_consistent_proof(event.clone(), "did:web:svc.example#key-1");
    assert_eq!(
        executed
            .verify_producer_proof_self_consistency(SHA256)
            .unwrap(),
        None
    );

    let actor_signed = with_consistent_proof(event, "did:webvh:z6mkfixture:alice.example#key-1");
    assert_eq!(
        self_consistency_code(&actor_signed),
        crate::ErrorCode::SignatureInvalid
    );
}

#[test]
fn self_consistency_rejects_malformed_proof_carrier() {
    let mut event =
        with_consistent_proof(base_event(), "did:webvh:z6mkfixture:alice.example#key-1");
    event.producer_proof.as_mut().unwrap().jws = Some("not-a-detached-jws".to_owned());
    assert!(
        event
            .verify_producer_proof_self_consistency(SHA256)
            .is_err()
    );
}

#[test]
fn self_consistency_rejects_a_method_of_another_principal() {
    for method in [
        "did:webvh:z6mkother:mallory.example#key-1",
        "did:web:alice.example#key-1",
        "did:example:alice#key-1",
    ] {
        let event = with_consistent_proof(base_event(), method);
        assert_eq!(
            self_consistency_code(&event),
            crate::ErrorCode::SignatureInvalid,
            "{method}"
        );
    }
}

#[test]
fn self_consistency_rejects_a_malformed_device_fragment() {
    let event = with_consistent_proof(
        base_event(),
        "did:webvh:z6mkfixture:alice.example#ak:device:dev_alice_1",
    );
    assert_eq!(
        self_consistency_code(&event),
        crate::ErrorCode::SignatureInvalid
    );
}

#[test]
fn self_consistency_requires_a_producer_proof() {
    assert_eq!(
        self_consistency_code(&base_event()),
        crate::ErrorCode::SchemaViolation
    );
}

#[test]
fn event_digest_rejects_blob_only_suite() {
    let event = base_event();
    let error = event
        .derive_event_id_with_digest_suite(arkret_canonical::DigestSuite::Blake3)
        .unwrap_err();
    assert!(error.to_string().contains("unsupported_digest_algorithm"));
}

#[test]
fn digest_payload_round_trips_without_producer_proof() {
    let event = base_event();
    let bytes = canonical::canonical_json_bytes(&event.digest_payload().unwrap()).unwrap();
    let reconstructed =
        Event::from_digest_payload_bytes(&bytes, arkret_canonical::DigestSuite::Sha256).unwrap();

    assert_eq!(reconstructed, event);
    assert!(reconstructed.producer_proof.is_none());
}

#[test]
fn digest_payload_rejects_producer_proof_and_noncanonical_json() {
    let mut with_producer_proof = base_event().digest_payload().unwrap();
    with_producer_proof["producer_proof"] = json!({});
    let bytes = canonical::canonical_json_bytes(&with_producer_proof).unwrap();
    assert!(
        Event::from_digest_payload_bytes(&bytes, arkret_canonical::DigestSuite::Sha256).is_err()
    );

    let canonical =
        canonical::canonical_json_bytes(&base_event().digest_payload().unwrap()).unwrap();
    let mut spaced = b" ".to_vec();
    spaced.extend_from_slice(&canonical);
    assert!(
        Event::from_digest_payload_bytes(&spaced, arkret_canonical::DigestSuite::Sha256).is_err()
    );
}

#[test]
fn legacy_proofs_array_is_rejected() {
    let mut value = serde_json::to_value(base_event()).unwrap();
    value["proofs"] = json!([producer_proof()]);
    let error = serde_json::from_value::<Event>(value)
        .expect_err("legacy Event proofs array must be rejected");
    assert!(error.to_string().contains("proofs"), "{error}");
}

#[test]
fn event_new_at_normalizes_and_binds_the_timestamp() {
    let event = Event::new_at(
        "ak.message.create",
        realm_scope(),
        alice(),
        json!({"body": "hello"}),
        "2026-06-03T12:34:56.987654Z".parse().unwrap(),
    )
    .unwrap();

    assert_eq!(
        event.created_at,
        "2026-06-03T12:34:56.987Z".parse::<Timestamp>().unwrap()
    );
    event
        .verify_event_id_matches_content_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
}

#[test]
fn refs_are_optional_but_explicit_empty_is_rejected() {
    let value = serde_json::to_value(base_event()).unwrap();
    assert!(value.get("semantic_refs").is_none());

    let mut invalid = value;
    invalid["semantic_refs"] = json!([]);
    let err = serde_json::from_value::<Event>(invalid).unwrap_err();
    assert!(
        err.to_string().contains("must be omitted when empty"),
        "{err}"
    );
}

#[test]
fn signed_scope_ref_is_covered_by_event_identity() {
    let event = base_event();
    let baseline = event
        .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let mut rescoped = event;
    rescoped.scope_ref = ScopeRef::Realm {
        realm_id: RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x1c; 32],
        )),
    };
    assert_ne!(
        baseline,
        rescoped
            .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap()
    );
}

#[test]
fn submit_budget_measures_the_complete_producer_signed_event() {
    let mut event = base_event();
    event.producer_proof = Some(producer_proof());
    event.payload.insert("body".into(), json!(""));
    let available =
        MAX_EVENT_ENVELOPE_BYTES - canonical::canonical_json_bytes(&event).unwrap().len();
    event
        .payload
        .insert("body".into(), json!("a".repeat(available)));
    event.validate_for_submit_structural().unwrap();
    event
        .payload
        .insert("body".into(), json!("a".repeat(available + 1)));
    let error = event.validate_for_submit_structural().unwrap_err();
    assert_eq!(error.error_code(), Some(crate::ErrorCode::PayloadTooLarge));
}

#[test]
fn structural_validation_requires_producer_proof() {
    let mut event = base_event();
    assert!(event.validate_for_submit_structural().is_err());
    event.producer_proof = Some(producer_proof());
    event.validate_for_submit_structural().unwrap();
}

#[test]
fn realm_control_authority_does_not_become_a_business_grant_bypass() {
    let mut event = base_event();
    event.applet_id =
        Some(AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap());
    event.actor_id = ActorId::realm(
        crate::RealmActorId::new(
            event.require_realm_id().unwrap(),
            event.actor_id.signing_principal_id().unwrap().clone(),
        )
        .unwrap(),
    );
    event.scope_ref = ScopeRef::RealmControl {
        realm_id: event.require_realm_id().unwrap(),
    };
    for kind in [
        EventKind::DeviceAuthorize,
        EventKind::DeviceRevoke,
        EventKind::ActorProfileCreate,
        EventKind::ActorProfileUpdate,
        EventKind::RealmActorControlUpdate,
        EventKind::RealmActorStatusSet,
        EventKind::RealmActorDevicesReset,
        EventKind::RealmActorManagerChange,
    ] {
        event.kind = kind;
        serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).unwrap();
    }
    let control = event.clone();
    event.kind = EventKind::MessageCreate;
    assert!(serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).is_err());
    event = control.clone();
    event.scope_ref = ScopeRef::Realm {
        realm_id: event.require_realm_id().unwrap(),
    };
    assert!(serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).is_err());
    event = control.clone();
    event.actor_id = base_event().actor_id;
    assert!(serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).is_err());
    event = control;
    event.actor_id = ActorId::service(event.actor_id.signing_principal_id().unwrap().clone());
    for kind in [
        EventKind::RealmActorRecoveryBegin,
        EventKind::RealmActorControlReset,
    ] {
        event.kind = kind;
        serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).unwrap();
    }
    let mut delegated = event.clone();
    delegated.executed_by = Some(event.actor_id.clone());
    assert!(serde_json::from_value::<Event>(serde_json::to_value(&delegated).unwrap()).is_err());
    event.authorization_ref = Some(
        AuthorizationRef::new("ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM").unwrap(),
    );
    assert!(serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).is_err());
}

#[test]
fn native_backup_series_service_exception_has_exact_envelope_and_subject_bounds() {
    let mut event = base_event();
    let subject = ActorId::realm(
        crate::RealmActorId::new(
            event.require_realm_id().unwrap(),
            event.actor_id.signing_principal_id().unwrap().clone(),
        )
        .unwrap(),
    );
    event.kind = EventKind::KeyBackupActiveSeries;
    event.actor_id = ActorId::service(subject.signing_principal_id().unwrap().clone());
    event.scope_ref = ScopeRef::RealmControl {
        realm_id: event.require_realm_id().unwrap(),
    };
    event.applet_id =
        Some(AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap());
    event.payload = BTreeMap::from([(
        "actor_id".to_owned(),
        serde_json::to_value(subject).unwrap(),
    )]);
    let baseline = serde_json::to_value(&event).unwrap();
    serde_json::from_value::<Event>(baseline.clone()).unwrap();
    let mut wrong_subject = baseline.clone();
    wrong_subject["payload"]["actor_id"] = serde_json::to_value(base_event().actor_id).unwrap();
    assert!(serde_json::from_value::<Event>(wrong_subject).is_err());
    let mut wrong_signer = baseline.clone();
    wrong_signer["actor_id"] = serde_json::to_value(base_event().actor_id).unwrap();
    assert!(serde_json::from_value::<Event>(wrong_signer).is_err());
    let mut business_scope = baseline.clone();
    business_scope["scope_ref"] =
        json!({"kind":"realm","realm_id":event.require_realm_id().unwrap()});
    assert!(serde_json::from_value::<Event>(business_scope).is_err());
    let mut no_applet = baseline.clone();
    no_applet.as_object_mut().unwrap().remove("applet_id");
    assert!(serde_json::from_value::<Event>(no_applet).is_err());
    let mut delegated = baseline.clone();
    delegated["executed_by"] = serde_json::to_value(base_event().actor_id).unwrap();
    assert!(serde_json::from_value::<Event>(delegated).is_err());
    let mut grant = baseline;
    grant["authorization_ref"] = json!("ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM");
    assert!(serde_json::from_value::<Event>(grant).is_err());
}

#[test]
fn applet_provenance_round_trips_and_is_digest_bound() {
    let mut event = base_event();
    event.applet_id =
        Some(AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap());
    event.authorization_ref = Some(
        AuthorizationRef::new("ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM").unwrap(),
    );
    event.external_ref = Some(BTreeMap::from([
        ("protocol".to_owned(), json!("slack")),
        ("external_id".to_owned(), json!("1234567890.0001")),
    ]));
    let value = serde_json::to_value(&event).unwrap();
    assert_eq!(serde_json::from_value::<Event>(value).unwrap(), event);
    assert!(
        event
            .digest_payload()
            .unwrap()
            .get("external_ref")
            .is_some()
    );

    event.kind = EventKind::StrandCreate;
    let mut portal = serde_json::to_value(&event).unwrap();
    assert!(serde_json::from_value::<Event>(portal.clone()).is_err());
    portal["external_ref"] = json!({"protocol":"slack","instance_id":"T1","location_id":"C1"});
    let parsed: Event = serde_json::from_value(portal.clone()).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), portal);
    portal["external_ref"]["external_id"] = json!("C1");
    assert!(serde_json::from_value::<Event>(portal).is_err());

    let mut invalid = serde_json::to_value(base_event()).unwrap();
    invalid["external_ref"] = json!({"protocol": "slack"});
    assert!(serde_json::from_value::<Event>(invalid).is_err());
}
