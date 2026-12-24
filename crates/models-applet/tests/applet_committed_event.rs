//! Closed Applet delivery codec and byte-local evidence bindings. The formal
//! cryptographic transcript explicitly excludes actual admission and native
//! Service/DID-chain verification; this test does not establish either.

use arkret_models_applet::applet_installation_authority::AppletCommittedEvent;
use arkret_models_identity::{
    AccountDeviceSignerEvidence, AuthenticatedServiceResolution, DidBindingEvidenceKind,
    DidBindingEvidenceReceipt, ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence,
    W3cDidDocument, normalized_did_document_digest,
};
use arkret_wire::{ActorId, DeviceId, Did, DidCoreId};
use serde_json::{Value, json};

fn original_device_pair() -> AppletCommittedEvent {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let fixture: Value = serde_json::from_slice(
        &std::fs::read(artifacts.join("fixtures/signer-key-historical-coordinate-fixture.json"))
            .unwrap(),
    )
    .unwrap();
    let transcript = &fixture["foreign_human_historical_signer_delivery"]["crypto_transcript"];
    let source: arkret_models_crypto::EndpointLivenessAttestation =
        serde_json::from_value(transcript["origin_attestation"].clone()).unwrap();
    let event: arkret_wire::Event = serde_json::from_value(transcript["event"].clone()).unwrap();
    let producer = event.account_device_producer().unwrap().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
    let attestation = arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
        arkret_wire::EndpointAuthBundleId::new(format!(
            "ak:endpoint_bundle:sha256:{}",
            "c".repeat(64)
        ))
        .unwrap(),
        source.device_authorize_event_id,
        source.attested_at,
        source.expires_at,
        None,
        None,
        source.verification_method,
        &key,
    )
    .unwrap();
    let commit: arkret_wire::StreamCommit =
        serde_json::from_value(transcript["commit"].clone()).unwrap();
    arkret_signatures::device_projection::verify_endpoint_liveness_attestation(
        &attestation,
        &producer.account_id.station_id,
        None,
        &key.verifying_key(),
        source.attested_at,
    )
    .unwrap();
    let controller = attestation
        .verification_method
        .as_str()
        .split_once('#')
        .unwrap()
        .0;
    let did = Did::new(controller).unwrap();
    let document: W3cDidDocument = serde_json::from_value(json!({
        "id":did, "verificationMethod":[],
        "service":[{"id":format!("{controller}#service"),"type":"ArkretService",
            "service_kind":"station","serviceEndpoint":"https://station.example/"}]
    }))
    .unwrap();
    // Metadata shape for the codec's Station binding only. A receiver must
    // supply and authenticate the real method-native log/history separately.
    let resolution = AuthenticatedServiceResolution {
        service_id: producer.account_id.station_id,
        service_kind: "station".into(),
        method_history_evidence: ResolutionMethodHistoryEvidence::WebvhLog {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: "structural-fixture".into(),
                to_method_history_head: "structural-fixture".into(),
                from_version_id: "structural-fixture".into(),
                to_version_id: "structural-fixture".into(),
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "webvh".into(),
                document_digest: normalized_did_document_digest(&document).unwrap(),
                method_proofs: vec![],
            },
            log_entries: vec![
                serde_json::from_value(json!({
                    "versionId": "1-fixture",
                    "versionTime": "2026-08-01T00:00:00.000Z",
                    "parameters": {"method": "did:webvh:1.0"},
                    "state": {"id": controller},
                    "proof": [{"type": "DataIntegrityProof"}]
                }))
                .unwrap(),
            ],
            witness_records: vec![],
        },
        normalized_did_document: document.try_into().unwrap(),
    };
    // Event and Commit remain the exact formal transcript bytes, including
    // its signer-fact digest. The regular root is independently signed above;
    // this component fixture never claims an actual admission outcome.
    AppletCommittedEvent {
        event,
        commit,
        producer_device_evidence: Some(AccountDeviceSignerEvidence {
            endpoint_liveness_attestation: attestation,
            service_resolution: resolution,
        }),

        producer_signer_fact: None,
    }
}

#[test]
fn original_device_delivery_roundtrips_without_dropping_the_regular_root() {
    let pair = original_device_pair();
    pair.validate_structural().unwrap();
    let value = serde_json::to_value(&pair).unwrap();
    assert_eq!(
        value["producer_device_evidence"].as_object().unwrap().len(),
        2
    );
    assert!(
        value["producer_device_evidence"]
            .get("event_authorization")
            .is_none()
    );
    let restored: AppletCommittedEvent = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(restored, pair);
    assert_eq!(serde_json::to_value(restored).unwrap(), value);
}

#[test]
fn missing_surplus_null_and_forward_sibling_evidence_fail_closed() {
    let pair = original_device_pair();
    let value = serde_json::to_value(&pair).unwrap();
    let mut missing = value.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("producer_device_evidence");
    assert!(serde_json::from_value::<AppletCommittedEvent>(missing).is_err());
    let mut null = value.clone();
    null["producer_device_evidence"] = Value::Null;
    assert!(serde_json::from_value::<AppletCommittedEvent>(null).is_err());
    let mut forward = value.clone();
    forward["producer_device_evidence"]["event_authorization"] = json!({});
    assert!(serde_json::from_value::<AppletCommittedEvent>(forward).is_err());
    let mut extra = value;
    extra["producer_device_evidence"]["pcr_log"] = json!([]);
    assert!(serde_json::from_value::<AppletCommittedEvent>(extra).is_err());
    let mut surplus = pair.clone();
    surplus.event.actor_id = ActorId::service(
        surplus
            .event
            .actual_signer()
            .signing_principal_id()
            .unwrap()
            .clone(),
    );
    assert!(surplus.validate_shape().is_err());
    assert!(serde_json::to_value(surplus).is_err());
    let mut absent = pair;
    absent.producer_device_evidence = None;
    assert!(serde_json::to_value(absent).is_err());
}

#[test]
fn another_account_device_or_origin_station_is_not_a_matching_root() {
    let pair = original_device_pair();
    let mut changed = pair.clone();
    changed
        .producer_device_evidence
        .as_mut()
        .unwrap()
        .endpoint_liveness_attestation
        .verification_method =
        arkret_wire::DidUrl::new("did:web:another-station.example#assertion-1").unwrap();
    assert!(changed.validate_shape().is_err());
    changed = pair.clone();
    changed
        .producer_device_evidence
        .as_mut()
        .unwrap()
        .endpoint_liveness_attestation
        .expires_at += jiff::SignedDuration::from_secs(1);
    assert!(changed.validate_shape().is_err());
    changed = pair.clone();
    changed
        .producer_device_evidence
        .as_mut()
        .unwrap()
        .service_resolution
        .service_id = DidCoreId::new("ak:did_core:web:another-station.example").unwrap();
    assert!(changed.validate_shape().is_err());
    changed = pair;
    changed
        .producer_device_evidence
        .as_mut()
        .unwrap()
        .service_resolution
        .service_kind = "applet".into();
    assert!(changed.validate_shape().is_err());
}

#[test]
fn realm_device_delivery_retains_the_exact_original_fact_and_acceptance_cut() {
    use arkret_models_kernel::authority_commit::{
        RealmDeviceHistoricalSignerFact, RealmDeviceHistoricalSignerFactKind,
    };
    use arkret_signatures::{Ed25519PayloadSigner, SignEventOptions, sign_event};
    use arkret_wire::{AuthoredEvent, Base64UrlString, DidUrl, RealmActorId, StreamCommitId};

    let mut pair = original_device_pair();
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x72; 32]);
    let did = Did::new(format!(
        "did:key:{}",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
    ))
    .unwrap();
    let device = DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000007").unwrap();
    let method = DidUrl::new(format!("{did}#{device}")).unwrap();
    let realm = pair.event.require_realm_id().unwrap();
    let reference = |n: u8, control: bool| arkret_wire::CommittedEventRef {
        event_id: arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [n; 32]),
        commit_id: StreamCommitId::from_digest(arkret_canonical::sha256_bytes([n; 32])),
        stream_ref: if control {
            arkret_wire::StreamRef::RealmControl {
                realm_id: realm.clone(),
            }
        } else {
            arkret_wire::StreamRef::Realm {
                realm_id: realm.clone(),
            }
        },
        stream_position: n.into(),
    };
    let admission = arkret_wire::AppletAdmission {
        applet_id: arkret_wire::AppletId::new("ak:applet:01904100-0000-7000-8000-000000000011")
            .unwrap(),
        service_id: arkret_wire::DidCoreId::new("ak:did_core:web:service.example").unwrap(),
        registration_instance_event_ref: reference(1, false).event_id,
        registration_commit_ref: reference(1, false),
        parent_grant_commit_ref: reference(2, false),
        child_grant_commit_ref: Some(reference(3, false)),
        actor_role: arkret_wire::AppletAdmissionRole::Bot,
        actor_create_commit_ref: reference(4, true),
        manager_commit_ref: reference(5, true),
        actor_status_commit_ref: reference(6, true),
        device_authorize_commit_ref: reference(7, true),
        unique_scope_gateway: false,
    };
    pair.event.applet_id = Some(admission.applet_id.clone());
    pair.event.authorization_ref = Some(
        arkret_wire::AuthorizationRef::new(
            arkret_wire::GrantId::from_event_id(&reference(3, false).event_id).to_string(),
        )
        .unwrap(),
    );
    pair.event.actor_id = ActorId::realm(RealmActorId::from_creation(
        realm,
        &admission.actor_create_commit_ref.event_id,
    ));
    pair.event.producer_proof = None;
    let mut authored = AuthoredEvent::finalize_with_digest_suite(
        pair.event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    sign_event(
        &mut authored,
        &Ed25519PayloadSigner::new(key.clone(), did, method.clone()),
        SignEventOptions::new().with_created_at(pair.commit.committed_at),
    )
    .unwrap();
    pair.event = authored.into_event();
    pair.producer_device_evidence = None;
    let fact = RealmDeviceHistoricalSignerFact {
        applet_admission: Some(admission.clone()),
        ghost_binding: None,
        kind: RealmDeviceHistoricalSignerFactKind::RealmDevice,
        event_id: pair.event.event_id.clone(),
        actor_id: pair.event.actor_id.clone(),
        verification_method: method,
        public_key_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(
            key.verifying_key().as_bytes(),
        ))
        .unwrap(),
        accepted_at: pair.commit.committed_at,
        device_id: device,
        authorization_event_id: admission.device_authorize_commit_ref.event_id,
        authorized_device_generation: 1,
    };
    pair.commit.event_ref = pair.event.event_id.clone();
    pair.commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    pair.commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        pair.commit.canonical_id_bytes().unwrap(),
    ));
    let unsigned = arkret_canonical::unsigned_value(&pair.commit, &["signature"]).unwrap();
    pair.commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::StreamCommit,
        pair.commit.signature.verification_method.clone(),
        pair.commit.committed_at,
        &ed25519_dalek::SigningKey::from_bytes(&[0x73; 32]),
    )
    .unwrap();
    pair.producer_signer_fact = Some(fact);
    pair.validate_structural().unwrap();
    let value = serde_json::to_value(&pair).unwrap();
    let restored: AppletCommittedEvent = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(restored, pair);
    let mut missing = value.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("producer_signer_fact");
    assert!(serde_json::from_value::<AppletCommittedEvent>(missing).is_err());
    let mut null = value;
    null["producer_signer_fact"] = Value::Null;
    assert!(serde_json::from_value::<AppletCommittedEvent>(null).is_err());
    let fact = pair.producer_signer_fact.as_mut().unwrap();
    fact.accepted_at += jiff::SignedDuration::from_millis(1);
    pair.commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    assert!(pair.validate_structural().is_err());
}
