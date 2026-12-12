use arkret_canonical::{DigestSuite, canonical_sha256, format_timestamp_canonical};
use arkret_models_identity::*;
use arkret_models_integration::*;
use arkret_signatures::Ed25519PayloadSigner;
use arkret_signatures::detached_object::sign_detached_object;
use arkret_signatures::webvh::{RealmActorInceptionInput, prepare_realm_actor_inception};
use arkret_wire::*;
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde_json::json;

#[test]
fn control_http_metadata_is_closed_canonical_and_bound_to_private_realm() {
    let (candidate, _) = candidate();
    let realm = candidate
        .actor_id
        .as_realm_actor_id()
        .unwrap()
        .realm_id
        .clone();
    let metadata = RealmActorControlHttpMetadata {
        actor_id: candidate.actor_id,
        control_ref: CommittedEventRef {
            event_id: EventId::from_digest(DigestSuite::Sha256, [80; 32]),
            commit_id: StreamCommitId::from_digest([81; 32]),
            stream_ref: StreamRef::RealmControl {
                realm_id: realm.clone(),
            },
            stream_position: 0,
        },
        nonce: arkret_canonical::base64url_encode([82; 16]),
    };
    let header = metadata.to_header_value().unwrap();
    assert_eq!(
        RealmActorControlHttpMetadata::from_header_value(&header).unwrap(),
        metadata
    );
    assert!(RealmActorControlHttpMetadata::from_header_value(&(header + "=")).is_err());
    let mut wire = json!(metadata);
    wire["account_id"] = serde_json::Value::Null;
    assert!(
        RealmActorControlHttpMetadata::from_header_value(&arkret_canonical::base64url_encode(
            arkret_canonical::canonical_json_bytes(&wire).unwrap()
        ))
        .is_err()
    );
    let mut wrong = metadata.clone();
    wrong.control_ref.stream_ref = StreamRef::Realm { realm_id: realm };
    assert!(wrong.to_header_value().is_err());
    wrong = metadata.clone();
    wrong.control_ref.stream_ref = StreamRef::RealmControl {
        realm_id: RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [83; 32])),
    };
    assert!(wrong.to_header_value().is_err());
    wrong = metadata;
    wrong.nonce = "short".into();
    assert!(wrong.to_header_value().is_err());
}

fn candidate() -> (RealmActorCreatePayload, Ed25519PayloadSigner) {
    let at: DateTime<Utc> = "2026-10-20T00:00:00.000Z".parse().unwrap();
    let endpoint = "https://applet.example/".parse().unwrap();
    let root = [31; 32];
    let next = SigningKey::from_bytes(&[32; 32]);
    let control = SigningKey::from_bytes(&[33; 32]);
    let next_key =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(next.verifying_key().as_bytes());
    let inception = prepare_realm_actor_inception(&RealmActorInceptionInput {
        principal_endpoint: &endpoint,
        local_id: "ghost-1",
        version_created_at: at,
        root_seed: &root,
        next_root_public_key_multibase: &next_key,
        controller_public_key: control.verifying_key().as_bytes(),
        content_backup_public_key: &[9; 32],
    })
    .unwrap();
    let document: DidDocument =
        serde_json::from_value(inception.log_entry["state"].clone()).unwrap();
    let head = canonical_sha256(&inception.log_entry).unwrap();
    let evidence = ResolutionMethodHistoryEvidence::WebvhLog {
        boundary: ResolutionMethodEvidenceBoundary {
            from_method_history_head: head.clone(),
            from_version_id: inception.version_id.clone(),
            to_method_history_head: head.clone(),
            to_version_id: inception.version_id.clone(),
        },
        evidence: DidBindingEvidenceReceipt {
            kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
            method: "webvh".into(),
            document_digest: normalized_did_document_digest(&document).unwrap(),
            method_proofs: vec![DidBindingMethodProof {
                kind: DidBindingMethodProofKind::WebvhLog,
                history_head: head.clone(),
                witnesses: vec![],
                witness_proofs_digest: Hash::new(
                    canonical_sha256(&Vec::<serde_json::Value>::new()).unwrap(),
                )
                .unwrap(),
            }],
        },
        log_entries: vec![inception.log_entry],
        witness_records: vec![],
    };
    let service_did = Did::new("did:web:applet.example").unwrap();
    let service = project_did_to_core_id(&service_did).unwrap();
    let signer = Ed25519PayloadSigner::new(
        SigningKey::from_bytes(&[34; 32]),
        service_did,
        DidUrl::new("did:web:applet.example#service").unwrap(),
    );
    let realm = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [35; 32]));
    let method = DidUrl::new(format!("{}#managed-controller", inception.did)).unwrap();
    let mut value = json!({
        "schema": RealmActorCreatePayload::SCHEMA,
        "actor_id": {"kind":"realm", "realm_actor_id": {"realm_id":realm,"principal_id":project_did_to_core_id(&document.id).unwrap()}},
        "applet_id":"ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb", "service_id":service,
        "actor_role":"ghost", "request_id":"ak:request:01904100-0000-7000-8000-aaaaaaaaaaaa",
        "creation_scope":{"kind":"realm","realm_id":realm},
        "registration_ref":EventId::from_digest(DigestSuite::Sha256,[36;32]),
        "creation_authorization_ref":GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256,[37;32])),
        "initial_resolution":{"did":document.id,"method_history_head":head,"version_id":inception.version_id},
        "method_history_evidence":evidence,"control_method_kid":method,
        "expires_at":"2026-10-20T00:05:00.000Z",
        "external_ref":{"protocol":"matrix","instance_id":"chat.example","external_id":"external-user"},
        "recovery":{"kind":"manager_native","enabled":true,"content_backup_recipient":{
            "key_agreement_ref":format!("{}#content-backup",document.id),
            "hpke_suite":"ak.hpke_x25519_aead_chacha20poly1305.v1",
            "public_key_base64url":arkret_canonical::base64url_encode([9;32])}}
    });
    let transcript: RealmActorCreationTranscript = serde_json::from_value(value.clone()).unwrap();
    value["control_signature"] = serde_json::to_value(
        sign_detached_object(
            &transcript,
            DetachedSignatureContext::RealmActorCreation,
            method,
            at,
            &control,
        )
        .unwrap(),
    )
    .unwrap();
    (serde_json::from_value(value).unwrap(), signer)
}

#[test]
fn manager_handover_requires_two_native_rotations_new_control_and_service_acceptance() {
    let (creation, _) = candidate();
    let start = creation.control_signature.created_at;
    let did = creation.initial_resolution.did.clone();
    let method = DidUrl::new(format!("{did}#receiving-controller")).unwrap();
    let multibase = |seed: u8| {
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .as_bytes(),
        )
    };
    let mut entries = creation.method_history_evidence.webvh_material().1.to_vec();
    let mut state = entries[0]["state"].clone();
    let next_method = json!({"id":method,"type":"Multikey","controller":did,
        "publicKeyMultibase":multibase(55)});
    state["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(next_method.clone());
    state["assertionMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!(method));
    state["authentication"]
        .as_array_mut()
        .unwrap()
        .push(json!(method));
    let append = |entries: &mut Vec<serde_json::Value>,
                  state: &serde_json::Value,
                  seed: u8,
                  next: u8,
                  seconds: i64| {
        let update = arkret_signatures::webvh::prepare_service_rotation(
            &arkret_signatures::webvh::ServiceRotationInput {
                did: did.as_str(),
                previous_entries: entries,
                state,
                current_update_seed: &[seed; 32],
                next_update_public_key_multibase: &multibase(next),
                version_created_at: start + chrono::Duration::seconds(seconds),
            },
        )
        .unwrap();
        entries.push(update.log_entry);
    };
    append(&mut entries, &state, 32, 46, 1);
    let control = |entry: &serde_json::Value, method: DidUrl| RealmActorControlValue {
        resolution: PrincipalResolutionProjection {
            did: did.clone(),
            method_history_head: canonical_sha256(entry).unwrap(),
            version_id: entry["versionId"].as_str().unwrap().into(),
            resolution_event_ref: EventId::from_digest(DigestSuite::Sha256, [93; 32]).to_string(),
            updated_at: start,
        },
        control_method_kid: method,
    };
    let binding = control(&entries[0], creation.control_method_kid.clone());
    let current = control(entries.last().unwrap(), method.clone());
    append(&mut entries, &state, 46, 47, 2);
    let transition = entries.clone();
    let mut archive_method = state["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| {
            method["id"]
                .as_str()
                .is_some_and(|id| id.ends_with("#content-backup"))
        })
        .unwrap()
        .clone();
    let mut archive_multikey = vec![0xec, 0x01];
    archive_multikey.extend_from_slice(&[10; 32]);
    archive_method["publicKeyMultibase"] = json!(arkret_canonical::encode_multibase_base58btc(
        archive_multikey
    ));
    state["verificationMethod"] = json!([next_method, archive_method]);
    state["assertionMethod"] = json!([method]);
    state["authentication"] = json!([method]);
    append(&mut entries, &state, 47, 48, 3);
    let service_did = Did::new("did:web:receiving.example").unwrap();
    let service_method = DidUrl::new(format!("{service_did}#service")).unwrap();
    let service: DidDocument = serde_json::from_value(json!({
        "id":service_did,"verificationMethod":[{"id":service_method,"type":"Multikey",
        "controller":service_did,"publicKeyMultibase":multibase(56)}],
        "assertionMethod":[service_method],
    }))
    .unwrap();
    let payload_for = |entries: &[serde_json::Value]| {
        let terminal = entries.last().unwrap();
        let document: DidDocument = serde_json::from_value(terminal["state"].clone()).unwrap();
        let head = canonical_sha256(terminal).unwrap();
        let evidence = ResolutionMethodHistoryEvidence::WebvhLog {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: creation.initial_resolution.method_history_head.clone(),
                from_version_id: creation.initial_resolution.version_id.clone(),
                to_method_history_head: head.clone(),
                to_version_id: terminal["versionId"].as_str().unwrap().into(),
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "webvh".into(),
                document_digest: normalized_did_document_digest(&document).unwrap(),
                method_proofs: vec![DidBindingMethodProof {
                    kind: DidBindingMethodProofKind::WebvhLog,
                    history_head: head.clone(),
                    witnesses: vec![],
                    witness_proofs_digest: Hash::new(
                        canonical_sha256(&Vec::<serde_json::Value>::new()).unwrap(),
                    )
                    .unwrap(),
                }],
            },
            log_entries: entries.to_vec(),
            witness_records: vec![],
        };
        let rev = CurrentRevision {
            commit_id: StreamCommitId::from_digest([94; 32]),
            stream_position: 4,
        };
        let unsigned = json!({
            "expected_manager_commit_id":rev.commit_id,"expected_control_commit_id":rev.commit_id,
            "expected_device_generation_commit_id":rev.commit_id,"expected_generation":1,"new_generation":2,
            "new_service_id":project_did_to_core_id(&service_did).unwrap(),
            "new_registration_ref":creation.registration_ref,
            "management_authorization_ref":creation.creation_authorization_ref,
            "next_resolution":{"did":did,"version_id":terminal["versionId"],"method_history_head":head},
            "method_history_evidence":evidence,
            "next_content_backup_recipient":{"key_agreement_ref":format!("{did}#content-backup"),
                "hpke_suite":"ak.hpke_x25519_aead_chacha20poly1305.v1","public_key_base64url":arkret_canonical::base64url_encode([10;32])},
            "content_backup_inventory_digest":arkret_canonical::sha256_digest(b"manager-successor unit test archive cut; not a storage acceptance"),
            "content_backup_handover_digest":arkret_canonical::sha256_digest(b"manager-successor unit test private transfer commitment; not a durable import"),
        });
        let mut transcript = unsigned.clone();
        transcript["actor_id"] = json!(creation.actor_id);
        transcript["applet_id"] = json!(creation.applet_id);
        let transcript: RealmActorManagerAcceptanceTranscript =
            serde_json::from_value(transcript).unwrap();
        let mut signed = unsigned;
        signed["new_service_signature"] = json!(
            sign_detached_object(
                &transcript,
                DetachedSignatureContext::RealmActorManagerAcceptance,
                service_method.clone(),
                start + chrono::Duration::seconds(4),
                &SigningKey::from_bytes(&[56; 32]),
            )
            .unwrap()
        );
        serde_json::from_value::<RealmActorManagerChangePayload>(signed).unwrap()
    };
    let payload = payload_for(&entries);
    let verify = |payload: &RealmActorManagerChangePayload| {
        arkret_identity::verify_realm_actor_manager_successor(
            &creation.actor_id,
            &creation.applet_id,
            &binding,
            &current,
            &creation.control_method_kid,
            payload,
            &service,
            start + chrono::Duration::seconds(5),
        )
    };
    verify(&payload).unwrap();
    assert!(
        verify(&payload_for(&transition)).is_err(),
        "old holder transition alone is insufficient"
    );
    let mut bad = payload.clone();
    bad.management_authorization_ref =
        GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [95; 32]));
    assert!(
        verify(&bad).is_err(),
        "Service acceptance binds the exact governance permission"
    );
    bad = payload.clone();
    bad.new_generation = 3;
    assert!(verify(&bad).is_err());
    bad = payload;
    bad.new_service_id = creation.service_id.clone();
    assert!(verify(&bad).is_err());
    let mut old_retained = state;
    old_retained["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"id":format!("{did}#old-key-alias"),"type":"Multikey","controller":did,
            "publicKeyMultibase":multibase(33)}),
        );
    append(&mut entries, &old_retained, 48, 49, 4);
    assert!(
        verify(&payload_for(&entries)).is_err(),
        "old key aliases must also be removed"
    );
}

#[test]
fn creation_recipient_requires_original_key_agreement_even_with_valid_control_signature() {
    let (candidate, _) = candidate();
    let at = candidate.control_signature.created_at;
    arkret_identity::verify_realm_actor_initial_resolution(&candidate, at).unwrap();
    let document: DidDocument = serde_json::from_value(
        candidate.method_history_evidence.webvh_material().1[0]["state"].clone(),
    )
    .unwrap();
    assert_eq!(
        arkret_identity::realm_actor_content_backup_recipient_from_document(
            &document,
            &candidate
                .recovery
                .content_backup_recipient
                .key_agreement_ref
        )
        .unwrap(),
        candidate.recovery.content_backup_recipient
    );
    assert!(
        arkret_identity::realm_actor_content_backup_recipient_from_document(
            &document,
            &candidate.control_method_kid
        )
        .is_err()
    );
    arkret_identity::validate_realm_actor_content_backup_recipient(
        &document,
        &candidate.recovery.content_backup_recipient,
    )
    .unwrap();
    arkret_identity::validate_realm_actor_content_backup_recipient_for_actor(
        &candidate.actor_id,
        &candidate.recovery.content_backup_recipient,
        &document,
    )
    .unwrap();
    let mut other = candidate.actor_id.as_realm_actor_id().unwrap().clone();
    other.principal_id = DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert!(
        arkret_identity::validate_realm_actor_content_backup_recipient_for_actor(
            &ActorId::realm(other),
            &candidate.recovery.content_backup_recipient,
            &document,
        )
        .is_err()
    );
    assert!(
        arkret_identity::validate_realm_actor_content_backup_recipient_for_actor(
            &ActorId::service(project_did_to_core_id(&document.id).unwrap()),
            &candidate.recovery.content_backup_recipient,
            &document,
        )
        .is_err()
    );
    for change in 0..3 {
        let mut changed = candidate.clone();
        match change {
            0 => {
                changed
                    .recovery
                    .content_backup_recipient
                    .public_key_base64url = arkret_canonical::base64url_encode([0; 32])
            }
            1 => {
                changed
                    .recovery
                    .content_backup_recipient
                    .public_key_base64url = serde_json::from_str::<serde_json::Value>(include_str!(
                    "../../../../arkret/spec/v1/artifacts/fixtures/realm-actor-content-backup-fixture.json"
                )).unwrap()["next_recipient"]["public_key_base64url"].as_str().unwrap().to_owned()
            }
            _ => {
                changed.recovery.content_backup_recipient.key_agreement_ref =
                    changed.control_method_kid.clone()
            }
        }
        changed.control_signature = sign_detached_object(
            &changed.creation_transcript(),
            DetachedSignatureContext::RealmActorCreation,
            changed.control_method_kid.clone(),
            at,
            &SigningKey::from_bytes(&[33; 32]),
        )
        .unwrap();
        assert!(arkret_identity::verify_realm_actor_initial_resolution(&changed, at).is_err());
    }
    let mut missing = serde_json::to_value(&candidate).unwrap();
    missing["recovery"]
        .as_object_mut()
        .unwrap()
        .remove("content_backup_recipient");
    assert!(serde_json::from_value::<RealmActorCreatePayload>(missing).is_err());
    let mut null = serde_json::to_value(&candidate).unwrap();
    null["recovery"]["content_backup_recipient"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<RealmActorCreatePayload>(null).is_err());
}

#[test]
fn creation_uses_real_independent_webvh_history_and_control_proof() {
    let (candidate, signer) = candidate();
    let at = candidate.control_signature.created_at;
    let event =
        arkret::author_realm_actor_create(candidate.clone(), DigestSuite::Sha256, at, &signer)
            .unwrap();
    assert_eq!(event.kind, EventKind::RealmActorCreate);
    assert_eq!(event.actor_id, ActorId::service(candidate.service_id));
    assert!(matches!(event.scope_ref, ScopeRef::RealmControl { .. }));
    assert!(event.executed_by.is_none());
    assert_eq!(event.applet_id, Some(candidate.applet_id));
    assert!(event.authorization_ref.is_some());
}

#[test]
fn creation_rejects_changed_actor_scope_proof_and_native_history() {
    let (candidate, signer) = candidate();
    let at = candidate.control_signature.created_at;
    let mut altered = candidate.clone();
    altered.request_id = "ak:request:01904100-0000-7000-8000-aaaaaaaaaaab"
        .parse()
        .unwrap();
    assert!(arkret::author_realm_actor_create(altered, DigestSuite::Sha256, at, &signer).is_err());
    let mut altered = candidate.clone();
    altered.creation_scope = ScopeRef::Realm {
        realm_id: RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [98; 32])),
    };
    assert!(arkret::author_realm_actor_create(altered, DigestSuite::Sha256, at, &signer).is_err());
    let mut altered = candidate.clone();
    altered.control_signature.context = DetachedSignatureContext::RealmActorControlAcceptance;
    assert!(arkret::author_realm_actor_create(altered, DigestSuite::Sha256, at, &signer).is_err());
    assert!(
        arkret::author_realm_actor_create(
            candidate.clone(),
            DigestSuite::Sha256,
            candidate.expires_at,
            &signer
        )
        .is_err()
    );
    let mut value = serde_json::to_value(candidate).unwrap();
    value["method_history_evidence"]["log_entries"][0]["state"]["id"] =
        json!("did:web:other.example");
    let altered = serde_json::from_value(value).unwrap();
    assert!(arkret::author_realm_actor_create(altered, DigestSuite::Sha256, at, &signer).is_err());
}

#[test]
fn management_review_is_bound_to_the_exact_service_candidate_and_business_scope() {
    use arkret_models_integration::{ManagementReviewRequestBody, ManagementReviewTarget};
    let (candidate, signer) = candidate();
    let event = arkret::author_realm_actor_create(
        candidate.clone(),
        DigestSuite::Sha256,
        candidate.control_signature.created_at,
        &signer,
    )
    .unwrap();
    let mut review = ManagementReviewRequestBody {
        configuration_ref: None,
        request_id: "0123456789012345678901".into(),
        effective_scope: candidate.creation_scope,
        management_operation: ManagementOperation::MapGhost,
        requester_actor_id: event.actor_id.clone(),
        target: ManagementReviewTarget::Event {
            event: Box::new(event),
        },
    };
    review.validate().unwrap();
    let without_configuration = review.canonical_intent_digest().unwrap();
    review.configuration_ref = Some(AppletConfigurationRef {
        request_id: "ak:request:01904100-0000-7000-8000-bbbbbbbbbbbb"
            .parse()
            .unwrap(),
        intent_digest: Hash::new(format!("sha256:{}", "11".repeat(32))).unwrap(),
    });
    assert_ne!(
        without_configuration,
        review.canonical_intent_digest().unwrap()
    );
    let bound = review.canonical_intent_digest().unwrap();
    let mut wire = serde_json::to_value(&review).unwrap();
    assert_eq!(
        serde_json::from_value::<ManagementReviewRequestBody>(wire.clone())
            .unwrap()
            .canonical_intent_digest()
            .unwrap(),
        bound
    );
    wire["configuration_ref"]["login_token"] = json!("forbidden");
    assert!(serde_json::from_value::<ManagementReviewRequestBody>(wire).is_err());
    let mut wire = serde_json::to_value(&review).unwrap();
    wire["configuration_ref"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<ManagementReviewRequestBody>(wire).is_err());
    let original = review.target.canonical_target_digest().unwrap();
    let ManagementReviewTarget::Event { event } = &mut review.target;
    event.authorization_ref =
        Some(GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [90; 32])).into());
    assert!(review.validate().is_err());
    assert_ne!(original, review.target.canonical_target_digest().unwrap());
}
#[test]
fn recovery_service_originals_verify_without_business_grants_and_bind_all_sources() {
    use arkret_event_draft::TypedEventDraft;
    use arkret_models_collaboration::authority_commit::{
        HistoricalProducerSignerFact, RealmRecoveryServiceHistoricalSignerFact,
    };
    use arkret_signatures::{SignEventOptions, sign_event};
    let fixture: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../../arkret/spec/v1/artifacts/fixtures/realm-actor-signature-kat-fixture.json",
        ))
        .unwrap(),
    )
    .unwrap();
    let case = &fixture["cases"][4];
    let mut begin = case["unsigned_projection"]["payload_without_control_signature"].clone();
    begin["control_signature"] = case["signature"].clone();
    let begin: RealmActorRecoveryBeginPayload = serde_json::from_value(begin).unwrap();
    let (creation, signer) = candidate();
    let actor = ActorId::service(creation.service_id.clone());
    let realm_id = begin
        .target_actor_id
        .as_realm_actor_id()
        .unwrap()
        .realm_id
        .clone();
    let scope = ScopeRef::RealmControl { realm_id };
    for reset in [false, true] {
        let intent = if reset {
            TypedEventDraft::<event_spec::RealmActorControlReset>::new(
                scope.clone(),
                actor.clone(),
                RealmActorControlResetPayload {
                    target_actor_id: begin.target_actor_id.clone(),
                    recovery_begin_ref: begin.recovery_ref.clone(),
                    expected_recovery_commit_id: begin.recovery_ref.commit_id.clone(),
                    expected_manager_commit_id: begin.manager_ref.commit_id.clone(),
                    expected_control_commit_id: begin.expected_control_commit_id.clone(),
                    expected_device_generation_commit_id: begin
                        .expected_device_generation_commit_id
                        .clone(),
                    published_method_history_evidence: creation.method_history_evidence.clone(),
                },
            )
            .unwrap()
            .with_applet_id(creation.applet_id.clone())
            .into_intent(creation.control_signature.created_at)
            .unwrap()
        } else {
            TypedEventDraft::<event_spec::RealmActorRecoveryBegin>::new(
                scope.clone(),
                actor.clone(),
                begin.clone(),
            )
            .unwrap()
            .with_applet_id(creation.applet_id.clone())
            .into_intent(creation.control_signature.created_at)
            .unwrap()
        };
        let mut authored = intent
            .author_with_digest_suite(DigestSuite::Sha256)
            .unwrap();
        sign_event(
            &mut authored,
            &signer,
            SignEventOptions::new().with_created_at(creation.control_signature.created_at),
        )
        .unwrap();
        let event = authored.into_event();
        assert!(event.authorization_ref.is_none());
        let original:RealmRecoveryServiceHistoricalSignerFact=serde_json::from_value(json!({
            "kind":"realm_recovery_service", "event_id":event.event_id, "actor_id":actor,
            "target_actor_id":begin.target_actor_id,"verification_method":event.producer_proof.as_ref().unwrap().verification_method,
            "public_key_base64url":arkret_canonical::base64url_encode(SigningKey::from_bytes(&[34;32]).verifying_key().as_bytes()),
            "accepted_at":format_timestamp_canonical(creation.control_signature.created_at),"applet_id":creation.applet_id,
            "registration_epoch":Hash::new(canonical_sha256(&"registration").unwrap()).unwrap(),
            "registration_ref":begin.manager_ref,"manager_ref":begin.manager_ref,"recovery_ref":begin.recovery_ref
        })).unwrap();
        let verify = |f: RealmRecoveryServiceHistoricalSignerFact| {
            arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
                &event,
                &HistoricalProducerSignerFact::RealmRecoveryService(f),
                DigestSuite::Sha256,
            )
        };
        verify(original.clone()).unwrap();
        let mut bad = original.clone();
        bad.recovery_ref.stream_position += 1;
        assert!(verify(bad).is_err());
        let mut bad = original.clone();
        bad.manager_ref.commit_id = StreamCommitId::from_digest([91; 32]);
        assert!(verify(bad).is_err());
        let mut bad = original.clone();
        bad.actor_id = begin.target_actor_id.clone();
        assert!(verify(bad).is_err());
        let mut bad = original.clone();
        bad.public_key_base64url = Base64UrlString::new(arkret_canonical::base64url_encode(
            SigningKey::from_bytes(&[35; 32]).verifying_key().as_bytes(),
        ))
        .unwrap();
        assert!(verify(bad).is_err());
        let original_digest = original.digest().unwrap();
        let mut changed_registration = original;
        changed_registration.registration_ref.stream_position += 1;
        assert_ne!(original_digest, changed_registration.digest().unwrap());
    }
}
fn recovery_plan() -> (
    RealmActorCreatePayload,
    RealmActorRecoveryBeginPayload,
    AppletManagedActorMethodHistoryEvidence,
) {
    let (creation, _) = candidate();
    let at = creation.control_signature.created_at + chrono::Duration::seconds(1);
    let (_, previous, _) = creation.method_history_evidence.webvh_material();
    let next_control = SigningKey::from_bytes(&[44; 32]);
    let next_update = SigningKey::from_bytes(&[45; 32]);
    let next_method = DidUrl::new(format!(
        "{}#recovered-controller",
        creation.initial_resolution.did
    ))
    .unwrap();
    let state = json!({
        "@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/multikey/v1"],
        "id":creation.initial_resolution.did,
        "verificationMethod":[{"id":next_method,"type":"Multikey","controller":creation.initial_resolution.did,
            "publicKeyMultibase":arkret_canonical::ed25519_pubkey_to_did_key_multibase(next_control.verifying_key().as_bytes())}],
        "assertionMethod":[next_method], "authentication":[next_method]
    });
    let update = arkret_signatures::webvh::prepare_service_rotation(
        &arkret_signatures::webvh::ServiceRotationInput {
            did: creation.initial_resolution.did.as_str(),
            previous_entries: previous,
            state: &state,
            current_update_seed: &[32; 32],
            next_update_public_key_multibase:
                &arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                    next_update.verifying_key().as_bytes(),
                ),
            version_created_at: at,
        },
    )
    .unwrap();
    let mut entries = previous.to_vec();
    entries.push(update.log_entry);
    let head = canonical_sha256(entries.last().unwrap()).unwrap();
    let resolution = ResolutionCommitment {
        did: creation.initial_resolution.did.clone(),
        method_history_head: head.clone(),
        version_id: update.version_id.clone(),
    };
    let realm = creation
        .actor_id
        .as_realm_actor_id()
        .unwrap()
        .realm_id
        .clone();
    let source = CommittedEventRef {
        event_id: EventId::from_digest(DigestSuite::Sha256, [70; 32]),
        commit_id: StreamCommitId::from_digest([71; 32]),
        stream_ref: StreamRef::RealmControl { realm_id: realm },
        stream_position: 0,
    };
    let revision = CurrentRevision {
        commit_id: source.commit_id.clone(),
        stream_position: 0,
    };
    let mut value = json!({
        "target_actor_id":creation.actor_id,"request_id":"ak:request:01904100-0000-7000-8000-aaaaaaaaaaaa",
        "manager_ref":source,"recovery_ref":source,"expected_control_commit_id":revision.commit_id,
        "expected_owner_status_commit_id":revision.commit_id,"expected_governance_status_commit_id":revision.commit_id,
        "expected_device_generation_commit_id":revision.commit_id,"expected_generation":1,"new_generation":2,
        "replaces_recovery_ref":null,"next_resolution":resolution,
        "method_history_evidence":{"log_entries":entries,"witness_records":[]},
        "next_control_method_kid":next_method,"expires_at":"2026-10-20T00:10:00.000Z"
    });
    let transcript:RealmActorRecoveryAcceptanceTranscript=serde_json::from_value(json!({"applet_id":creation.applet_id,"service_id":creation.service_id,"payload_without_control_signature":value})).unwrap();
    value["control_signature"] = json!(
        sign_detached_object(
            &transcript,
            DetachedSignatureContext::RealmActorRecoveryAcceptance,
            next_method,
            at,
            &next_control
        )
        .unwrap()
    );
    let document: DidDocument = serde_json::from_value(state).unwrap();
    let published = ResolutionMethodHistoryEvidence::WebvhLog {
        boundary: ResolutionMethodEvidenceBoundary {
            from_method_history_head: creation.initial_resolution.method_history_head.clone(),
            from_version_id: creation.initial_resolution.version_id.clone(),
            to_method_history_head: head.clone(),
            to_version_id: update.version_id,
        },
        evidence: DidBindingEvidenceReceipt {
            kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
            method: "webvh".into(),
            document_digest: normalized_did_document_digest(&document).unwrap(),
            method_proofs: vec![DidBindingMethodProof {
                kind: DidBindingMethodProofKind::WebvhLog,
                history_head: head,
                witnesses: vec![],
                witness_proofs_digest: Hash::new(
                    canonical_sha256(&Vec::<serde_json::Value>::new()).unwrap(),
                )
                .unwrap(),
            }],
        },
        log_entries: entries,
        witness_records: vec![],
    };
    let published: AppletManagedActorMethodHistoryEvidence =
        serde_json::from_value(json!(published)).unwrap();
    (creation, serde_json::from_value(value).unwrap(), published)
}

#[test]
fn recovery_verifies_native_successor_without_old_control_signature_and_finishes_after_intent_expiry()
 {
    let (creation, plan, published) = recovery_plan();
    let current = PrincipalResolutionProjection {
        did: creation.initial_resolution.did.clone(),
        method_history_head: creation.initial_resolution.method_history_head.clone(),
        version_id: creation.initial_resolution.version_id.clone(),
        resolution_event_ref: EventId::from_digest(DigestSuite::Sha256, [70; 32]).to_string(),
        updated_at: creation.control_signature.created_at,
    };
    let at = plan.control_signature.created_at;
    arkret_identity::verify_realm_actor_recovery_plan(
        &creation.applet_id,
        &creation.service_id,
        &current,
        &creation.control_method_kid,
        &plan,
        at,
        at,
    )
    .unwrap();
    arkret_identity::verify_realm_actor_recovery_publication(
        &plan,
        &published,
        plan.expires_at + chrono::Duration::days(2),
    )
    .unwrap();
    let mut wrong = plan.clone();
    wrong.request_id = "ak:request:01904100-0000-7000-8000-aaaaaaaaaaab"
        .parse()
        .unwrap();
    assert!(
        arkret_identity::verify_realm_actor_recovery_plan(
            &creation.applet_id,
            &creation.service_id,
            &current,
            &creation.control_method_kid,
            &wrong,
            at,
            at
        )
        .is_err()
    );
    let mut wrong = plan.clone();
    wrong.method_history_evidence.log_entries[1]["state"]["authentication"] = json!([]);
    assert!(
        arkret_identity::verify_realm_actor_recovery_plan(
            &creation.applet_id,
            &creation.service_id,
            &current,
            &creation.control_method_kid,
            &wrong,
            at,
            at
        )
        .is_err()
    );
    let mut wrong = current;
    wrong.method_history_head = canonical_sha256(&"fork").unwrap();
    assert!(
        arkret_identity::verify_realm_actor_recovery_plan(
            &creation.applet_id,
            &creation.service_id,
            &wrong,
            &creation.control_method_kid,
            &plan,
            at,
            at
        )
        .is_err()
    );
    assert!(
        arkret_identity::verify_realm_actor_recovery_publication(
            &plan,
            &creation.method_history_evidence,
            at
        )
        .is_err()
    );
}

#[test]
fn private_current_writer_rejects_another_subject_selector_and_gate() {
    let (candidate, signer) = candidate();
    let at = "2026-10-20T00:00:00.000Z".parse().unwrap();
    let event =
        arkret::author_realm_actor_create(candidate.clone(), DigestSuite::Sha256, at, &signer)
            .unwrap();
    let selector = CurrentSelector::RealmActorRecovery {
        actor_id: candidate.actor_id.clone(),
    };
    validate_realm_actor_current_writer(&selector, &event).unwrap();
    let mut wrong = event.clone();
    wrong.kind = EventKind::ProfileCreate;
    assert!(validate_realm_actor_current_writer(&selector, &wrong).is_err());
    let mut wrong = event.clone();
    wrong.payload.insert(
        "actor_id".into(),
        json!(ActorId::service(candidate.service_id.clone())),
    );
    assert!(validate_realm_actor_current_writer(&selector, &wrong).is_err());
    let mut update = event;
    update.kind = EventKind::RealmActorStatusSet;
    update.payload = serde_json::from_value(json!({
        "target_actor_id": candidate.actor_id, "gate":"governance", "state":"paused",
        "expected_commit_id":StreamCommitId::from_digest([61;32])
    }))
    .unwrap();
    let governance = CurrentSelector::RealmActorStatus {
        actor_id: candidate.actor_id.clone(),
        gate: RealmActorStatusGate::Governance,
    };
    let owner = CurrentSelector::RealmActorStatus {
        actor_id: candidate.actor_id,
        gate: RealmActorStatusGate::Owner,
    };
    validate_realm_actor_current_writer(&governance, &update).unwrap();
    assert!(validate_realm_actor_current_writer(&owner, &update).is_err());
    assert!(validate_realm_actor_current_writer(&selector, &update).is_err());
    update.payload.insert("state".into(), json!("retired"));
    validate_realm_actor_current_writer(&selector, &update).unwrap();
}

#[test]
fn private_current_material_requires_exact_original_source_coordinates() {
    let fixture: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../../arkret/spec/v1/artifacts/fixtures/realm-actor-signature-kat-fixture.json",
        ))
        .unwrap(),
    )
    .unwrap();
    let case = &fixture["cases"][3];
    let mut value = case["unsigned_projection"].clone();
    value["signature"] = case["signature"].clone();
    let material: RealmActorMaterialResponseBody = serde_json::from_value(value.clone()).unwrap();
    material.validate().unwrap();
    let mut missing = value.clone();
    missing["material"]["entries"][0]
        .as_object_mut()
        .unwrap()
        .remove("source_ref");
    assert!(serde_json::from_value::<RealmActorMaterialResponseBody>(missing).is_err());
    for field in ["commit_id", "stream_position", "stream_ref"] {
        let mut wrong = value.clone();
        let source = &mut wrong["material"]["entries"][0]["source_ref"];
        match field {
            "commit_id" => {
                source[field] = json!(format!(
                    "ak:stream_commit:A{}",
                    arkret_canonical::base64url_encode([91u8; 32])
                ))
            }
            "stream_position" => source[field] = json!(99),
            _ => {
                source[field]["realm_id"] = json!(format!(
                    "ak:realm:A{}",
                    arkret_canonical::base64url_encode([91u8; 32])
                ))
            }
        }
        let wrong: RealmActorMaterialResponseBody = serde_json::from_value(wrong).unwrap();
        assert!(wrong.validate().is_err(), "{field}");
    }
}

#[test]
fn private_current_writer_accepts_only_the_exact_native_series_writer() {
    // The positive Event is the unchanged, signed official KAT original.
    // Mutations below test this pure writer/selector check, not a claim that
    // mutated signatures or first admissions remain cryptographically valid.
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/realm-actor-content-backup-fixture.json",
    )
    .unwrap();
    let event: Event = serde_json::from_value(
        fixture["archive_inventory"]["entries"][2]["source"]["event"].clone(),
    )
    .unwrap();
    let selector: CurrentSelector =
        serde_json::from_value(fixture["native_current"]["selector"].clone()).unwrap();
    let CurrentSelector::RealmActorKeyBackupActiveSeries {
        actor_id,
        effective_scope,
        backup_kind,
    } = &selector
    else {
        panic!("official native series selector required");
    };
    assert!(matches!(event.actor_id, ActorId::Service { .. }));
    assert_eq!(event.kind, EventKind::KeyBackupActiveSeries);
    assert_eq!(*backup_kind, RealmActorBackupKind::SecretStorage);
    assert_ne!(
        &event.actor_id, actor_id,
        "the Service writer is not the Realm actor subject"
    );
    validate_realm_actor_current_writer(&selector, &event).unwrap();

    let mut other_actor = actor_id.as_realm_actor_id().unwrap().clone();
    let (other_candidate, _) = candidate();
    other_actor.principal_id = other_candidate
        .actor_id
        .as_realm_actor_id()
        .unwrap()
        .principal_id
        .clone();
    assert_ne!(&other_actor, actor_id.as_realm_actor_id().unwrap());
    let other_actor = ActorId::Realm {
        realm_actor_id: other_actor,
    };
    let wrong_actor = CurrentSelector::RealmActorKeyBackupActiveSeries {
        actor_id: other_actor.clone(),
        effective_scope: effective_scope.clone(),
        backup_kind: *backup_kind,
    };
    assert!(validate_realm_actor_current_writer(&wrong_actor, &event).is_err());
    let wrong_scope = CurrentSelector::RealmActorKeyBackupActiveSeries {
        actor_id: actor_id.clone(),
        effective_scope: ScopeRef::Realm {
            realm_id: RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [92; 32])),
        },
        backup_kind: *backup_kind,
    };
    assert!(validate_realm_actor_current_writer(&wrong_scope, &event).is_err());
    let mut wrong = event.clone();
    wrong.payload.insert("actor_id".into(), json!(other_actor));
    assert!(validate_realm_actor_current_writer(&selector, &wrong).is_err());
    let mut wrong = event.clone();
    wrong.scope_ref = effective_scope.clone();
    assert!(validate_realm_actor_current_writer(&selector, &wrong).is_err());
    let mut wrong = event.clone();
    wrong.scope_ref = ScopeRef::RealmControl {
        realm_id: RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [93; 32])),
    };
    assert!(validate_realm_actor_current_writer(&selector, &wrong).is_err());
    let mut wrong = event.clone();
    wrong.kind = EventKind::RealmActorRecoverySet;
    assert!(validate_realm_actor_current_writer(&selector, &wrong).is_err());
    let unrelated = CurrentSelector::RealmActorRecovery {
        actor_id: actor_id.clone(),
    };
    assert!(validate_realm_actor_current_writer(&unrelated, &event).is_err());

    let account = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:account.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    for non_service in [actor_id.clone(), account] {
        let mut wrong = event.clone();
        wrong.actor_id = non_service;
        assert!(validate_realm_actor_current_writer(&selector, &wrong).is_err());
    }
    let mut wrong = event.clone();
    wrong.executed_by = Some(event.actor_id.clone());
    assert!(validate_realm_actor_current_writer(&selector, &wrong).is_err());
    let mut wrong = event.clone();
    wrong.authorization_ref = Some(GrantId::from_event_id(&event.event_id).into());
    assert!(validate_realm_actor_current_writer(&selector, &wrong).is_err());

    for field in [
        "effective_scope",
        "manager_ref",
        "recovery_ref",
        "recipient_ref",
    ] {
        let mut wrong = event.clone();
        wrong.payload.remove(field);
        assert!(
            validate_realm_actor_current_writer(&selector, &wrong).is_err(),
            "missing {field}"
        );
    }
    let mut wrong = event;
    wrong
        .payload
        .insert("backup_kind".into(), json!("unsupported"));
    assert!(validate_realm_actor_current_writer(&selector, &wrong).is_err());
    let mut wrong_selector = fixture["native_current"]["selector"].clone();
    wrong_selector["backup_kind"] = json!("unsupported");
    assert!(
        serde_json::from_value::<CurrentSelector>(wrong_selector).is_err(),
        "the closed selector has only the registered secret_storage class"
    );
}
