use arkret_canonical::Timestamp;
use arkret_identity::{
    build_authenticated_webvh_service_resolution, verify_authenticated_service_resolution_history,
    verify_current_service_resolution, verify_service_resolution_floor,
};
use arkret_models_identity::service_identity::CanonicalServiceUrl;
use arkret_models_identity::{
    AuthenticatedServiceResolution, DidBindingEvidenceKind, DidBindingEvidenceReceipt,
    ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence, ServiceMethodState,
    W3cDidDocument,
};
use arkret_signatures::webvh::{
    ServiceInceptionInput, ServiceRotationInput, prepare_service_inception_with_did_key_seed,
    prepare_service_rotation,
};
use arkret_wire::Did;
use jiff::SignedDuration;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::json;

fn now() -> Timestamp {
    "2026-09-08T00:00:00Z".parse().unwrap()
}
fn key(seed: &[u8; 32]) -> String {
    arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .as_bytes(),
    )
}
fn fixture() -> (
    AuthenticatedServiceResolution,
    AuthenticatedServiceResolution,
) {
    let mut rng = ChaCha20Rng::from_seed([42; 32]);
    let registration = CanonicalServiceUrl::new("https://old.example/").unwrap();

    let inception = prepare_service_inception_with_did_key_seed(
        &mut rng,
        &ServiceInceptionInput {
            principal_endpoint: &registration.as_url(),
            local_id: "service",
            also_known_as: &[],
            version_created_at: now(),
            did_key_fragment: None,
        },
        &[41; 32],
    )
    .unwrap();
    let did = Did::new(inception.did.clone()).unwrap();
    let service_id = arkret_wire::project_did_to_core_id(&did).unwrap();
    let mut logs = vec![inception.log_entry.clone()];
    let original = build_authenticated_webvh_service_resolution(
        service_id.clone(),
        "station".to_owned(),
        serde_json::from_value(logs[0]["state"].clone()).unwrap(),
        logs.clone(),
        vec![],
        now(),
    )
    .unwrap();
    let mut state = logs[0]["state"].clone();
    state["service"][0]["serviceEndpoint"] = json!("https://middle.example/");
    state["verificationMethod"][0]["publicKeyMultibase"] = json!(key(&[42; 32]));
    let next = prepare_service_rotation(&ServiceRotationInput {
        did: did.as_str(),
        previous_entries: &logs,
        state: &state,
        current_update_seed: &inception.next_update_key_seed,
        next_update_public_key_multibase: &key(&[43; 32]),
        version_created_at: now() + SignedDuration::from_secs(1),
    })
    .unwrap();
    logs.push(next.log_entry);
    state["service"][0]["serviceEndpoint"] = json!("https://new.example/");
    let next = prepare_service_rotation(&ServiceRotationInput {
        did: did.as_str(),
        previous_entries: &logs,
        state: &state,
        current_update_seed: &[43; 32],
        next_update_public_key_multibase: &key(&[44; 32]),
        version_created_at: now() + SignedDuration::from_secs(2),
    })
    .unwrap();
    logs.push(next.log_entry);
    let updated = build_authenticated_webvh_service_resolution(
        service_id,
        "station".to_owned(),
        serde_json::from_value(state).unwrap(),
        logs,
        vec![],
        now() + SignedDuration::from_hours((1) * 24),
    )
    .unwrap();
    (original, updated)
}

#[test]
fn station_history_pins_the_branch_and_checks_both_commit_cuts() {
    use arkret_identity::VerifiedStationHistory;
    use arkret_signatures::detached_object::sign_detached_object;
    use arkret_wire::{
        DetachedObjectSignature, DetachedSignatureContext, DidUrl, EventId, RealmId, StreamCommit,
        StreamCommitAuthorityRef, StreamCommitId, StreamRef,
    };
    let (old, new) = fixture();
    let id = old.service_id.clone();
    let initial = VerifiedStationHistory::verify(old, &id, now()).unwrap();
    let updated = VerifiedStationHistory::verify(new, &id, now()).unwrap();
    updated.require_commitment(&initial.commitment()).unwrap();
    assert!(initial.require_commitment(&updated.commitment()).is_err());
    let mut conflicting = updated.commitment();
    conflicting.method_history_head = initial.commitment().method_history_head;
    assert!(updated.require_commitment(&conflicting).is_err());
    let seal = |signed: i64, committed: i64, seed: u8| {
        let at = |ms| now() + SignedDuration::from_millis(ms);
        let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [9; 32]);
        let method = DidUrl::new(format!("{}#did-key-1", initial.commitment().did)).unwrap();
        let mut commit = StreamCommit {
            commit_id: StreamCommitId::from_digest([0; 32]),
            stream_ref: StreamRef::Realm {
                realm_id: RealmId::from_event_id(&event),
            },
            stream_position: 0,
            previous_commit_ref: None,
            event_ref: event.clone(),
            governance_generation: 0,
            authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(event),
            committed_at: at(committed),
            producer_signer_fact_digest: None,
            signature: DetachedObjectSignature {
                verification_method: method.clone(),
                created_at: at(signed),
                signature: arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap(),
            },
        };
        commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            commit.canonical_id_bytes().unwrap(),
        ));
        commit.signature = sign_detached_object(
            &arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap(),
            DetachedSignatureContext::StreamCommit,
            method,
            at(signed),
            &ed25519_dalek::SigningKey::from_bytes(&[seed; 32]),
        )
        .unwrap();
        commit
    };
    updated
        .verify_stream_commit(&seal(-30_000, 999, 41))
        .unwrap();
    updated.verify_stream_commit(&seal(1000, 2000, 42)).unwrap();
    assert!(initial.verify_stream_commit(&seal(1000, 1000, 42)).is_err());
    for invalid in [
        seal(-30_001, 0, 41),
        seal(999, 1000, 41),
        seal(1000, 999, 42),
        seal(1000, 1000, 41),
        seal(1000, 1000, 99),
    ] {
        assert!(updated.verify_stream_commit(&invalid).is_err());
    }
}
fn floor(resolution: &AuthenticatedServiceResolution) -> ServiceMethodState {
    let projection = resolution.projection().unwrap();
    ServiceMethodState {
        service_id: projection.service_id,
        service_kind: projection.service_kind,
        did: projection.did,
        method_history_head: projection.method_history_head,
        version_id: projection.version_id,
        verified_at: now(),
    }
}
fn current(resolution: &AuthenticatedServiceResolution) -> arkret_identity::ResolvedDid {
    let document = resolution.normalized_did_document.clone();
    let method_evidence = match &resolution.method_history_evidence {
        ResolutionMethodHistoryEvidence::WebvhLog {
            boundary, evidence, ..
        } => arkret_identity::MethodEvidence {
            proofs: vec![arkret_identity::DidBindingMethodProof {
                kind: arkret_identity::DidBindingMethodProofKind::WebvhLog,
                history_head: boundary.to_version_id.clone(),
                witnesses: vec![],
                witness_proofs_digest: evidence.method_proofs[0].witness_proofs_digest.clone(),
            }],
            history_head: Some(boundary.to_version_id.clone()),
            version_id: Some(boundary.to_version_id.clone()),
        },
        _ => arkret_identity::MethodEvidence::none(),
    };
    arkret_identity::ResolvedDid::new(document.to_w3c().unwrap(), method_evidence)
}
#[test]
fn offline_route_skips_updates_and_persists_only_native_state() {
    let (old, new) = fixture();
    let saved: ServiceMethodState =
        serde_json::from_slice(&serde_json::to_vec(&floor(&old)).unwrap()).unwrap();
    verify_service_resolution_floor(&new, &saved).unwrap();
    let route = verify_current_service_resolution(
        &new,
        &new.service_id,
        "station",
        &current(&new),
        now() + SignedDuration::from_hours((90) * 24),
    )
    .unwrap();
    assert_eq!(route.base_url, "https://new.example/");
    assert!(verify_service_resolution_floor(&old, &floor(&new)).is_err());
    assert!(
        verify_current_service_resolution(&old, &old.service_id, "station", &current(&new), now())
            .is_err()
    );
    verify_current_service_resolution(
        &old,
        &old.service_id,
        "station",
        &current(&old),
        now() + SignedDuration::from_hours((90) * 24),
    )
    .unwrap();
}
#[test]
fn missing_native_history_wrong_role_and_endpoint_tampering_are_rejected() {
    let (_, new) = fixture();
    assert!(
        verify_current_service_resolution(
            &new,
            &new.service_id,
            "push_gateway",
            &current(&new),
            now()
        )
        .is_err()
    );
    let mut missing = new.clone();
    if let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
        &mut missing.method_history_evidence
    {
        log_entries.remove(1);
    }
    assert!(
        verify_authenticated_service_resolution_history(&missing, &new.service_id, now()).is_err()
    );
    let mut altered = new.clone();
    let mut projection = serde_json::to_value(&altered.normalized_did_document).unwrap();
    projection["services"][0]["endpoint"] = json!("https://attacker.example/");
    altered.normalized_did_document = serde_json::from_value(projection).unwrap();
    assert!(
        verify_authenticated_service_resolution_history(&altered, &new.service_id, now()).is_err()
    );
}
fn web_resolution(endpoint: &str, kind: &str) -> AuthenticatedServiceResolution {
    let did = Did::new("did:web:station.example").unwrap();
    let document:W3cDidDocument=serde_json::from_value(json!({"id":did,"verificationMethod":[],"service":[{"id":format!("{did}#service"),"type":"ArkretService","service_kind":kind,"serviceEndpoint":endpoint}]})).unwrap();
    let digest = arkret_models_identity::normalized_did_document_digest(&document).unwrap();
    let version = format!(
        "synthetic-jcs-sha256:{}",
        digest.as_str().trim_start_matches("sha256:")
    );
    AuthenticatedServiceResolution {
        service_id: arkret_wire::project_did_to_core_id(&did).unwrap(),
        service_kind: kind.to_owned(),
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
    }
}
#[test]
fn did_web_endpoint_updates_do_not_claim_historical_authority() {
    let station = web_resolution("https://station.example/", "station");
    assert!(
        verify_current_service_resolution(
            &station,
            &station.service_id,
            "station",
            &current(&station),
            now()
        )
        .is_err()
    );
    let old = web_resolution("https://old.example/", "applet_service");
    let new = web_resolution("https://new.example/", "applet_service");
    verify_service_resolution_floor(&new, &floor(&old)).unwrap();
    verify_current_service_resolution(
        &new,
        &new.service_id,
        "applet_service",
        &current(&new),
        now(),
    )
    .unwrap();
    assert!(verify_authenticated_service_resolution_history(&new, &new.service_id, now()).is_err());
    let mut duplicate = new.clone();
    let mut projection = serde_json::to_value(&duplicate.normalized_did_document).unwrap();
    let entries = projection["services"].as_array_mut().unwrap();
    let mut other = entries[0].clone();
    other["uri"] = json!(format!("{}#other", new.normalized_did_document.id));
    entries.push(other);
    entries.sort_by_key(|entry| entry["uri"].as_str().unwrap().to_owned());
    duplicate.normalized_did_document = serde_json::from_value(projection).unwrap();
    if let ResolutionMethodHistoryEvidence::DidWebDocument { evidence, .. } =
        &mut duplicate.method_history_evidence
    {
        evidence.document_digest = arkret_models_identity::normalized_did_document_digest(
            &duplicate.normalized_did_document,
        )
        .unwrap();
    }
    assert!(duplicate.projection().is_err());
}

#[test]
fn portable_method_relocation_preserves_the_accepted_service_state() {
    use arkret_signatures::webvh::{WebvhRelocationInput, prepare_webvh_relocation};
    let (old, current) = fixture();
    let ResolutionMethodHistoryEvidence::WebvhLog {
        mut log_entries, ..
    } = current.method_history_evidence.clone()
    else {
        unreachable!()
    };
    let old_did = current.normalized_did_document.id.to_string();
    let scid = old_did.split(':').nth(2).unwrap();
    let target = format!("did:webvh:{scid}:moved.example:webvh:service");
    let mut state: serde_json::Value = serde_json::from_str(
        &serde_json::to_string(&log_entries.last().unwrap()["state"])
            .unwrap()
            .replace(&old_did, &target),
    )
    .unwrap();
    state["alsoKnownAs"] = json!([old_did]);
    let relocation = prepare_webvh_relocation(&WebvhRelocationInput {
        current_did: &old_did,
        target_did: &target,
        previous_entries: &log_entries,
        version_created_at: now() + SignedDuration::from_secs(3),
        current_update_seed: &[44; 32],
        next_update_public_key_multibase: &key(&[45; 32]),
        state: &state,
    })
    .unwrap();
    assert_eq!(relocation.webvh_operation.did.as_str(), target);
    assert_eq!(relocation.webvh_operation.operation["state"]["id"], target);
    log_entries.push(relocation.log_entry);
    let raw_log = log_entries
        .iter()
        .map(|entry| serde_json::to_string(entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        arkret_identity::discover_webvh_current_did(&current.service_id, raw_log.as_bytes())
            .unwrap()
            .as_str(),
        target
    );
    let moved = build_authenticated_webvh_service_resolution(
        current.service_id,
        "station".to_owned(),
        serde_json::from_value(state).unwrap(),
        log_entries,
        vec![],
        now() + SignedDuration::from_hours((1) * 24),
    )
    .unwrap();
    verify_service_resolution_floor(&moved, &floor(&old)).unwrap();
    assert_eq!(moved.projection().unwrap().did.as_str(), target);
    assert!(verify_service_resolution_floor(&old, &floor(&moved)).is_err());
}

#[test]
fn normalized_wire_roundtrip_retains_native_authority_and_rejects_raw_documents() {
    let (_, resolution) = fixture();
    let mut wire = serde_json::to_value(&resolution).unwrap();
    assert!(wire["normalized_did_document"].get("did").is_some());
    assert!(wire["normalized_did_document"].get("id").is_none());
    let parsed: AuthenticatedServiceResolution = serde_json::from_value(wire.clone()).unwrap();
    verify_current_service_resolution(
        &parsed,
        &resolution.service_id,
        "station",
        &current(&resolution),
        now(),
    )
    .unwrap();
    assert_eq!(
        parsed.projection().unwrap(),
        resolution.projection().unwrap()
    );
    let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
        &resolution.method_history_evidence
    else {
        unreachable!()
    };
    wire["normalized_did_document"] = log_entries.last().unwrap()["state"].clone();
    assert!(serde_json::from_value::<AuthenticatedServiceResolution>(wire).is_err());
    let mut stale_current = current(&resolution);
    stale_current.method_evidence.version_id = Some("99-different-native-entry".into());
    assert!(
        verify_current_service_resolution(
            &resolution,
            &resolution.service_id,
            "station",
            &stale_current,
            now()
        )
        .is_err()
    );
}

#[test]
fn independently_valid_native_forks_cannot_replace_an_accepted_branch() {
    let (_, current) = fixture();
    let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
        &current.method_history_evidence
    else {
        unreachable!()
    };
    let fork = |endpoint: &str, seed: &[u8; 32]| {
        let mut state = log_entries.last().unwrap()["state"].clone();
        state["service"][0]["serviceEndpoint"] = json!(endpoint);
        let next = prepare_service_rotation(&ServiceRotationInput {
            did: current.normalized_did_document.id.as_str(),
            previous_entries: log_entries,
            state: &state,
            current_update_seed: &[44; 32],
            next_update_public_key_multibase: &key(seed),
            version_created_at: now() + SignedDuration::from_secs(3),
        })
        .unwrap();
        let mut entries = log_entries.clone();
        entries.push(next.log_entry);
        build_authenticated_webvh_service_resolution(
            current.service_id.clone(),
            "station".to_owned(),
            serde_json::from_value(state).unwrap(),
            entries,
            vec![],
            now(),
        )
        .unwrap()
    };
    let accepted = fork("https://accepted.example/", &[46; 32]);
    let rival = fork("https://rival.example/", &[47; 32]);
    assert!(verify_service_resolution_floor(&rival, &floor(&accepted)).is_err());
}

#[test]
fn pcr_audit_binds_three_original_signed_commits_in_registration_order() {
    use arkret_identity::VerifiedStationHistory;
    use arkret_models_identity::{
        PrincipalResolutionAuditEvidence, PrincipalResolutionAuditRequestBody,
    };
    use arkret_signatures::detached_object::sign_detached_object;
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    use arkret_wire::{
        AccountId, AuthoredEvent, DetachedSignatureContext, DidUrl, RealmId, ScopeRef,
        StreamCommit, StreamCommitAuthorityRef, StreamCommitId,
    };
    let (resolution, _) = fixture();
    let account = AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        resolution.service_id.clone(),
    );
    let station = VerifiedStationHistory::verify(resolution, &account.station_id, now()).unwrap();
    let method = DidUrl::new(format!("{}#did-key-1", station.commitment().did)).unwrap();
    let author = Ed25519DetachedJwsSigner::from_seed(
        [17; 32],
        "did:web:alice.example#ak:device:019a0000-0000-7000-8000-000000000001",
    );
    // Exercise the audit envelope and Station signatures, not payload admission.
    let original = |kind: &str, scope, payload| {
        let event = arkret_wire::test_support::raw_event_at(
            kind,
            scope,
            account.principal_id.clone(),
            account.station_id.clone(),
            payload,
            now(),
        )
        .unwrap();
        let mut authored =
            AuthoredEvent::finalize_with_digest_suite(event, arkret_canonical::DigestSuite::Sha256)
                .unwrap();
        sign_event(
            &mut authored,
            &author,
            SignEventOptions::new().with_created_at(now()),
        )
        .unwrap();
        authored.into_event()
    };
    let template =
        arkret_schema_conformance::spec_json_artifact("fixtures/pcr-genesis-fixture.json").unwrap();
    let mut descriptor = template["founding_device_descriptor"].clone();
    let mut authorization = template["founding_authorize"]["payload"].clone();
    for target in [&mut descriptor, &mut authorization] {
        target["device_public_key_did"] = json!(format!("did:key:{}", key(&[17; 32])));
    }
    authorization["authorized_by"] = json!(account.principal_id);
    descriptor["founding_authorize_payload_digest"] =
        json!(arkret_canonical::canonical_sha256(&authorization).unwrap());
    let create = original(
        "ak.realm.create",
        ScopeRef::RealmGenesis,
        json!({"object":{"purpose":"principal_control","governance_station_id":account.station_id, "founding_device_descriptor": descriptor}}),
    );
    let realm = RealmId::from_event_id(&create.event_id);
    let authorize = original(
        "ak.device.authorize",
        ScopeRef::realm(realm.clone()),
        authorization,
    );
    let policy = original("ak.policy.set", ScopeRef::realm(realm.clone()), json!({}));
    let mut previous = None;
    let commits: [StreamCommit; 3] = std::array::from_fn(|i| {
        let event = [&create, &authorize, &policy][i];
        let mut commit = arkret_wire::test_support::structural_stream_commit_at(
            event,
            realm.clone(),
            i as u64,
            method.clone(),
            now(),
        );
        commit.previous_commit_ref = previous.take();
        commit.authority_ref =
            StreamCommitAuthorityRef::GenesisOrChangeEvent(create.event_id.clone());
        commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            commit.canonical_id_bytes().unwrap(),
        ));
        commit.signature = sign_detached_object(
            &arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap(),
            DetachedSignatureContext::StreamCommit,
            method.clone(),
            now(),
            &ed25519_dalek::SigningKey::from_bytes(&[41; 32]),
        )
        .unwrap();
        station.verify_stream_commit(&commit).unwrap();
        previous = Some(commit.commit_id.clone());
        commit
    });
    let audit = PrincipalResolutionAuditEvidence {
        account_id: account.clone(),
        principal_control_realm_id: realm,
        principal_genesis_event: create.clone(),
        founding_device_authorize_event: authorize,
        initial_recovery_policy_event: policy,
        accepted_commit: commits[0].clone(),
        genesis_commits: commits,
        current_resolution_event: create,
        predecessor_resolution_events: vec![],
        predecessor_resolution_commits: vec![],
        next_audit_cursor: None,
        has_more: false,
        method_history_evidence: None,
    };
    let mut request = PrincipalResolutionAuditRequestBody::new(account);
    audit.validate_for_request(&request).unwrap();
    let mut broken = audit.clone();
    broken.genesis_commits.swap(1, 2);
    assert!(broken.validate().is_err());
    let mut broken = audit.clone();
    broken.genesis_commits[2].signature = broken.genesis_commits[1].signature.clone();
    assert!(
        station
            .verify_stream_commit(&broken.genesis_commits[2])
            .is_err()
    );
    let mut broken = audit.clone();
    broken.genesis_commits[2].governance_generation = 1;
    assert!(broken.validate().is_err());
    request.account_id.principal_id = "ak:did_core:web:bob.example".parse().unwrap();
    assert!(audit.validate_for_request(&request).is_err());
}
