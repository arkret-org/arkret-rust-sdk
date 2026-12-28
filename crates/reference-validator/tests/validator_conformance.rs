//! Integration conformance tests for `arkret-reference-validator`.

use std::path::{Path, PathBuf};

use arkret_canonical::{
    DigestSuite, Timestamp, canonical_json_bytes, ed25519_pubkey_to_did_key_multibase,
    sha256_bytes, sha256_digest, unsigned_value,
};
use arkret_event_draft::TypedEventDraft;
use arkret_identifiers::{
    DidCoreId, EventId, GrantId, RealmId, RealmSnapshotId, StrandId, StreamCommitId,
};
use arkret_identity::RealmAuthorityKeyMap;
use arkret_models_collaboration::events_payloads::{
    ContentBlock, MessageCreatePayload, StrandCreatePayload, StrandPatchPayload,
};
use arkret_models_collaboration::objects::strand::Strand;
use arkret_models_kernel::governance::grant_constraint::{CapabilityGrant, CapabilitySubject};
use arkret_reference_validator::{
    AuthzEvaluationInput, AuthzFactsInput, CoreInteropRunConfig, EventTrustBoundary,
    EventVerificationOptions, ImplementationInteropReport, ObservedStreamState,
    REQUIRED_TIER_0_SUITES, ReducerStepStatus, ReferenceCoreReducer, ReferenceEventVerifier,
    ReferenceStreamCommitObserver, SnapshotVerificationOptions, StreamObservationStatus,
    SuiteExecutionReport, compute_tier_0_contract_digest, evaluate_authorization, evaluate_jcs,
    merge_implementation_reports, run_tier_0_core_interop, sign_core_interop_evidence,
    validate_typed_id, verify_core_fixtures, verify_core_interop_evidence,
    verify_snapshot_bundle_json,
};
use arkret_signatures::detached_object::sign_detached_object;
use arkret_signatures::{
    Ed25519DetachedJwsSigner, PublicKeyMaterial, SignEventOptions, sign_event,
};
use arkret_wire::{
    AccountId, ActorId, CommitStreamHead, DetachedSignatureContext, DidUrl, HistoryAccess, Patch,
    PatchOp, RetentionAndHistoryFloor, SchemaId, ScopeRef, SnapshotManifest, StreamCommit,
    StreamCommitAuthorityRef, StreamHistoryFloor, StreamRef, WireResourceSelector, event_spec,
};
use ed25519_dalek::SigningKey;
use serde_json::json;

fn spec_artifacts_dir() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .join("..")
        .join("..")
        .join("..")
        .join("arkret")
        .join("spec")
        .join("v1")
        .join("artifacts")
}

fn make_signed_commit(
    stream_ref: StreamRef,
    position: u64,
    prev: Option<StreamCommitId>,
    event_id: EventId,
    authority_ref: EventId,
    generation: u64,
    committed_at: Timestamp,
    station_method: &DidUrl,
    station_key: &SigningKey,
) -> StreamCommit {
    let placeholder_sig = arkret_wire::DetachedObjectSignature {
        verification_method: station_method.clone(),
        created_at: committed_at,
        signature: arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap(),
    };
    let mut draft = StreamCommit {
        commit_id: StreamCommitId::from_digest([0u8; 32]),
        stream_ref,
        stream_position: position,
        previous_commit_ref: prev,
        event_ref: event_id,
        governance_generation: generation,
        authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(authority_ref),
        producer_signer_fact_digest: None,
        committed_at,
        signature: placeholder_sig,
    };
    let id_bytes = draft.canonical_id_bytes().unwrap();
    draft.commit_id = StreamCommitId::from_digest(sha256_bytes(&id_bytes));
    let unsigned = unsigned_value(&draft, &["signature"]).unwrap();
    draft.signature = sign_detached_object(
        &unsigned,
        DetachedSignatureContext::StreamCommit,
        station_method.clone(),
        committed_at,
        station_key,
    )
    .unwrap();
    draft
}

#[test]
fn jcs_verifies_canonical_and_rejects_duplicate_keys_and_feff() {
    let ok = evaluate_jcs(br#"{"a":1,"b":2}"#, true, DigestSuite::Sha256);
    assert!(ok.canonical);
    assert!(ok.input_was_canonical);

    let non_canon = evaluate_jcs(br#"{ "b": 2, "a": 1 }"#, true, DigestSuite::Sha256);
    assert!(!non_canon.canonical);

    let normalized = evaluate_jcs(br#"{ "b": 2, "a": 1 }"#, false, DigestSuite::Sha256);
    assert!(normalized.canonical);
    assert!(!normalized.input_was_canonical);
    assert_eq!(
        normalized.canonical_json.as_deref(),
        Some(r#"{"a":1,"b":2}"#)
    );

    let dup = evaluate_jcs(br#"{"a":1,"a":2}"#, false, DigestSuite::Sha256);
    assert!(!dup.canonical);
    assert_eq!(dup.error_class.as_deref(), Some("duplicate_object_key"));

    let feff = evaluate_jcs(
        "{\"a\":\"\u{feff}x\"}".as_bytes(),
        false,
        DigestSuite::Sha256,
    );
    assert!(!feff.canonical);
}

#[test]
fn typed_id_checks_suite_header_and_pad_bit_bijection() {
    let valid_ev = EventId::from_digest(DigestSuite::Sha256, [0x11; 32]).to_string();
    let verdict = validate_typed_id(&valid_ev, Some("event"));
    assert!(verdict.valid);
    assert_eq!(verdict.digest_suite_code, Some(1));

    let bad_prefix = validate_typed_id(&valid_ev, Some("realm"));
    assert!(!bad_prefix.valid);

    let did_verdict = validate_typed_id("did:web:station.production.org", None);
    assert!(did_verdict.valid);
    assert_eq!(did_verdict.detected_kind.as_deref(), Some("did"));
}

#[test]
fn verify_event_enforces_three_stage_pipeline_and_test_material_policy() {
    let spec_dir = spec_artifacts_dir();
    let verifier = ReferenceEventVerifier::from_spec_artifacts(&spec_dir).unwrap();

    let realm_id = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x31; 32]));
    let strand_id = StrandId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x32; 32]));
    let fresh_key = SigningKey::from_bytes(&[0x77; 32]);
    let multibase = ed25519_pubkey_to_did_key_multibase(&fresh_key.verifying_key().to_bytes());
    let vm = format!("did:key:{multibase}#{multibase}");
    let actor = ActorId::account(AccountId::new(
        DidCoreId::new(format!("ak:did_core:key:{multibase}")).unwrap(),
        DidCoreId::new("ak:did_core:web:station.production.org").unwrap(),
    ));
    let ts = "2026-10-01T00:00:00.000Z".parse::<Timestamp>().unwrap();

    let mut authored = TypedEventDraft::<event_spec::MessageCreate>::new(
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        actor.clone(),
        MessageCreatePayload::with_content(
            strand_id.clone(),
            "discussion",
            ContentBlock::text("three-stage verified event"),
        ),
    )
    .unwrap()
    .author_with_digest_suite(ts, DigestSuite::Sha256)
    .unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::new(fresh_key, &vm),
        SignEventOptions::new().with_created_at(ts),
    )
    .unwrap();
    let jcs = canonical_json_bytes(authored.event()).unwrap();

    let formal = verifier.verify_event_bytes(&jcs, &EventVerificationOptions::default());
    assert!(formal.valid, "{formal:?}");
    assert_eq!(formal.trust_boundary, EventTrustBoundary::FormalProduction);

    // Published conformance private seed [0..32] must be rejected on formal path!
    let pub_seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let pub_key = SigningKey::from_bytes(&pub_seed);
    let pub_mb = ed25519_pubkey_to_did_key_multibase(&pub_key.verifying_key().to_bytes());
    let pub_vm = format!("did:key:{pub_mb}#{pub_mb}");
    let pub_actor = ActorId::account(AccountId::new(
        DidCoreId::new(format!("ak:did_core:key:{pub_mb}")).unwrap(),
        DidCoreId::new("ak:did_core:web:station.production.org").unwrap(),
    ));
    let mut pub_authored = TypedEventDraft::<event_spec::MessageCreate>::new(
        ScopeRef::Realm { realm_id },
        pub_actor,
        MessageCreatePayload::with_content(
            strand_id,
            "discussion",
            ContentBlock::text("signed with published fixture seed"),
        ),
    )
    .unwrap()
    .author_with_digest_suite(ts, DigestSuite::Sha256)
    .unwrap();
    sign_event(
        &mut pub_authored,
        &Ed25519DetachedJwsSigner::new(pub_key, &pub_vm),
        SignEventOptions::new().with_created_at(ts),
    )
    .unwrap();
    let pub_jcs = canonical_json_bytes(pub_authored.event()).unwrap();

    let rejected = verifier.verify_event_bytes(&pub_jcs, &EventVerificationOptions::default());
    assert!(!rejected.valid);
    assert_eq!(
        rejected.reason_code.as_deref(),
        Some("test_signing_material_denied")
    );

    let fixture_allowed = verifier.verify_event_bytes(
        &pub_jcs,
        &EventVerificationOptions {
            public_key: None,
            allow_published_fixture_material: true,
        },
    );
    assert!(fixture_allowed.valid);
    assert_eq!(
        fixture_allowed.trust_boundary,
        EventTrustBoundary::FixtureTestInputOnly
    );
}

#[test]
fn stream_observer_freezes_only_equivocating_stream_and_allows_idempotent_replay() {
    let station_key = SigningKey::from_bytes(&[0x42; 32]);
    let station_pub = PublicKeyMaterial::Ed25519Raw {
        bytes: station_key.verifying_key().to_bytes().to_vec(),
    };
    let station_vm = DidUrl::new("did:web:station.production.org#commit-1".to_owned()).unwrap();
    let keys = RealmAuthorityKeyMap::new().with_key(&station_vm, station_pub);
    let mut observer = ReferenceStreamCommitObserver::new(keys, None);

    let ts = "2026-10-01T00:00:00.000Z".parse::<Timestamp>().unwrap();
    let ev0_a = EventId::from_digest(DigestSuite::Sha256, [0x01; 32]);
    let ev1_a = EventId::from_digest(DigestSuite::Sha256, [0x02; 32]);
    let ev1_a_fork = EventId::from_digest(DigestSuite::Sha256, [0x03; 32]);
    let ev0_b = EventId::from_digest(DigestSuite::Sha256, [0x04; 32]);

    let stream_a = StreamRef::Realm {
        realm_id: RealmId::from_event_id(&ev0_a),
    };
    let stream_b = StreamRef::Realm {
        realm_id: RealmId::from_event_id(&ev0_b),
    };

    let c0_a = make_signed_commit(
        stream_a.clone(),
        0,
        None,
        ev0_a.clone(),
        ev0_a.clone(),
        0,
        ts,
        &station_vm,
        &station_key,
    );
    let c0_b = make_signed_commit(
        stream_b.clone(),
        0,
        None,
        ev0_b.clone(),
        ev0_b.clone(),
        0,
        ts,
        &station_vm,
        &station_key,
    );
    assert_eq!(
        observer.observe_commit(0, &c0_a).status,
        StreamObservationStatus::Accepted
    );
    assert_eq!(
        observer.observe_commit(1, &c0_a).status,
        StreamObservationStatus::IdempotentReplay
    );
    assert_eq!(
        observer.observe_commit(2, &c0_b).status,
        StreamObservationStatus::Accepted
    );

    let c1_a = make_signed_commit(
        stream_a.clone(),
        1,
        Some(c0_a.commit_id.clone()),
        ev1_a,
        ev0_a.clone(),
        0,
        ts,
        &station_vm,
        &station_key,
    );
    let c1_a_conflict = make_signed_commit(
        stream_a.clone(),
        1,
        Some(c0_a.commit_id),
        ev1_a_fork,
        ev0_a,
        0,
        ts,
        &station_vm,
        &station_key,
    );
    assert_eq!(
        observer.observe_commit(3, &c1_a).status,
        StreamObservationStatus::Accepted
    );
    assert_eq!(
        observer.observe_commit(4, &c1_a_conflict).status,
        StreamObservationStatus::FrozenEquivocation
    );
    assert!(matches!(
        observer.stream_state(&stream_a),
        Some(ObservedStreamState::FrozenEquivocation { .. })
    ));
    // Sibling stream B remains active and unharmed!
    assert!(matches!(
        observer.stream_state(&stream_b),
        Some(ObservedStreamState::Active { .. })
    ));
}

#[test]
fn snapshot_verifier_halts_only_gapped_tail_stream() {
    let spec_dir = spec_artifacts_dir();
    let station_key = SigningKey::from_bytes(&[0x55; 32]);
    let station_pub = PublicKeyMaterial::Ed25519Raw {
        bytes: station_key.verifying_key().to_bytes().to_vec(),
    };
    let station_vm = DidUrl::new("did:web:station.production.org#snap-1".to_owned()).unwrap();
    let ts = "2026-10-01T00:00:00.000Z".parse::<Timestamp>().unwrap();

    let genesis_ev = EventId::from_digest(DigestSuite::Sha256, [0x21; 32]);
    let realm_id = RealmId::from_event_id(&genesis_ev);
    let realm_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let control_stream = StreamRef::RealmControl {
        realm_id: realm_id.clone(),
    };

    let c0_realm = make_signed_commit(
        realm_stream.clone(),
        0,
        None,
        genesis_ev.clone(),
        genesis_ev.clone(),
        0,
        ts,
        &station_vm,
        &station_key,
    );
    let c0_ctrl = make_signed_commit(
        control_stream.clone(),
        0,
        None,
        genesis_ev.clone(),
        genesis_ev.clone(),
        0,
        ts,
        &station_vm,
        &station_key,
    );

    let empty_page_digest = arkret_wire::Hash::new(
        arkret_canonical::canonical_sha256(&Vec::<arkret_wire::CurrentState>::new()).unwrap(),
    )
    .unwrap();
    let placeholder_sig = arkret_wire::DetachedObjectSignature {
        verification_method: station_vm.clone(),
        created_at: ts,
        signature: arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap(),
    };
    let mut manifest = SnapshotManifest {
        snapshot_id: RealmSnapshotId::from_digest([0u8; 32]),
        realm_id: realm_id.clone(),
        governance_generation: 0,
        visible_stream_heads: vec![
            CommitStreamHead {
                stream_ref: realm_stream.clone(),
                stream_position: 0,
                commit_id: c0_realm.commit_id.clone(),
            },
            CommitStreamHead {
                stream_ref: control_stream.clone(),
                stream_position: 0,
                commit_id: c0_ctrl.commit_id.clone(),
            },
        ],
        total_entry_count: 0,
        page_digests: vec![empty_page_digest],
        retention_and_history_floor: RetentionAndHistoryFloor {
            history_access: HistoryAccess::SinceJoin,
            stream_floors: vec![
                StreamHistoryFloor {
                    stream_ref: realm_stream.clone(),
                    oldest_position: 0,
                },
                StreamHistoryFloor {
                    stream_ref: control_stream.clone(),
                    oldest_position: 0,
                },
            ],
        },
        created_at: ts,
        signature: placeholder_sig,
    };
    let core = unsigned_value(&manifest, &["snapshot_id", "signature"]).unwrap();
    manifest.snapshot_id =
        RealmSnapshotId::from_digest(sha256_bytes(&canonical_json_bytes(&core).unwrap()));
    let unsigned_manifest = unsigned_value(&manifest, &["signature"]).unwrap();
    manifest.signature = sign_detached_object(
        &unsigned_manifest,
        DetachedSignatureContext::RealmSnapshot,
        station_vm.clone(),
        ts,
        &station_key,
    )
    .unwrap();

    // Realm stream advances cleanly to pos 1, while RealmControl skips pos 1 and jumps to pos 2!
    let c1_realm = make_signed_commit(
        realm_stream.clone(),
        1,
        Some(c0_realm.commit_id),
        EventId::from_digest(DigestSuite::Sha256, [0x22; 32]),
        genesis_ev.clone(),
        0,
        ts,
        &station_vm,
        &station_key,
    );
    let c2_ctrl_gap = make_signed_commit(
        control_stream.clone(),
        2,
        Some(c0_ctrl.commit_id),
        EventId::from_digest(DigestSuite::Sha256, [0x23; 32]),
        genesis_ev,
        0,
        ts,
        &station_vm,
        &station_key,
    );

    let bundle = json!({
        "snapshot": manifest,
        "tail_commits": [c1_realm, c2_ctrl_gap]
    });
    let verdict = verify_snapshot_bundle_json(
        &spec_dir,
        &serde_json::to_vec(&bundle).unwrap(),
        &SnapshotVerificationOptions {
            public_key: Some(station_pub),
        },
    )
    .unwrap();
    assert!(!verdict.valid);
    let realm_tail = verdict
        .tail_streams
        .iter()
        .find(|r| r.stream_ref == realm_stream)
        .unwrap();
    let ctrl_tail = verdict
        .tail_streams
        .iter()
        .find(|r| r.stream_ref == control_stream)
        .unwrap();
    assert!(!realm_tail.halted);
    assert_eq!(realm_tail.final_position, 1);
    assert!(ctrl_tail.halted);
    assert_eq!(
        ctrl_tail.recovery_action.as_deref(),
        Some("stop_this_stream_and_refetch_snapshot")
    );
}

#[test]
fn reducer_enforces_uncommitted_zero_write_and_cas_conflict() {
    let spec_dir = spec_artifacts_dir();
    let verifier = ReferenceEventVerifier::from_spec_artifacts(&spec_dir).unwrap();

    let station_key = SigningKey::from_bytes(&[0x61; 32]);
    let station_pub = PublicKeyMaterial::Ed25519Raw {
        bytes: station_key.verifying_key().to_bytes().to_vec(),
    };
    let station_vm = DidUrl::new("did:web:station.production.org#red-1".to_owned()).unwrap();
    let keys = RealmAuthorityKeyMap::new().with_key(&station_vm, station_pub);
    let observer = ReferenceStreamCommitObserver::new(keys, None);

    let actor_key = SigningKey::from_bytes(&[0x62; 32]);
    let actor_mb = ed25519_pubkey_to_did_key_multibase(&actor_key.verifying_key().to_bytes());
    let actor_vm = format!("did:key:{actor_mb}#{actor_mb}");
    let actor = ActorId::account(AccountId::new(
        DidCoreId::new(format!("ak:did_core:key:{actor_mb}")).unwrap(),
        DidCoreId::new("ak:did_core:web:station.production.org").unwrap(),
    ));
    let ts = "2026-10-01T00:00:00.000Z".parse::<Timestamp>().unwrap();

    let realm_anchor = EventId::from_digest(DigestSuite::Sha256, [0x63; 32]);
    let realm_id = RealmId::from_event_id(&realm_anchor);
    let stream_ref = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };

    let strand = Strand::new_create(realm_id.clone(), "Initial Title", actor.clone());

    let mut create_authored = TypedEventDraft::<event_spec::StrandCreate>::new(
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        actor.clone(),
        StrandCreatePayload {
            object: strand,
            initial_placement: None,
        },
    )
    .unwrap()
    .author_with_digest_suite(ts, DigestSuite::Sha256)
    .unwrap();
    sign_event(
        &mut create_authored,
        &Ed25519DetachedJwsSigner::new(actor_key.clone(), &actor_vm),
        SignEventOptions::new().with_created_at(ts),
    )
    .unwrap();
    let create_ev = create_authored.into_event();
    let strand_id = StrandId::from_event_id(&create_ev.event_id);

    let mut reducer = ReferenceCoreReducer::new(verifier, observer);
    let initial_digest = reducer.state_digest().unwrap();

    // Uncommitted Event MUST NOT mutate shared state!
    let create_val = serde_json::to_value(&create_ev).unwrap();
    let uncomm = reducer.apply_step(0, &create_val, None).unwrap();
    assert_eq!(uncomm.status, ReducerStepStatus::IgnoredUncommitted);
    assert!(!uncomm.mutated_shared_state);
    assert_eq!(uncomm.state_digest_after, initial_digest);
    assert!(reducer.projected_strand(&strand_id).is_none());

    // Deliver covering StreamCommit at pos 0 -> projected state updates.
    let c0 = make_signed_commit(
        stream_ref.clone(),
        0,
        None,
        create_ev.event_id.clone(),
        realm_anchor.clone(),
        0,
        ts,
        &station_vm,
        &station_key,
    );
    let c0_val = serde_json::to_value(&c0).unwrap();
    let applied = reducer.apply_step(1, &create_val, Some(&c0_val)).unwrap();
    assert_eq!(applied.status, ReducerStepStatus::Applied);
    assert!(applied.mutated_shared_state);
    let digest_after_c0 = applied.state_digest_after.clone();

    // Update with wrong expected_commit_id -> RejectedCasConflict with zero state write!
    let mut patch = Patch::new();
    patch
        .insert_op(
            "metadata.title",
            PatchOp::set(serde_json::Value::String("Wrong CAS".to_owned())),
        )
        .unwrap();
    let wrong_cid = StreamCommitId::from_digest([0x99; 32]);
    let mut bad_upd_authored = TypedEventDraft::<event_spec::StrandUpdate>::new(
        ScopeRef::Realm { realm_id },
        actor,
        StrandPatchPayload {
            strand_id: strand_id.clone(),
            patch,
            expected_synthesis_commit_id: None,
            expected_commit_id: Some(wrong_cid),
        },
    )
    .unwrap()
    .author_with_digest_suite(ts, DigestSuite::Sha256)
    .unwrap();
    sign_event(
        &mut bad_upd_authored,
        &Ed25519DetachedJwsSigner::new(actor_key, &actor_vm),
        SignEventOptions::new().with_created_at(ts),
    )
    .unwrap();
    let bad_upd_ev = bad_upd_authored.into_event();
    let c1 = make_signed_commit(
        stream_ref,
        1,
        Some(c0.commit_id),
        bad_upd_ev.event_id.clone(),
        realm_anchor,
        0,
        ts,
        &station_vm,
        &station_key,
    );
    let cas_out = reducer
        .apply_step(
            2,
            &serde_json::to_value(&bad_upd_ev).unwrap(),
            Some(&serde_json::to_value(&c1).unwrap()),
        )
        .unwrap();
    assert_eq!(cas_out.status, ReducerStepStatus::RejectedCasConflict);
    assert_eq!(
        cas_out.reason_code.as_deref(),
        Some("commit_revision_mismatch")
    );
    assert!(!cas_out.mutated_shared_state);
    assert_eq!(cas_out.state_digest_after, digest_after_c0);
    assert_eq!(
        reducer
            .projected_strand(&strand_id)
            .unwrap()
            .title
            .as_deref(),
        Some("Initial Title")
    );
}

#[test]
fn authz_evaluator_allows_covering_grant_and_denies_unnamed() {
    let ts = "2026-10-01T00:00:00.000Z".parse::<Timestamp>().unwrap();
    let realm_id = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x71; 32]));
    let strand_id = StrandId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x72; 32]));
    let grant_id = GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x73; 32]));
    let issuer = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:owner.production.org").unwrap(),
        DidCoreId::new("ak:did_core:web:station.production.org").unwrap(),
    ));
    let subject = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:member.production.org").unwrap(),
        DidCoreId::new("ak:did_core:web:station.production.org").unwrap(),
    ));
    let target = WireResourceSelector::strand(realm_id.clone(), strand_id);

    let unnamed = evaluate_authorization(&AuthzEvaluationInput {
        actor: subject.clone(),
        actions: vec!["ak.message.create".to_owned()],
        target: target.clone(),
        at: ts,
        grants: Vec::new(),
        facts: AuthzFactsInput::default(),
        verified_approvals: Vec::new(),
        controller_context: None,
    })
    .unwrap();
    assert!(!unnamed.allowed);
    assert_eq!(unnamed.decision, "unnamed");

    let root_ref = json!({
        "kind": "realm_root",
        "realm_id": realm_id,
        "authority_event_id": realm_id.event_id(),
        "authority_generation": "0"
    });
    let grant_json = json!({
        "schema": SchemaId::CAPABILITY_V1,
        "id": grant_id,
        "status": "active",
        "realm_id": realm_id,
        "issuer_actor_id": issuer,
        "subject": CapabilitySubject::Actor(subject.clone()),
        "actions": ["ak.message.create"],
        "resources": [target.clone()],
        "issued_at": "2026-10-01T00:00:00.000Z",
        "issuer_authority_refs": [root_ref],
        "authority_depth": 1,
        "authority_root_ref": root_ref
    });
    let grant: CapabilityGrant = serde_json::from_value(grant_json).unwrap();
    let allowed = evaluate_authorization(&AuthzEvaluationInput {
        actor: subject,
        actions: vec!["ak.message.create".to_owned()],
        target,
        at: ts,
        grants: vec![grant],
        facts: AuthzFactsInput::default(),
        verified_approvals: Vec::new(),
        controller_context: None,
    })
    .unwrap();
    assert!(allowed.allowed, "{allowed:?}");
    assert_eq!(allowed.decision, "allowed");
}

#[test]
fn core_fixtures_and_signed_interop_evidence_verify_cleanly() {
    let spec_dir = spec_artifacts_dir();
    let fixture_summary = verify_core_fixtures(&spec_dir).unwrap();
    assert!(
        fixture_summary.valid,
        "core fixture failure: {fixture_summary:#?}"
    );
    assert_eq!(fixture_summary.failed_cases, 0);

    let contract_digest = compute_tier_0_contract_digest(&spec_dir).unwrap();
    assert!(contract_digest.starts_with("sha256:"));

    let mk_report = |id: &str, seed: u8| -> ImplementationInteropReport {
        let suite_results = REQUIRED_TIER_0_SUITES
            .iter()
            .map(|s| SuiteExecutionReport {
                suite: (*s).to_owned(),
                verdict: "pass".to_owned(),
                executed_cases: 4,
                passed_cases: 4,
                failed_cases: 0,
                transcript_digest: sha256_digest(&[seed, s.len() as u8]),
            })
            .collect();
        ImplementationInteropReport {
            implementation_id: id.to_owned(),
            implementation_version: "0.3.0".to_owned(),
            artifact_digest: sha256_digest(&[seed; 32]),
            service_describe_digest: sha256_digest(&[seed.wrapping_add(1); 32]),
            client_session_authentication: "rfc9449_dpop".to_owned(),
            claimed_tier_0_profiles: vec![arkret_wire::ProfileId::STATION_V1.to_owned()],
            runner_result: "pass".to_owned(),
            passed_suites: REQUIRED_TIER_0_SUITES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            suite_results,
        }
    };

    let ts = "2026-12-25T09:00:00.000Z".parse::<Timestamp>().unwrap();
    let mut evidence = merge_implementation_reports(
        &spec_dir,
        "1234567890abcdef1234567890abcdef12345678",
        &sha256_digest(b"runner-binary"),
        ts,
        vec![
            mk_report("coland", 0x11),
            mk_report("independent-station", 0x22),
        ],
    )
    .unwrap();
    assert_eq!(evidence.contract_digest, contract_digest);

    let issuer_key = SigningKey::from_bytes(&[0x88; 32]);
    let issuer_mb = ed25519_pubkey_to_did_key_multibase(&issuer_key.verifying_key().to_bytes());
    let issuer_did_core = format!("ak:did_core:key:{issuer_mb}");
    let issuer_vm = format!("did:key:{issuer_mb}#{issuer_mb}");
    sign_core_interop_evidence(
        &mut evidence,
        &issuer_did_core,
        &issuer_vm,
        &issuer_key,
        false,
    )
    .unwrap();

    let raw = serde_json::to_vec_pretty(&evidence).unwrap();
    let verified = verify_core_interop_evidence(&spec_dir, &raw, None, true, false).unwrap();
    assert!(verified.valid, "{verified:?}");
    assert!(verified.signature_verified);
    assert_eq!(verified.independent_passing_implementations, 2);
}

#[tokio::test]
async fn run_core_interop_rejects_missing_or_invalid_sessions_without_manufacturing_evidence() {
    let spec_dir = spec_artifacts_dir();
    let transcripts = std::env::current_exe()
        .unwrap()
        .with_extension("prereq-transcripts");
    let mut config = CoreInteropRunConfig {
        station_url: "https://127.0.0.1:18443".to_owned(),
        spec_artifacts_dir: spec_dir,
        implementation_id: "coland".to_owned(),
        implementation_version: "0.3.0".to_owned(),
        artifact_digest: sha256_digest(b"coland-binary"),
        dpop_session_file: None,
        tls_ca_pem: None,
        allow_insecure_localhost: false,
        transcript_output_dir: Some(transcripts.clone()),
    };
    for (file, diagnostic) in [
        (None, "missing_dpop_session_file"),
        (
            Some(transcripts.join("absent.json")),
            "unreadable_dpop_session_file",
        ),
        (
            Some(config.spec_artifacts_dir.join("README.md")),
            "invalid_dpop_session_file",
        ),
    ] {
        config.dpop_session_file = file;
        let err = run_tier_0_core_interop(&config).await.unwrap_err();
        assert!(
            matches!(err, arkret_reference_validator::ValidatorError::CliUsage(ref message) if message.starts_with(diagnostic)),
            "{err}"
        );
        for suite in REQUIRED_TIER_0_SUITES {
            let path = transcripts.join(format!("coland-{suite}-transcript.json"));
            let records: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(records.as_array().unwrap().len(), 1);
            assert_eq!(records[0]["case_id"], format!("{suite}_prerequisite"));
            assert_eq!(records[0]["passed"], false);
            assert!(
                records[0]["detail"]
                    .as_str()
                    .unwrap()
                    .starts_with(diagnostic)
            );
            std::fs::remove_file(path).unwrap();
        }
        std::fs::remove_dir(&transcripts).unwrap();
    }
}
