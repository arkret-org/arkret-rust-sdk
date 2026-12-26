//! Round-trip tests for the Realm authority-chain verifier.
//!
//! The positive case builds a real two-generation chain with real Ed25519
//! keys: genesis under Station A, one planned doubly signed handoff to Station
//! B, and a nonce-bound current assertion whose key comes from the route
//! record's own DID document. Every negative case mutates exactly one thing
//! about that chain, so the assertion is about the mutation and not about a
//! fixture that was never valid in the first place.

use arkret_canonical::{Timestamp, canonical};
use arkret_models_identity::W3cDidDocument;
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::detached_object::sign_detached_object;
use arkret_wire::{
    Base64UrlString, CommitStreamHead, CommittedEventFullView, CommittedEventView,
    DetachedObjectSignature, DetachedSignatureContext, Did, DidCoreId, DidUrl, Event, EventId,
    EventKind, Hash, RealmAuthorityBundle, RealmAuthorityCurrentAssertion, RealmAuthorityHandoff,
    RealmAuthorityHandoffId, RealmAuthorityTransition, RealmId, RealmSnapshotId, ScopeRef,
    StreamCommit, StreamCommitAuthorityRef, StreamCommitId, StreamRef,
};
use ed25519_dalek::SigningKey;
use jiff::SignedDuration;
use serde_json::json;

use super::*;

const STATION_A: &str = "did:web:station-a.example";
const STATION_B: &str = "did:web:station-b.example";
const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn now() -> Timestamp {
    Timestamp::from_parts(1_800_000_100, 0).unwrap()
}

fn issued_at() -> Timestamp {
    Timestamp::from_parts(1_800_000_050, 0).unwrap()
}

fn expires_at() -> Timestamp {
    issued_at() + SignedDuration::from_secs(60)
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(key: &SigningKey) -> PublicKeyMaterial {
    PublicKeyMaterial::Ed25519Raw {
        bytes: key.verifying_key().to_bytes().to_vec(),
    }
}

#[test]
fn authority_key_map_keeps_rotated_keys_at_their_signed_times() {
    let method = method(STATION_A);
    let earlier = issued_at();
    let later = now();
    let old_key = public(&signing_key(0xA1));
    let new_key = public(&signing_key(0xA2));
    let mut keys = RealmAuthorityKeyMap::new();
    keys.insert(&method, new_key.clone());
    keys.insert_at(&method, earlier, old_key.clone());
    keys.insert_at(&method, later, new_key.clone());

    assert_eq!(keys.public_key_at(&method, earlier), Some(old_key));
    assert_eq!(keys.public_key_at(&method, later), Some(new_key.clone()));
    assert_eq!(
        keys.public_key_at(&method, later + SignedDuration::from_secs(1)),
        None
    );
    assert_eq!(keys.public_key(&method), Some(new_key));
}

fn multibase(key: &SigningKey) -> String {
    arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
}

fn method(did: &str) -> DidUrl {
    DidUrl::new(format!("{did}#realm-authority")).unwrap()
}

fn core_id(did: &str) -> DidCoreId {
    project_did_to_core_id(&Did::new(did.to_owned()).unwrap()).unwrap()
}

fn realm_id() -> RealmId {
    event(EventKind::RealmCreate, 0).require_realm_id().unwrap()
}

fn realm_stream() -> StreamRef {
    StreamRef::Realm {
        realm_id: realm_id(),
    }
}

fn hash(byte: char) -> Hash {
    Hash::new(format!("sha256:{}", format!("{byte}{byte}").repeat(32))).unwrap()
}

fn placeholder_signature(_context: DetachedSignatureContext) -> DetachedObjectSignature {
    DetachedObjectSignature {
        verification_method: method(STATION_A),
        created_at: issued_at(),
        signature: Base64UrlString::new("A".repeat(86)).unwrap(),
    }
}

fn event(kind: EventKind, seconds: i64) -> Event {
    arkret_wire::test_support::raw_event_at(
        kind.as_str(),
        if kind == EventKind::RealmCreate {
            ScopeRef::RealmGenesis
        } else {
            ScopeRef::Realm {
                realm_id: realm_id(),
            }
        },
        DidCoreId::new("ak:did_core:web:founder.example").unwrap(),
        core_id(STATION_A),
        if kind == EventKind::RealmCreate {
            json!({"object":{"purpose":"collaboration","governance_station_id":core_id(STATION_A)}})
        } else {
            json!({})
        },
        Timestamp::from_parts(1_800_000_000 + seconds, 0).unwrap(),
    )
    .unwrap()
}

/// Seal a commit exactly the way the verifier reconstructs it: the unsigned
/// projection is the object minus its `signature` member.
fn seal_commit(mut commit: StreamCommit, did: &str, key: &SigningKey) -> StreamCommit {
    commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        canonical::canonical_json_bytes(
            &canonical::unsigned_value(&commit, &["commit_id", "signature"]).unwrap(),
        )
        .unwrap(),
    ));
    let unsigned = canonical::unsigned_value(&commit, &["signature"]).unwrap();
    commit.signature = sign_detached_object(
        &unsigned,
        DetachedSignatureContext::StreamCommit,
        method(did),
        commit.committed_at,
        key,
    )
    .unwrap();
    commit
}

#[expect(
    clippy::too_many_arguments,
    reason = "The signed Commit fixture deliberately controls each independent authority and continuity field."
)]
fn commit(
    seed: u8,
    stream_position: u64,
    previous: Option<StreamCommitId>,
    event_ref: &EventId,
    generation: u64,
    authority_ref: StreamCommitAuthorityRef,
    did: &str,
    key: &SigningKey,
) -> StreamCommit {
    commit_for_realm(
        &realm_id(),
        seed,
        stream_position,
        previous,
        event_ref,
        generation,
        authority_ref,
        did,
        key,
    )
}
#[allow(clippy::too_many_arguments)]
fn commit_for_realm(
    realm: &RealmId,
    seed: u8,
    stream_position: u64,
    previous: Option<StreamCommitId>,
    event_ref: &EventId,
    generation: u64,
    authority_ref: StreamCommitAuthorityRef,
    did: &str,
    key: &SigningKey,
) -> StreamCommit {
    seal_commit(
        StreamCommit {
            commit_id: StreamCommitId::from_digest([seed; 32]),
            stream_ref: StreamRef::Realm {
                realm_id: realm.clone(),
            },
            stream_position,
            previous_commit_ref: previous,
            event_ref: event_ref.clone(),
            governance_generation: generation,
            authority_ref,
            committed_at: issued_at(),
            producer_signer_fact_digest: None,
            signature: placeholder_signature(DetachedSignatureContext::StreamCommit),
        },
        did,
        key,
    )
}

/// Both handoff signatures seal the same unsigned body under *different*
/// domains, so the sealing helper takes both keys at once and there is no way
/// for a caller of this fixture to accidentally reuse one domain twice.
fn seal_handoff(
    handoff: RealmAuthorityHandoff,
    old_context: DetachedSignatureContext,
    new_context: DetachedSignatureContext,
    old_key: &SigningKey,
    new_key: &SigningKey,
) -> RealmAuthorityHandoff {
    seal_handoff_for_stations(
        handoff,
        old_context,
        new_context,
        old_key,
        new_key,
        (STATION_A, STATION_B),
        issued_at(),
    )
}

fn seal_handoff_for_stations(
    mut handoff: RealmAuthorityHandoff,
    old_context: DetachedSignatureContext,
    new_context: DetachedSignatureContext,
    old_key: &SigningKey,
    new_key: &SigningKey,
    (station_a, station_b): (&str, &str),
    signed_at: Timestamp,
) -> RealmAuthorityHandoff {
    let core = canonical::unsigned_value(
        &handoff,
        &[
            "handoff_id",
            "old_authority_signature",
            "new_authority_acceptance_signature",
        ],
    )
    .unwrap();
    handoff.handoff_id = RealmAuthorityHandoffId::from_digest(arkret_canonical::sha256_bytes(
        canonical::canonical_json_bytes(&core).unwrap(),
    ));
    let unsigned = canonical::unsigned_value(
        &handoff,
        &[
            "old_authority_signature",
            "new_authority_acceptance_signature",
        ],
    )
    .unwrap();
    handoff.old_authority_signature = sign_detached_object(
        &unsigned,
        old_context,
        method(station_a),
        signed_at,
        old_key,
    )
    .unwrap();
    handoff.new_authority_acceptance_signature = sign_detached_object(
        &unsigned,
        new_context,
        method(station_b),
        signed_at,
        new_key,
    )
    .unwrap();
    handoff
}

fn route_document(did: &str, key: &SigningKey) -> W3cDidDocument {
    serde_json::from_value(json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#realm-authority"),
            "controller": did,
            "type": "Multikey",
            "publicKeyMultibase": multibase(key),
        }],
        "authentication": [format!("{did}#realm-authority")],
        "assertionMethod": [format!("{did}#realm-authority")],
        "service": [{
            "id": format!("{did}#station"),
            "type": "ArkretService",
            "serviceEndpoint": "https://station-b.example/",
            "service_kind": "station",
        }],
    }))
    .unwrap()
}

fn route_record(did: &str, key: &SigningKey) -> AuthenticatedServiceResolution {
    let resolution = crate::build_authenticated_did_web_service_resolution(
        core_id(did),
        "station".to_owned(),
        route_document(did, key),
        now(),
    )
    .unwrap();
    resolution
}

struct Chain {
    bundle: RealmAuthorityBundle,
    keys: RealmAuthorityKeyMap,
    /// A later ordinary Realm-stream commit made under generation 1.
    item: CommittedEventFullView,
}

/// Genesis under Station A, one planned handoff to Station B, and a live
/// assertion from Station B. Every signature is a real Ed25519 signature over
/// the canonical unsigned body.
fn chain() -> Chain {
    chain_with_purpose("collaboration")
}

fn chain_with_purpose(purpose: &str) -> Chain {
    chain_with_station_sources(
        purpose,
        STATION_A,
        STATION_B,
        route_record(STATION_B, &signing_key(0xB2)),
    )
}

fn chain_with_station_sources(
    purpose: &str,
    station_a: &str,
    station_b: &str,
    current_route_record: AuthenticatedServiceResolution,
) -> Chain {
    let key_a = signing_key(0xA1);
    let key_b = signing_key(0xB2);

    let mut genesis_event = event(EventKind::RealmCreate, 0);
    genesis_event.payload = serde_json::from_value(json!({"object": {
        "purpose": purpose, "governance_station_id": core_id(station_a)
    }}))
    .unwrap();
    if purpose == "agent_control" {
        genesis_event.executed_by =
            Some(arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
                core_id(station_a),
            )));
        genesis_event.authorization_ref = Some(
            arkret_wire::AuthorizationRef::new("did:web:founder.example#managed-controller")
                .unwrap(),
        );
    }
    genesis_event
        .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let realm = genesis_event.require_realm_id().unwrap();
    let genesis_commit = commit_for_realm(
        &realm,
        0x01,
        0,
        None,
        &genesis_event.event_id,
        0,
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis_event.event_id.clone()),
        station_a,
        &key_a,
    );

    let mut change_event = event(EventKind::RealmGovernanceStationChange, 1);
    change_event.scope_ref = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    change_event.payload = serde_json::from_value(json!({
        "expected_governance_generation": "0",
        "expected_realm_stream_commit_id": genesis_commit.commit_id,
        "new_governance_station_id": core_id(station_b),
    }))
    .unwrap();
    change_event
        .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let change_commit = commit_for_realm(
        &realm,
        0x02,
        1,
        Some(genesis_commit.commit_id.clone()),
        &change_event.event_id,
        0,
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis_event.event_id.clone()),
        station_a,
        &key_a,
    );
    let handoff = seal_handoff_for_stations(
        RealmAuthorityHandoff {
            mls_admission_floor_at: None,
            handoff_id: RealmAuthorityHandoffId::from_digest([0x21; 32]),
            realm_id: realm.clone(),
            from_generation: 0,
            to_generation: 1,
            from_service_id: core_id(station_a),
            to_service_id: core_id(station_b),
            final_stream_heads_digest: hash('a'),
            private_state_digest: hash('b').as_str().to_owned(),
            snapshot_ref: RealmSnapshotId::from_digest([0x44; 32]),
            change_event_ref: change_event.event_id.clone(),
            change_commit_id: change_commit.commit_id.clone(),
            old_authority_signature: placeholder_signature(
                DetachedSignatureContext::RealmAuthorityHandoffOld,
            ),
            new_authority_acceptance_signature: placeholder_signature(
                DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
            ),
        },
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
        &key_a,
        &key_b,
        (station_a, station_b),
        issued_at(),
    );

    // One ordinary Realm-stream commit made after the handoff, under Station B.
    let mut item_event = event(EventKind::MessageCreate, 2);
    item_event.scope_ref = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    item_event
        .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let item_commit = commit_for_realm(
        &realm,
        0x03,
        2,
        Some(change_commit.commit_id.clone()),
        &item_event.event_id,
        1,
        StreamCommitAuthorityRef::Handoff(handoff.handoff_id.clone()),
        station_b,
        &key_b,
    );

    let head = CommitStreamHead {
        stream_ref: StreamRef::Realm {
            realm_id: realm.clone(),
        },
        stream_position: 2,
        commit_id: item_commit.commit_id.clone(),
    };
    let mut assertion = RealmAuthorityCurrentAssertion {
        realm_id: realm.clone(),
        current_generation: 1,
        current_service_id: core_id(station_b),
        last_handoff_ref: Some(handoff.handoff_id.clone()),
        realm_stream_head: head,
        nonce: Base64UrlString::new(NONCE.to_owned()).unwrap(),
        expires_at: expires_at(),
        signature: placeholder_signature(DetachedSignatureContext::RealmAuthorityCurrentAssertion),
    };
    let unsigned = canonical::unsigned_value(&assertion, &["signature"]).unwrap();
    assertion.signature = sign_detached_object(
        &unsigned,
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method(station_b),
        issued_at(),
        &key_b,
    )
    .unwrap();

    let bundle = RealmAuthorityBundle {
        genesis_event,
        genesis_commit,
        producer_signer_fact: None,
        authority_transitions: vec![RealmAuthorityTransition {
            change_event,
            change_commit,
            handoff,
        }],
        current_route_record,
        current_assertion: assertion,
    };

    let keys = RealmAuthorityKeyMap::new()
        .with_key(&method(station_a), public(&key_a))
        .with_key(&method(station_b), public(&key_b));

    Chain {
        bundle,
        keys,
        item: CommittedEventFullView {
            commit: item_commit,
            event: item_event,
        },
    }
}

fn freshness() -> RealmAuthorityFreshness {
    RealmAuthorityFreshness::new(now(), Base64UrlString::new(NONCE.to_owned()).unwrap())
}

fn verify(chain: &Chain) -> ChainResult<VerifiedRealmAuthority> {
    verify_realm_authority_bundle(&chain.bundle, &freshness(), &chain.keys)
}

#[test]
fn authority_bundle_uses_only_the_signed_realm_and_checks_genesis() {
    let mut bundle = chain().bundle;
    let mut wire = serde_json::to_value(&bundle).unwrap();
    assert!(wire.get("realm_id").is_none());
    assert_eq!(wire["current_assertion"]["realm_id"], realm_id().as_str());
    wire["realm_id"] = wire["current_assertion"]["realm_id"].clone();
    assert!(serde_json::from_value::<RealmAuthorityBundle>(wire).is_err());

    let foreign = RealmId::from_event_id(&bundle.authority_transitions[0].change_event.event_id);
    bundle.current_assertion.realm_id = foreign.clone();
    bundle.current_assertion.realm_stream_head.stream_ref = StreamRef::Realm { realm_id: foreign };
    bundle.current_assertion.validate_shape().unwrap();
    assert!(bundle.validate_shape().is_err());
}

#[test]
fn current_assertion_requires_the_nullable_handoff_id() {
    let mut assertion = chain().bundle.current_assertion;
    let mut wire = serde_json::to_value(&assertion).unwrap();
    assert!(wire["last_handoff_id"].is_string());
    assert_eq!(
        serde_json::from_value::<RealmAuthorityCurrentAssertion>(wire.clone()).unwrap(),
        assertion
    );
    let id = wire
        .as_object_mut()
        .unwrap()
        .remove("last_handoff_id")
        .unwrap();
    assert!(serde_json::from_value::<RealmAuthorityCurrentAssertion>(wire.clone()).is_err());
    wire["last_handoff_ref"] = id;
    assert!(serde_json::from_value::<RealmAuthorityCurrentAssertion>(wire).is_err());
    assertion.current_generation = 0;
    assertion.last_handoff_ref = None;
    let wire = serde_json::to_value(&assertion).unwrap();
    assert_eq!(wire.get("last_handoff_id"), Some(&serde_json::Value::Null));
    assert_eq!(
        serde_json::from_value::<RealmAuthorityCurrentAssertion>(wire).unwrap(),
        assertion
    );
}

#[test]
fn a_real_two_generation_chain_verifies_and_authorises_its_own_commits() {
    let chain = chain();
    let verified = verify(&chain).expect("the honest chain must verify");

    assert_eq!(verified.realm_id(), &realm_id());
    assert_eq!(verified.current_generation(), 1);
    assert_eq!(verified.current_service_id(), &core_id(STATION_B));
    assert_eq!(verified.authority_service_at(0), Some(&core_id(STATION_A)));
    assert_eq!(verified.authority_service_at(1), Some(&core_id(STATION_B)));
    assert_eq!(verified.authority_service_at(2), None);

    verified
        .verify_committed_item(&chain.item, &chain.keys)
        .expect("a commit made under generation 1 must verify against generation 1");
}

#[test]
fn old_station_cannot_sign_new_realm_positions_after_its_handoff() {
    let chain = chain();
    let verified = verify(&chain).unwrap();
    let mut old = chain.item.commit.clone();
    old.governance_generation = 0;
    old.authority_ref =
        StreamCommitAuthorityRef::GenesisOrChangeEvent(chain.bundle.genesis_event.event_id.clone());
    old = seal_commit(old, STATION_A, &signing_key(0xA1));
    assert!(matches!(
        verified.verify_commit(&old, &chain.keys),
        Err(RealmAuthorityChainError::GenerationMismatch(_))
    ));
    verified
        .verify_commit(
            &chain.bundle.authority_transitions[0].change_commit,
            &chain.keys,
        )
        .unwrap();
}

#[test]
fn private_artifact_issuer_must_match_its_original_tenure_and_reference() {
    let fixture = chain();
    let verified = verify(&fixture).unwrap();
    let transition = &fixture.bundle.authority_transitions[0];
    let old = &transition.handoff.from_service_id;
    let new = &transition.handoff.to_service_id;
    let freeze = transition.change_commit.committed_at;
    let accepted = transition
        .handoff
        .new_authority_acceptance_signature
        .created_at;
    let original = &fixture.bundle.genesis_commit.authority_ref;
    let successor = StreamCommitAuthorityRef::Handoff(transition.handoff.handoff_id.clone());
    assert!(verified.authorizes_issuer_at(old, Some(original), freeze));
    assert!(!verified.authorizes_issuer_at(old, Some(&successor), freeze));
    assert!(!verified.authorizes_issuer_at(
        old,
        Some(original),
        freeze + SignedDuration::from_millis(1)
    ));
    assert!(verified.authorizes_issuer_at(new, Some(&successor), accepted));
    assert!(!verified.authorizes_issuer_at(new, None, accepted - SignedDuration::from_millis(1)));
    assert!(!verified.authorizes_issuer_at(
        old,
        None,
        fixture.bundle.genesis_commit.committed_at - SignedDuration::from_millis(1)
    ));
    assert!(!verified.authorizes_issuer_at(&core_id("did:web:outsider.example"), None, accepted));
}

#[test]
fn handoff_requires_a_governance_change_with_the_exact_payload_cas() {
    let original = chain();
    for case in 0..5 {
        let mut chain = chain();
        let transition = &mut chain.bundle.authority_transitions[0];
        match case {
            0 => transition.change_event.kind = EventKind::MessageCreate,
            1 => {
                transition
                    .change_event
                    .payload
                    .insert("expected_governance_generation".into(), json!(1));
            }
            2 => {
                transition.change_event.payload.insert(
                    "expected_realm_stream_commit_id".into(),
                    json!(StreamCommitId::from_digest([99; 32])),
                );
            }
            3 => {
                transition.change_event.payload.insert(
                    "new_governance_station_id".into(),
                    json!(core_id(STATION_A)),
                );
            }
            _ => {
                transition
                    .change_event
                    .payload
                    .insert("authority_generation".into(), json!(0));
            }
        }
        // Test the structural authority contract independently of subsequent
        // signature/identity checks, starting from an otherwise valid chain.
        assert!(
            walk_history_parts(
                &chain.bundle.current_assertion.realm_id,
                &chain.bundle.genesis_event,
                &chain.bundle.genesis_commit,
                &chain.bundle.authority_transitions
            )
            .is_err()
        );
    }
    verify(&original).unwrap();
}

#[test]
fn identical_verified_results_from_multiple_locators_converge() {
    let first_chain = chain();
    let mut second_chain = chain();
    let assertion = &mut second_chain.bundle.current_assertion;
    assertion.signature = sign_detached_object(
        &canonical::unsigned_value(assertion, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method(STATION_B),
        issued_at() + SignedDuration::from_secs(1),
        &signing_key(0xB2),
    )
    .unwrap();
    let first = verify(&first_chain).expect("the first locator's chain must verify");
    let second =
        verify(&second_chain).expect("a fresh envelope over the same chain and cut must verify");

    let locator_results = [first, second];
    let converged = converge_verified_realm_authorities(&locator_results)
        .expect("two locators returning the same verified chain must converge");
    assert_eq!(converged.current_service_id(), &core_id(STATION_B));
}

#[test]
fn no_verified_locator_result_fails_closed() {
    assert_eq!(
        converge_verified_realm_authorities(&[]),
        Err(RealmAuthorityConvergenceError::NoVerifiedAuthority)
    );
}

#[test]
fn mutually_exclusive_verified_chains_fail_closed() {
    let first_chain = chain();
    let mut conflicting_chain = chain();
    let transition = &mut conflicting_chain.bundle.authority_transitions[0];
    transition.handoff.private_state_digest = hash('c').as_str().to_owned();
    transition.handoff = seal_handoff(
        transition.handoff.clone(),
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
        &signing_key(0xA1),
        &signing_key(0xB2),
    );

    bind_handoff_to_successor(&mut conflicting_chain);
    let first = verify(&first_chain).expect("the first chain must verify independently");
    let conflicting = verify(&conflicting_chain)
        .expect("the equivocated handoff is also cryptographically valid on its own");
    assert_eq!(
        converge_verified_realm_authorities(&[first, conflicting]),
        Err(RealmAuthorityConvergenceError::ConflictingVerifiedAuthorities)
    );
}

/// Matching coordinates are not authority. The commit below is structurally
/// perfect and `CommittedEventRef::matches` would accept it; it is signed by
/// the wrong Station, which is the only thing that matters.
#[test]
fn a_structurally_perfect_commit_signed_by_the_wrong_station_is_refused() {
    let chain = chain();
    let verified = verify(&chain).unwrap();
    let rogue_key = signing_key(0xC3);

    let mut item = chain.item;
    item.commit = seal_commit(item.commit.clone(), STATION_A, &rogue_key);
    let keys = RealmAuthorityKeyMap::new()
        .with_key(&method(STATION_A), public(&rogue_key))
        .with_key(&method(STATION_B), public(&signing_key(0xB2)));

    let reference = arkret_wire::CommittedEventRef {
        event_id: item.event.event_id.clone(),
        commit_id: item.commit.commit_id.clone(),
        stream_ref: item.commit.stream_ref.clone(),
        stream_position: item.commit.stream_position,
    };
    assert!(
        reference.matches(&CommittedEventView::Full(item.clone())),
        "the structural match is exactly the check that must not be sufficient"
    );

    let error = verified
        .verify_committed_item(&item, &keys)
        .expect_err("generation 1 is held by Station B, not Station A");
    assert!(
        matches!(error, RealmAuthorityChainError::StationMismatch(_)),
        "{error}"
    );
    assert_eq!(
        error.error_code(),
        Some(arkret_wire::ErrorCode::SignatureInvalid),
        "a Commit from a non-current governance Station is signature_invalid"
    );
}

/// Negative 1 — one byte changed inside the signed commit body.
#[test]
fn one_changed_byte_in_a_signed_commit_fails_closed() {
    let mut chain = chain();
    chain.bundle.genesis_commit.stream_position = 0;
    chain.bundle.genesis_commit.committed_at -= SignedDuration::from_millis(1);
    chain.bundle.genesis_commit.commit_id =
        StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            canonical::canonical_json_bytes(
                &canonical::unsigned_value(
                    &chain.bundle.genesis_commit,
                    &["commit_id", "signature"],
                )
                .unwrap(),
            )
            .unwrap(),
        ));

    let error = verify(&chain).expect_err("a re-dated commit body must not verify");
    assert!(
        matches!(error, RealmAuthorityChainError::SignatureInvalid(_)),
        "{error}"
    );
}

/// Negative 2 — one byte changed inside the genesis Event, whose id is a
/// digest of its own content.
#[test]
fn one_changed_byte_in_the_genesis_event_breaks_its_content_binding() {
    let mut chain = chain();
    chain
        .bundle
        .genesis_event
        .payload
        .insert("tampered".to_owned(), json!(1));

    let error = verify(&chain).expect_err("a mutated Event body must not verify");
    assert!(
        matches!(error, RealmAuthorityChainError::ChainBroken(_)),
        "{error}"
    );
    assert!(error.to_string().contains("event_id"), "{error}");
}

/// Negative 3 — the chain is one hop short of the generation it claims.
#[test]
fn a_missing_hop_never_reaches_the_claimed_generation() {
    let mut chain = chain();
    chain.bundle.authority_transitions.clear();

    let error = verify(&chain).expect_err("an empty chain cannot reach generation 1");
    assert!(
        matches!(error, RealmAuthorityChainError::ChainBroken(_)),
        "{error}"
    );
    assert!(
        error.to_string().contains("reaches generation 0"),
        "{error}"
    );
}

/// Negative 4 — a handoff that skips a generation number.
#[test]
fn a_skipped_generation_number_is_refused() {
    let mut chain = chain();
    chain.bundle.authority_transitions[0].handoff.to_generation = 2;
    chain.bundle.current_assertion.current_generation = 2;
    chain.bundle.current_assertion.current_generation = 2;

    let error = verify(&chain).expect_err("generations advance by exactly one");
    assert!(
        matches!(error, RealmAuthorityChainError::GenerationMismatch(_)),
        "{error}"
    );
}

/// Negative 5 — the two handoff signatures put in the *same* domain. A
/// transition signed twice in one domain is one Station's statement, not a
/// handoff, and it must not be able to install a successor.
#[test]
fn signing_both_handoff_positions_in_one_domain_is_refused() {
    let mut chain = chain();
    let transition = &mut chain.bundle.authority_transitions[0];
    transition.handoff = seal_handoff(
        transition.handoff.clone(),
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        &signing_key(0xA1),
        &signing_key(0xB2),
    );

    let error = verify(&chain).expect_err("one domain cannot carry both handoff signatures");
    assert!(
        matches!(error, RealmAuthorityChainError::SignatureInvalid(_)),
        "{error}"
    );
    assert!(error.to_string().contains("signature"), "{error}");
}

/// Negative 6 — the route record resolves a different DID than the one the
/// online assertion is signed under.
#[test]
fn a_route_record_for_another_did_is_refused() {
    let mut chain = chain();
    chain.bundle.current_route_record = route_record(STATION_A, &signing_key(0xA1));

    let error = verify(&chain).expect_err("the route must resolve the signing Station");
    assert!(
        matches!(error, RealmAuthorityChainError::RouteMismatch(_)),
        "{error}"
    );
}

/// Negative 6b — the route record resolves the right DID but publishes a
/// different key for the assertion's verification method.
#[test]
fn a_route_record_publishing_another_key_is_refused() {
    let mut chain = chain();
    chain.bundle.current_route_record = route_record(STATION_B, &signing_key(0xD4));

    let error = verify(&chain).expect_err("the assertion key must be the published one");
    assert!(
        matches!(error, RealmAuthorityChainError::SignatureInvalid(_)),
        "{error}"
    );
}

/// Negative 7 — material the caller could not resolve is never a pass.
#[test]
fn a_missing_public_key_fails_closed_rather_than_skipping_the_check() {
    let chain = chain();
    let keys = RealmAuthorityKeyMap::new().with_key(&method(STATION_B), public(&signing_key(0xB2)));

    let error = verify_realm_authority_bundle(&chain.bundle, &freshness(), &keys)
        .expect_err("an unresolvable verification method must fail closed");
    assert!(
        matches!(error, RealmAuthorityChainError::MaterialIncomplete(_)),
        "{error}"
    );
}

#[test]
fn current_assertion_clock_boundaries_agree_across_verifiers() {
    let Chain { bundle, keys, .. } = chain();
    let request = arkret_wire::RealmAuthorityBundleRequestBody {
        realm_id: bundle.current_assertion.realm_id.clone(),
        nonce: bundle.current_assertion.nonce.clone(),
    };
    for (delta, accepted) in [
        (525, true),
        (29999, true),
        (30000, true),
        (30001, false),
        (-59999, true),
        (-60000, false),
    ] {
        let at = issued_at() - SignedDuration::from_millis(delta);
        let check = RealmAuthorityFreshness::new(at, request.nonce.clone());
        assert_eq!(
            bundle.validate_for_request(&request, at).is_ok(),
            accepted,
            "wire delta {delta}"
        );
        assert_eq!(
            verify_realm_authority_bundle(&bundle, &check, &keys).is_ok(),
            accepted,
            "identity delta {delta}"
        );
    }
}

/// Negative 8 — freshness is the caller's parameter, and every way of being
/// stale is refused.
#[test]
fn stale_replayed_and_foreign_nonce_bundles_are_refused() {
    let chain = chain();

    let wrong_nonce = RealmAuthorityFreshness::new(
        now(),
        Base64UrlString::new("BBBBBBBBBBBBBBBBBBBBBB".to_owned()).unwrap(),
    );
    assert!(matches!(
        verify_realm_authority_bundle(&chain.bundle, &wrong_nonce, &chain.keys),
        Err(RealmAuthorityChainError::NotFresh(_))
    ));

    let expired = RealmAuthorityFreshness::new(
        expires_at() + SignedDuration::from_secs(1),
        Base64UrlString::new(NONCE.to_owned()).unwrap(),
    );
    assert!(matches!(
        verify_realm_authority_bundle(&chain.bundle, &expired, &chain.keys),
        Err(RealmAuthorityChainError::NotFresh(_))
    ));

    // A bundle whose issue instant is far behind the caller's clock is still
    // fresh while its nonce-bound assertion has not expired: no caller-side
    // bundle age limit exists.
    let late_but_unexpired = RealmAuthorityFreshness::new(
        expires_at() - SignedDuration::from_millis(1),
        Base64UrlString::new(NONCE.to_owned()).unwrap(),
    );
    verify_realm_authority_bundle(&chain.bundle, &late_but_unexpired, &chain.keys)
        .expect("an unexpired nonce-bound assertion is the only freshness rule");
}

/// Negative 9 — a commit whose generation this bundle does not cover at all.
#[test]
fn a_commit_from_an_uncovered_generation_is_refused() {
    let chain = chain();
    let verified = verify(&chain).unwrap();
    let mut item = chain.item.clone();
    item.commit.governance_generation = 7;
    item.commit = seal_commit(item.commit, STATION_B, &signing_key(0xB2));

    let error = verified
        .verify_committed_item(&item, &chain.keys)
        .expect_err("generation 7 was never installed");
    assert!(
        matches!(error, RealmAuthorityChainError::GenerationMismatch(_)),
        "{error}"
    );
}

#[test]
fn historical_replica_witness_binds_the_exact_commit_and_current_tenure() {
    let chain = chain();
    let verified = verify(&chain).unwrap();
    let commit = &chain.bundle.genesis_commit;
    let witness = verified
        .verify_historical_commit(commit, &chain.keys)
        .unwrap();
    let current = &chain.item.commit;
    assert!(witness.binds(
        commit.require_realm_id().unwrap(),
        verified.current_generation(),
        verified.current_service_id(),
        &current.authority_ref,
        commit
    ));
    assert!(!witness.binds(
        commit.require_realm_id().unwrap(),
        2,
        verified.current_service_id(),
        &current.authority_ref,
        commit
    ));
    let mut changed = commit.clone();
    changed.stream_position += 1;
    assert!(!witness.binds(
        commit.require_realm_id().unwrap(),
        verified.current_generation(),
        verified.current_service_id(),
        &current.authority_ref,
        &changed
    ));
    assert!(
        verified
            .verify_historical_commit(&changed, &chain.keys)
            .is_err()
    );
    assert!(
        verified
            .verify_historical_commit(current, &chain.keys)
            .is_err()
    );
}

/// Negative 10 — a commit that names the wrong installing record for its own
/// generation.
#[test]
fn a_commit_naming_the_wrong_installing_record_is_refused() {
    let chain = chain();
    let verified = verify(&chain).unwrap();
    let mut item = chain.item.clone();
    item.commit.authority_ref =
        StreamCommitAuthorityRef::Handoff(RealmAuthorityHandoffId::from_digest([0x99; 32]));
    item.commit = seal_commit(item.commit, STATION_B, &signing_key(0xB2));

    let error = verified
        .verify_committed_item(&item, &chain.keys)
        .expect_err("the authority_ref must name the record that installed the generation");
    assert!(
        matches!(error, RealmAuthorityChainError::GenerationMismatch(_)),
        "{error}"
    );
}

/// Every variant maps to exactly the registered code the spec assigns it, and
/// the variants the spec leaves to the calling operation carry none.
#[test]
fn chain_errors_map_to_registered_protocol_codes() {
    let reason = || "reason".to_owned();
    for (error, expected) in [
        (
            RealmAuthorityChainError::SignatureInvalid(reason()),
            Some(arkret_wire::ErrorCode::SignatureInvalid),
        ),
        (
            RealmAuthorityChainError::StationMismatch(reason()),
            Some(arkret_wire::ErrorCode::SignatureInvalid),
        ),
        (
            RealmAuthorityChainError::GenerationMismatch(reason()),
            Some(arkret_wire::ErrorCode::SignatureInvalid),
        ),
        (RealmAuthorityChainError::MaterialIncomplete(reason()), None),
        (RealmAuthorityChainError::ChainBroken(reason()), None),
        (RealmAuthorityChainError::RouteMismatch(reason()), None),
        (RealmAuthorityChainError::NotFresh(reason()), None),
    ] {
        assert_eq!(error.error_code(), expected, "{error:?}");
    }
}

#[derive(Default)]
struct HistoricalKeys {
    keys: BTreeMap<(DidUrl, Timestamp), PublicKeyMaterial>,
}

impl RealmAuthorityKeyDirectory for HistoricalKeys {
    fn public_key(&self, _method: &DidUrl) -> Option<PublicKeyMaterial> {
        None
    }

    fn public_key_at(&self, method: &DidUrl, at: Timestamp) -> Option<PublicKeyMaterial> {
        self.keys.get(&(method.clone(), at)).cloned()
    }
}

fn same_method_rotation() -> (RealmAuthorityBundle, CommittedEventFullView, HistoricalKeys) {
    let old_key = signing_key(0x81);
    let new_key = signing_key(0x82);
    let genesis_event = event(EventKind::RealmCreate, 0);
    let item_event = event(EventKind::MessageCreate, 1);
    let mut genesis_commit = commit(
        0x61,
        0,
        None,
        &genesis_event.event_id,
        0,
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis_event.event_id.clone()),
        STATION_A,
        &old_key,
    );
    let mut item_commit = commit(
        0x62,
        1,
        Some(genesis_commit.commit_id.clone()),
        &item_event.event_id,
        0,
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis_event.event_id.clone()),
        STATION_A,
        &old_key,
    );
    let mut keys = HistoricalKeys::default();
    let mut previous = None;
    for (index, commit) in [&mut genesis_commit, &mut item_commit]
        .into_iter()
        .enumerate()
    {
        let at = issued_at() - SignedDuration::from_secs(40 - index as i64);
        commit.committed_at = at;
        commit.previous_commit_ref = previous;
        commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            canonical::canonical_json_bytes(
                &canonical::unsigned_value(commit, &["commit_id", "signature"]).unwrap(),
            )
            .unwrap(),
        ));
        previous = Some(commit.commit_id.clone());
        commit.signature = sign_detached_object(
            &canonical::unsigned_value(commit, &["signature"]).unwrap(),
            DetachedSignatureContext::StreamCommit,
            method(STATION_A),
            at,
            &old_key,
        )
        .unwrap();
        keys.keys.insert((method(STATION_A), at), public(&old_key));
    }
    let head = CommitStreamHead {
        stream_ref: realm_stream(),
        stream_position: 1,
        commit_id: item_commit.commit_id.clone(),
    };
    let mut assertion = RealmAuthorityCurrentAssertion {
        realm_id: realm_id(),
        current_generation: 0,
        current_service_id: core_id(STATION_A),
        last_handoff_ref: None,
        realm_stream_head: head,
        nonce: Base64UrlString::new(NONCE.to_owned()).unwrap(),
        expires_at: expires_at(),
        signature: placeholder_signature(DetachedSignatureContext::RealmAuthorityCurrentAssertion),
    };
    assertion.signature = sign_detached_object(
        &canonical::unsigned_value(&assertion, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method(STATION_A),
        issued_at(),
        &new_key,
    )
    .unwrap();
    let bundle = RealmAuthorityBundle {
        genesis_event,
        genesis_commit,
        producer_signer_fact: None,
        authority_transitions: vec![],
        current_route_record: route_record(STATION_A, &new_key),
        current_assertion: assertion,
    };
    (
        bundle,
        CommittedEventFullView {
            commit: item_commit,
            event: item_event,
        },
        keys,
    )
}

#[test]
fn same_method_rotation_preserves_historical_genesis_and_receipt_verification() {
    let (bundle, item, keys) = same_method_rotation();
    let verified = verify_realm_authority_bundle(&bundle, &freshness(), &keys).unwrap();
    verified.verify_committed_item(&item, &keys).unwrap();
    assert_eq!(verified.current_generation(), 0);
}

#[test]
fn same_method_rotation_missing_historical_key_fails_closed() {
    let (bundle, item, mut keys) = same_method_rotation();
    let verified = verify_realm_authority_bundle(&bundle, &freshness(), &keys).unwrap();
    keys.keys
        .remove(&(method(STATION_A), item.commit.signature.created_at));
    assert!(matches!(
        verified.verify_committed_item(&item, &keys),
        Err(RealmAuthorityChainError::MaterialIncomplete(_))
    ));
}

#[test]
fn same_method_rotation_current_key_cannot_replace_historical_key() {
    let (bundle, item, mut keys) = same_method_rotation();
    let verified = verify_realm_authority_bundle(&bundle, &freshness(), &keys).unwrap();
    keys.keys.insert(
        (method(STATION_A), item.commit.signature.created_at),
        public(&signing_key(0x82)),
    );
    assert!(matches!(
        verified.verify_committed_item(&item, &keys),
        Err(RealmAuthorityChainError::SignatureInvalid(_))
    ));
    let current_only =
        RealmAuthorityKeyMap::new().with_key(&method(STATION_A), public(&signing_key(0x82)));
    assert!(matches!(
        verify_realm_authority_bundle(&bundle, &freshness(), &current_only),
        Err(RealmAuthorityChainError::SignatureInvalid(_))
    ));
}

#[test]
fn human_original_fact_is_frozen_before_commit_identity_and_governance_signature() {
    use arkret_models_identity::ResolvedSignerKey;
    use arkret_models_kernel::authority_commit::{
        AccountDeviceHistoricalSignerFact, HistoricalProducerSignerFactEntry,
        historical_signer_facts_digest, validate_new_account_device_admission_fact,
    };
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    let seal_fact = |mut commit: StreamCommit| {
        let unsigned = canonical::unsigned_value(&commit, &["commit_id", "signature"]).unwrap();
        commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            canonical::canonical_json_bytes(&unsigned).unwrap(),
        ));
        seal_commit(commit, STATION_B, &signing_key(0xB2))
    };
    let chain = chain();
    let authority = verify(&chain).unwrap();

    let device =
        arkret_wire::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
    let fixture = arkret_test_kit::pcr_genesis::HumanPcrOriginalsFixture::webvh(
        arkret_test_kit::pcr_genesis::HumanPcrFixtureInput {
            station_id: &core_id(STATION_A),
            endpoint: &"https://station.example/".parse().unwrap(),
            root_seed: [66; 32],
            next_root_seed: [67; 32],
            device_seed: [77; 32],
            device_hpke_private_key: [68; 32],
            device_id: device.clone(),
            genesis_salt: arkret_wire::GenesisSalt::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            )
            .unwrap(),
            created_at: issued_at() - SignedDuration::from_secs(10),
        },
    )
    .unwrap();
    let principal = fixture.anchor.did().clone();
    let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        project_did_to_core_id(&principal).unwrap(),
        core_id(STATION_A),
    ));
    let raw = arkret_wire::test_support::raw_event_for_actor_at(
        "ak.invite.create",
        ScopeRef::Realm {
            realm_id: realm_id(),
        },
        actor.clone(),
        json!({
            "invitee_account_id": arkret_wire::AccountId::new(project_did_to_core_id(&principal).unwrap(), core_id(STATION_B)),
            "introduction_evidence_digest": arkret_canonical::canonical_sha256(&json!({"kind":"explicit_address"})).unwrap(),
            "expires_at": expires_at(),
        }),
        now(),
    )
    .unwrap();
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        raw,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let device_seed = [77; 32];
    let vm = DidUrl::new(format!("{principal}#{device}")).unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::from_seed(device_seed, vm.to_string()),
        SignEventOptions::new().with_created_at(now()),
    )
    .unwrap();
    let event = authored.into_event();
    let fact = AccountDeviceHistoricalSignerFact {
        endpoint_bundle_ref: fixture.endpoint_auth_bundle.endpoint_bundle_ref.clone(),
        event_id: event.event_id.clone(),
        actor,
        device_id: device,
        verification_method: vm,
        key: ResolvedSignerKey {
            public_key_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(
                SigningKey::from_bytes(&device_seed)
                    .verifying_key()
                    .as_bytes(),
            ))
            .unwrap(),
            authorization_ref: arkret_wire::CommittedEventRef {
                event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [71; 32]),
                commit_id: StreamCommitId::from_digest([72; 32]),
                stream_ref: StreamRef::Realm {
                    realm_id: RealmId::from_event_id(&EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [73; 32],
                    )),
                },
                stream_position: 2,
            },
            revision_anchor: arkret_wire::CurrentRevision {
                commit_id: StreamCommitId::from_digest([74; 32]),
                stream_position: 3,
            },
            governance_generation: 4,
        },
        accepted_at: issued_at(),
    };
    validate_new_account_device_admission_fact(
        &event,
        Some(&fact),
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    assert!(
        validate_new_account_device_admission_fact(
            &event,
            None,
            arkret_canonical::DigestSuite::Sha256
        )
        .is_err()
    );
    use arkret_models_kernel::authority_commit::validate_new_account_device_admission_fact_for_purpose;
    use arkret_models_kernel::events_payloads::RealmPurpose;
    for purpose in [RealmPurpose::PrincipalControl, RealmPurpose::AgentControl] {
        validate_new_account_device_admission_fact_for_purpose(
            &event,
            purpose,
            None,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        assert!(
            validate_new_account_device_admission_fact_for_purpose(
                &event,
                purpose,
                Some(&fact.clone().into()),
                arkret_canonical::DigestSuite::Sha256
            )
            .is_err()
        );
    }
    for purpose in [
        RealmPurpose::Collaboration,
        RealmPurpose::DirectConversation,
    ] {
        validate_new_account_device_admission_fact_for_purpose(
            &event,
            purpose,
            Some(&fact.clone().into()),
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        assert!(
            validate_new_account_device_admission_fact_for_purpose(
                &event,
                purpose,
                None,
                arkret_canonical::DigestSuite::Sha256
            )
            .is_err()
        );
    }
    let mut accepted = chain.item.clone();
    accepted.event = event;
    accepted.commit.event_ref = accepted.event.event_id.clone();
    accepted.commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    accepted.commit = seal_fact(accepted.commit);
    let verified =
        crate::account_device_signer_evidence::verify_historical_account_device_committed_event(
            &accepted,
            &fact,
            &authority,
            &chain.keys,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
    assert_eq!(verified.fact(), &fact);
    let mut alternate = fact.clone();
    alternate.key.revision_anchor.stream_position += 1;
    assert!(
        crate::account_device_signer_evidence::verify_historical_account_device_committed_event(
            &accepted,
            &alternate,
            &authority,
            &chain.keys,
            arkret_canonical::DigestSuite::Sha256
        )
        .is_err()
    );
    let mut altered = accepted.clone();
    altered.commit.producer_signer_fact_digest = Some(alternate.digest().unwrap());
    let unsigned = canonical::unsigned_value(&altered.commit, &["signature"]).unwrap();
    assert!(
        sign_detached_object(
            &unsigned,
            DetachedSignatureContext::StreamCommit,
            method(STATION_B),
            issued_at(),
            &signing_key(0xB2),
        )
        .is_err()
    );
    assert!(altered.commit.validate_content_address().is_err());
    let mut wrong = fact.clone();
    wrong.key.public_key_base64url = Base64UrlString::new(arkret_canonical::base64url_encode(
        signing_key(22).verifying_key().as_bytes(),
    ))
    .unwrap();
    let mut wrong_accepted = accepted.clone();
    wrong_accepted.commit.producer_signer_fact_digest = Some(wrong.digest().unwrap());
    wrong_accepted.commit = seal_fact(wrong_accepted.commit);
    assert!(
        crate::account_device_signer_evidence::verify_historical_account_device_committed_event(
            &wrong_accepted,
            &wrong,
            &authority,
            &chain.keys,
            arkret_canonical::DigestSuite::Sha256
        )
        .is_err()
    );
    let entry = HistoricalProducerSignerFactEntry {
        target: arkret_wire::CommittedEventRef {
            event_id: accepted.event.event_id.clone(),
            commit_id: accepted.commit.commit_id.clone(),
            stream_ref: accepted.commit.stream_ref.clone(),
            stream_position: accepted.commit.stream_position,
        },
        producer_signer_fact: fact.clone().into(),
    };
    entry.validate_target(&accepted).unwrap();
    assert!(historical_signer_facts_digest(&[entry.clone(), entry.clone()]).is_err());
    assert_ne!(
        historical_signer_facts_digest(&[]).unwrap(),
        historical_signer_facts_digest(&[entry]).unwrap()
    );
    let inventory_entry = HistoricalProducerSignerFactEntry {
        target: arkret_wire::CommittedEventRef {
            event_id: accepted.event.event_id.clone(),
            commit_id: accepted.commit.commit_id.clone(),
            stream_ref: accepted.commit.stream_ref.clone(),
            stream_position: accepted.commit.stream_position,
        },
        producer_signer_fact: fact.clone().into(),
    };
    use arkret_models_kernel::authority_commit::validate_historical_signer_fact_inventory;
    validate_historical_signer_fact_inventory(
        std::slice::from_ref(&inventory_entry),
        &[accepted.clone()],
    )
    .unwrap();
    assert!(validate_historical_signer_fact_inventory(&[], &[accepted.clone()]).is_err());
    assert!(
        validate_historical_signer_fact_inventory(std::slice::from_ref(&inventory_entry), &[])
            .is_err()
    );
    assert!(
        validate_historical_signer_fact_inventory(
            &[inventory_entry.clone(), inventory_entry],
            &[accepted.clone()]
        )
        .is_err()
    );
    let mut unsupported_digest = accepted.commit.clone();
    unsupported_digest.producer_signer_fact_digest =
        Some(Hash::new(format!("blake3:{}", "00".repeat(32))).unwrap());
    assert!(unsupported_digest.validate_shape().is_err());
    let scan_request = arkret_wire::StreamScanRequestBody {
        stream_ref: accepted.commit.stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::Before(Some(
            accepted.commit.stream_position + 1,
        )),
        limit: 1,
    };
    let page = arkret_models_kernel::authority_commit::PeerStreamScanResponseBody {
        endpoint_auth_bundles: Vec::new(),
        committed_events: vec![CommittedEventView::Full(accepted.clone())],
        readable_floor: Some(arkret_wire::ReadableFloor {
            oldest_position: accepted.commit.stream_position,
            floor_commit_id: accepted.commit.commit_id.clone(),
            floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
        }),
        truncated: false,
        producer_signer_facts: vec![fact.clone().into()],
    };
    page.validate_for_request(&scan_request).unwrap();
    let mut missing = page.clone();
    missing.producer_signer_facts.clear();
    assert!(missing.validate_for_request(&scan_request).is_err());
    let mut duplicate = page.clone();
    duplicate
        .producer_signer_facts
        .push(duplicate.producer_signer_facts[0].clone());
    assert!(duplicate.validate_for_request(&scan_request).is_err());
    let mut withheld = page.clone();
    withheld.committed_events = vec![CommittedEventView::Withheld(
        arkret_wire::CommittedEventWithheldView {
            commit: accepted.commit.clone(),
            event_disclosure: arkret_wire::EventDisclosure {
                status: arkret_wire::EventDisclosureStatus::Withheld,
            },
        },
    )];
    assert!(withheld.validate_for_request(&scan_request).is_err());
    withheld.producer_signer_facts.clear();
    withheld.validate_for_request(&scan_request).unwrap();
    let mut wrong_source = page;
    wrong_source.producer_signer_facts[0] = alternate.into();
    assert!(wrong_source.validate_for_request(&scan_request).is_err());
    use arkret_models_kernel::governance::invite_addressing::InviteDeliveryRequestBody;
    let delivery = InviteDeliveryRequestBody::new(
        accepted.event.clone(), accepted.commit.clone(), fact.clone(),
        vec![serde_json::from_value(json!({"service_kind":"station", "service_id":core_id(STATION_B), "source":"invite"})).unwrap()],
        serde_json::from_value(json!({
            "account_id": {"principal_id": project_did_to_core_id(&principal).unwrap(), "station_id":core_id(STATION_B)},
        })).unwrap(),
        serde_json::from_value(json!({"kind":"explicit_address"})).unwrap(),
        vec![fixture.endpoint_auth_bundle.clone()],
    ).unwrap();
    for entries in [vec![], vec![fixture.endpoint_auth_bundle.clone(); 2]] {
        let mut invalid = delivery.clone();
        invalid.endpoint_auth_bundles = entries;
        assert!(invalid.validate_minimal().is_err());
        assert!(invalid.validate_for_submission().is_err());
        assert!(
            crate::account_device_signer_evidence::verify_invite_delivery_account_device_signer(
                &invalid,
                &authority,
                &chain.keys
            )
            .is_err()
        );
    }
    let mut invalid = delivery.clone();
    invalid.endpoint_auth_bundles[0].endpoint_bundle_ref =
        arkret_wire::EndpointBundleRef::from_digest([0xcc; 32]);
    assert!(invalid.validate_for_submission().is_err());
    let mut missing_bundles = serde_json::to_value(&delivery).unwrap();
    missing_bundles
        .as_object_mut()
        .unwrap()
        .remove("endpoint_auth_bundles");
    assert!(serde_json::from_value::<InviteDeliveryRequestBody>(missing_bundles).is_err());
    let mut forged_bundle = delivery.clone();
    forged_bundle.endpoint_auth_bundles[0]
        .bundle
        .generation_entries[0]
        .certificate
        .anchor_device_pop_signature =
        Base64UrlString::new(arkret_canonical::base64url_encode([0; 64])).unwrap();
    forged_bundle.endpoint_auth_bundles[0].endpoint_bundle_ref = forged_bundle
        .endpoint_auth_bundles[0]
        .bundle
        .content_ref()
        .unwrap();
    assert!(forged_bundle.validate_for_submission().is_err());
    assert!(
        crate::account_device_signer_evidence::verify_invite_delivery_account_device_signer(
            &forged_bundle,
            &authority,
            &chain.keys,
        )
        .is_err()
    );
    let verified_invite =
        crate::account_device_signer_evidence::verify_invite_delivery_account_device_signer(
            &delivery,
            &authority,
            &chain.keys,
        )
        .unwrap();
    assert_eq!(verified_invite.fact(), &fact);
    let reopened: InviteDeliveryRequestBody =
        serde_json::from_value(serde_json::to_value(&delivery).unwrap()).unwrap();
    reopened.validate_for_submission().unwrap();
    crate::account_device_signer_evidence::verify_invite_delivery_account_device_signer(
        &reopened,
        &authority,
        &chain.keys,
    )
    .unwrap();
    let mut missing_source = serde_json::to_value(&delivery).unwrap();
    missing_source
        .as_object_mut()
        .unwrap()
        .remove("producer_signer_fact");
    assert!(serde_json::from_value::<InviteDeliveryRequestBody>(missing_source).is_err());
    let mut sibling_target = delivery.clone();
    sibling_target.invite_commit.event_ref =
        EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [99; 32]);
    sibling_target.invite_commit = seal_fact(sibling_target.invite_commit);
    assert!(
        crate::account_device_signer_evidence::verify_invite_delivery_account_device_signer(
            &sibling_target,
            &authority,
            &chain.keys
        )
        .is_err()
    );
    let mut wrong_source = delivery.clone();
    wrong_source
        .producer_signer_fact
        .key
        .revision_anchor
        .stream_position += 1;
    assert!(
        crate::account_device_signer_evidence::verify_invite_delivery_account_device_signer(
            &wrong_source,
            &authority,
            &chain.keys
        )
        .is_err()
    );
    let mut wrong_invite_key = delivery.clone();
    wrong_invite_key.producer_signer_fact = wrong.clone();
    wrong_invite_key.invite_commit.producer_signer_fact_digest = Some(wrong.digest().unwrap());
    wrong_invite_key.invite_commit = seal_fact(wrong_invite_key.invite_commit);
    wrong_invite_key.validate_minimal().unwrap();
    assert!(
        crate::account_device_signer_evidence::verify_invite_delivery_account_device_signer(
            &wrong_invite_key,
            &authority,
            &chain.keys
        )
        .is_err()
    );
    let mut wrong_governance = delivery.clone();
    wrong_governance.invite_commit =
        seal_commit(wrong_governance.invite_commit, STATION_B, &signing_key(22));
    wrong_governance.validate_minimal().unwrap();
    assert!(
        crate::account_device_signer_evidence::verify_invite_delivery_account_device_signer(
            &wrong_governance,
            &authority,
            &chain.keys
        )
        .is_err()
    );
    let mut exact_legacy = delivery;
    exact_legacy.invite_commit.producer_signer_fact_digest = None;
    exact_legacy.invite_commit = seal_fact(exact_legacy.invite_commit);
    assert!(exact_legacy.validate_minimal().is_err());
    assert!(exact_legacy.validate_for_submission().is_err());

    let mut legacy = accepted;
    legacy.commit.producer_signer_fact_digest = None;
    legacy.commit = seal_fact(legacy.commit);
    authority
        .verify_committed_item(&legacy, &chain.keys)
        .unwrap();
    let wire = serde_json::to_value(&legacy.commit).unwrap();
    assert!(wire.get("producer_signer_fact_digest").is_none());
    let reopened: StreamCommit = serde_json::from_value(wire).unwrap();
    reopened.validate_content_address().unwrap();
}

fn bind_handoff_to_successor(chain: &mut Chain) {
    let id = chain.bundle.authority_transitions[0]
        .handoff
        .handoff_id
        .clone();
    let key = signing_key(0xB2);
    chain.item.commit.authority_ref = StreamCommitAuthorityRef::Handoff(id.clone());
    chain.item.commit = seal_commit(chain.item.commit.clone(), STATION_B, &key);
    let assertion = &mut chain.bundle.current_assertion;
    assertion.last_handoff_ref = Some(id);
    assertion.realm_stream_head.commit_id = chain.item.commit.commit_id.clone();
    assertion.signature = sign_detached_object(
        &canonical::unsigned_value(assertion, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method(STATION_B),
        issued_at(),
        &key,
    )
    .unwrap();
}

#[test]
fn handoff_inventory_digest_is_bound_by_both_real_station_signatures() {
    let mut chain = chain();
    let transition = &mut chain.bundle.authority_transitions[0];
    transition.handoff.private_state_digest = hash('c').as_str().to_owned();
    transition.handoff = seal_handoff(
        transition.handoff.clone(),
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
        &signing_key(0xA1),
        &signing_key(0xB2),
    );
    bind_handoff_to_successor(&mut chain);
    verify(&chain).unwrap();
    let original = chain.bundle.authority_transitions[0].handoff.clone();
    chain.bundle.authority_transitions[0]
        .handoff
        .private_state_digest = hash('d').as_str().to_owned();
    assert!(verify(&chain).is_err());
    let handoff = &mut chain.bundle.authority_transitions[0].handoff;
    *handoff = seal_handoff(
        handoff.clone(),
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
        &signing_key(0xA1),
        &signing_key(0xB2),
    );
    handoff.new_authority_acceptance_signature =
        original.new_authority_acceptance_signature.clone();
    bind_handoff_to_successor(&mut chain);
    assert!(verify(&chain).is_err());
    chain.bundle.authority_transitions[0].handoff = original;
    bind_handoff_to_successor(&mut chain);
    verify(&chain).unwrap();
}

#[test]
fn signed_handoff_preserves_the_mls_admission_floor() {
    let mut chain = chain();
    let transition = &mut chain.bundle.authority_transitions[0];
    transition.handoff.mls_admission_floor_at = Some(issued_at());
    transition.handoff = seal_handoff(
        transition.handoff.clone(),
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
        &signing_key(0xA1),
        &signing_key(0xB2),
    );
    bind_handoff_to_successor(&mut chain);
    verify(&chain).unwrap();
    let original = &chain.bundle.authority_transitions[0].handoff;
    let mut wire = serde_json::to_value(original).unwrap();
    assert_eq!(
        original,
        &serde_json::from_value::<RealmAuthorityHandoff>(wire.clone()).unwrap()
    );
    wire["mls_admission_floor_at"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<RealmAuthorityHandoff>(wire).is_err());
    chain.bundle.authority_transitions[0]
        .handoff
        .mls_admission_floor_at = None;
    assert!(verify(&chain).is_err());
}

#[test]
fn new_handoff_submission_requires_signed_inventory_and_exact_snapshot_original() {
    use arkret_models_kernel::authority_commit::AuthorityRealmAuthorityHandoffRequestBody;
    use arkret_wire::{HistoryAccess, RealmStateSnapshot, RetentionAndHistoryFloor};
    let mut chain = chain();
    let finalize_event = |raw: Event| {
        let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            raw,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        arkret_signatures::sign_event(
            &mut authored,
            &arkret_signatures::Ed25519DetachedJwsSigner::from_seed(
                [5; 32],
                "did:web:founder.example#ak:device:0196419b-0000-7000-8000-000000000001",
            ),
            arkret_signatures::SignEventOptions::new().with_created_at(issued_at()),
        )
        .unwrap();
        authored.into_event()
    };
    // Build a canonical Genesis first: its content address is the Realm identity on every reopen.
    let mut genesis = chain.bundle.genesis_event.clone();
    let object = arkret_models_kernel::events_payloads::realm::RealmGenesis::new(
        arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration,
        arkret_wire::GenesisSalt::new(arkret_canonical::base64url_encode([31; 32])).unwrap(),
        arkret_wire::TrustDomainId::new("ak:trust_domain:founder.example").unwrap(),
        arkret_wire::SecurityClass::Standard,
        core_id(STATION_A),
        arkret_wire::JoinRule::Invite,
        HistoryAccess::AllHistoryForCurrentMembers,
        arkret_wire::Discoverability::Unlisted,
        None,
        None,
    )
    .unwrap();
    genesis.payload = serde_json::from_value(
        arkret_models_kernel::events_payloads::realm::RealmCreatePayload::new(object)
            .to_value()
            .unwrap(),
    )
    .unwrap();
    genesis.scope_ref = ScopeRef::RealmGenesis;
    genesis.producer_proof = None;
    let genesis = finalize_event(genesis);
    let cut_realm = RealmId::from_event_id(&genesis.event_id);
    let cut_stream = StreamRef::Realm {
        realm_id: cut_realm.clone(),
    };
    let seal_original = |mut value: StreamCommit, station: &str, key: &SigningKey| {
        let unsigned = canonical::unsigned_value(&value, &["commit_id", "signature"]).unwrap();
        value.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            canonical::canonical_json_bytes(&unsigned).unwrap(),
        ));
        seal_commit(value, station, key)
    };
    chain.bundle.genesis_event = genesis.clone();
    chain.bundle.genesis_commit.stream_ref = cut_stream.clone();
    chain.bundle.genesis_commit.event_ref = genesis.event_id.clone();
    chain.bundle.genesis_commit.authority_ref =
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis.event_id.clone());
    chain.bundle.genesis_commit =
        seal_original(chain.bundle.genesis_commit, STATION_A, &signing_key(0xA1));
    let transition = &mut chain.bundle.authority_transitions[0];
    transition.change_event.scope_ref = ScopeRef::Realm {
        realm_id: cut_realm.clone(),
    };
    transition.change_event.producer_proof = None;
    transition.change_event.payload.insert(
        "expected_realm_stream_commit_id".into(),
        json!(chain.bundle.genesis_commit.commit_id),
    );
    transition.change_event = finalize_event(transition.change_event.clone());
    transition.change_commit.stream_ref = cut_stream.clone();
    transition.change_commit.event_ref = transition.change_event.event_id.clone();
    transition.change_commit.previous_commit_ref =
        Some(chain.bundle.genesis_commit.commit_id.clone());
    transition.change_commit.authority_ref =
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis.event_id);
    transition.change_commit = seal_original(
        transition.change_commit.clone(),
        STATION_A,
        &signing_key(0xA1),
    );
    transition.handoff.realm_id = cut_realm.clone();
    transition.handoff.change_event_ref = transition.change_event.event_id.clone();
    transition.handoff.change_commit_id = transition.change_commit.commit_id.clone();
    chain.bundle.current_assertion.realm_id = cut_realm.clone();
    // The imported post-cut item is independently valid, but remains outside this frozen cut.
    chain.item.event.scope_ref = ScopeRef::Realm {
        realm_id: cut_realm.clone(),
    };
    chain.item.event.producer_proof = None;
    chain.item.event = finalize_event(chain.item.event);
    chain.item.commit.stream_ref = cut_stream.clone();
    chain.item.commit.event_ref = chain.item.event.event_id.clone();
    chain.item.commit.previous_commit_ref = Some(transition.change_commit.commit_id.clone());
    chain.item.commit = seal_original(chain.item.commit, STATION_B, &signing_key(0xB2));
    let transition = &chain.bundle.authority_transitions[0];
    let heads = vec![CommitStreamHead {
        stream_ref: cut_stream.clone(),
        stream_position: transition.change_commit.stream_position,
        commit_id: transition.change_commit.commit_id.clone(),
    }];
    let mut snapshot = RealmStateSnapshot {
        snapshot_id: RealmSnapshotId::from_digest([0; 32]),
        realm_id: cut_realm,
        governance_generation: 0,
        visible_stream_heads: heads.clone(),
        current_state_entries: vec![],
        retention_and_history_floor: RetentionAndHistoryFloor {
            history_access: HistoryAccess::AllHistoryForCurrentMembers,
            stream_floors: vec![arkret_wire::StreamHistoryFloor {
                stream_ref: cut_stream,
                oldest_position: 0,
            }],
        },
        created_at: issued_at(),
        signature: placeholder_signature(DetachedSignatureContext::RealmSnapshot),
    };
    let unsigned = canonical::unsigned_value(&snapshot, &["snapshot_id", "signature"]).unwrap();
    snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
        canonical::canonical_json_bytes(&unsigned).unwrap(),
    ));
    snapshot.signature = sign_detached_object(
        &canonical::unsigned_value(&snapshot, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmSnapshot,
        method(STATION_A),
        issued_at(),
        &signing_key(0xA1),
    )
    .unwrap();
    let mut handoff = transition.handoff.clone();
    handoff.snapshot_ref = snapshot.snapshot_id.clone();
    handoff.final_stream_heads_digest =
        Hash::new(arkret_canonical::canonical_sha256(&heads).unwrap()).unwrap();
    let private_handoff_manifest = arkret_models_kernel::authority_commit::PrivateHandoffManifest {
        realm_id: handoff.realm_id.clone(),
        governance_generation: handoff.from_generation,
        final_stream_heads_digest: handoff.final_stream_heads_digest.clone(),
        nonce: NONCE.to_owned(),
        state_digest: Hash::new(arkret_canonical::canonical_sha256(&json!({})).unwrap()).unwrap(),
    };
    handoff.private_state_digest = private_handoff_manifest.digest().unwrap().to_string();
    handoff = seal_handoff(
        handoff,
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
        &signing_key(0xA1),
        &signing_key(0xB2),
    );
    chain.bundle.authority_transitions[0].handoff = handoff.clone();
    chain.bundle.current_assertion.realm_stream_head = heads[0].clone();
    chain.bundle.current_assertion.last_handoff_ref = Some(handoff.handoff_id.clone());
    chain.bundle.current_assertion.signature = sign_detached_object(
        &canonical::unsigned_value(&chain.bundle.current_assertion, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method(STATION_B),
        issued_at(),
        &signing_key(0xB2),
    )
    .unwrap();
    verify(&chain).unwrap();
    let request = AuthorityRealmAuthorityHandoffRequestBody {
        private_state: private_handoff_manifest.into(),
        handoff,
        final_stream_heads: heads,
        snapshot: snapshot.manifest().unwrap(),
        authority_bundle: chain.bundle.clone(),
    };
    request.validate_shape().unwrap();
    request.validate_imported_signer_facts(&[], &[]).unwrap();
    chain.item.validate_shape().unwrap();
    chain.item.commit.validate_content_address().unwrap();
    assert!(
        request
            .validate_imported_signer_facts(&[], &[chain.item.clone()])
            .is_err()
    );
    let reopened: AuthorityRealmAuthorityHandoffRequestBody =
        serde_json::from_value(serde_json::to_value(&request).unwrap()).unwrap();
    reopened.validate_shape().unwrap();
    let mut missing = serde_json::to_value(&request).unwrap();
    missing.as_object_mut().unwrap().remove("private_state");
    assert!(serde_json::from_value::<AuthorityRealmAuthorityHandoffRequestBody>(missing).is_err());
    let mut altered = request;
    altered.snapshot.retention_and_history_floor.history_access = HistoryAccess::SinceJoin;
    assert!(altered.validate_shape().is_err());
}

#[test]
fn bot_update_requires_the_signing_service_and_exact_private_predecessor() {
    use arkret_models_identity::ServiceHistoricalSigningKey;
    use arkret_models_kernel::authority_commit::{
        HistoricalProducerSignerFact, ServiceHistoricalSignerFact,
    };
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    let chain = chain();
    let suite = arkret_canonical::DigestSuite::Sha256;
    let actor = arkret_wire::ActorId::service(core_id("did:web:applet.example"));
    let scope = ScopeRef::Realm {
        realm_id: realm_id(),
    };
    let applet =
        arkret_wire::AppletId::new("ak:applet:018f0f51-7b44-7a2e-8c2f-9b1d6e3a4c5d").unwrap();
    let mut raw = arkret_wire::test_support::raw_event_for_actor_at(
        "ak.realm.actor.update",
        ScopeRef::RealmControl { realm_id: realm_id() },
        actor.clone(),
        json!({"bot_id":"ak:bot:AVauOonCi85thnMecy5MopqVPIzhJK8a1GcxI5nkGNJT","profile":{"display_name":"Updated Bot"},"expected_commit_id":StreamCommitId::from_digest([32;32])}),
        now(),
    )
    .unwrap();
    raw.applet_id = Some(applet.clone());
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(raw, suite).unwrap();
    let seed = [78; 32];
    let vm = DidUrl::new("did:web:applet.example#producer").unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::from_seed(seed, vm.to_string()),
        SignEventOptions::new().with_created_at(now()),
    )
    .unwrap();
    let event = authored.into_event();
    let coordinate = |byte| arkret_wire::CommittedEventRef {
        event_id: EventId::from_digest(suite, [byte; 32]),
        commit_id: StreamCommitId::from_digest([byte; 32]),
        stream_ref: StreamRef::Realm {
            realm_id: realm_id(),
        },
        stream_position: 0,
    };
    let fact = ServiceHistoricalSignerFact {
        event_id: event.event_id.clone(),
        actor,
        verification_method: vm,
        key: ServiceHistoricalSigningKey {
            public_key_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(
                SigningKey::from_bytes(&seed).verifying_key().as_bytes(),
            ))
            .unwrap(),
            applet_id: applet,
            registration_epoch: Hash::new(format!("sha256:{}", "12".repeat(32))).unwrap(),
            registration_ref: coordinate(31),
            authorization_ref: arkret_wire::CommittedEventRef {
                stream_ref: StreamRef::RealmControl {
                    realm_id: realm_id(),
                },
                ..coordinate(32)
            },
            effective_scope: scope,
        },
        accepted_at: chain.item.commit.committed_at,
    };
    let verify_source = |fact: ServiceHistoricalSignerFact| {
        crate::account_device_signer_evidence::verify_historical_producer_event_signature(
            &event,
            &HistoricalProducerSignerFact::Service(fact),
            suite,
        )
    };
    verify_source(fact.clone()).unwrap();
    let mut wrong = fact.clone();
    wrong.actor = arkret_wire::ActorId::service(core_id("did:web:other.example"));
    assert!(verify_source(wrong).is_err());
    let mut wrong = fact.clone();
    wrong.key.authorization_ref.commit_id = StreamCommitId::from_digest([33; 32]);
    assert!(verify_source(wrong).is_err());
    let mut wrong = fact.clone();
    wrong.key.authorization_ref = coordinate(32);
    assert!(verify_source(wrong).is_err());
    let mut wrong = fact;
    wrong.key.public_key_base64url = Base64UrlString::new(arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&[79; 32]).verifying_key().as_bytes(),
    ))
    .unwrap();
    assert!(verify_source(wrong).is_err());
}

#[test]
fn service_original_fact_verifies_real_proof_and_rejects_replacement_installation() {
    use arkret_models_identity::ServiceHistoricalSigningKey;
    use arkret_models_kernel::authority_commit::{
        HistoricalProducerSignerFact, ServiceHistoricalSignerFact,
    };
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    let chain = chain();
    let authority = verify(&chain).unwrap();
    let suite = arkret_canonical::DigestSuite::Sha256;
    let actor = arkret_wire::ActorId::service(core_id("did:web:applet.example"));
    let scope = ScopeRef::Realm {
        realm_id: realm_id(),
    };
    let applet =
        arkret_wire::AppletId::new("ak:applet:018f0f51-7b44-7a2e-8c2f-9b1d6e3a4c5d").unwrap();
    let mut raw = arkret_wire::test_support::raw_event_for_actor_at(
        "ak.message.create",
        scope.clone(),
        actor.clone(),
        json!({"content":{"kind":"ak.content.text","text":"service original"}}),
        now(),
    )
    .unwrap();
    raw.applet_id = Some(applet.clone());
    raw.authorization_ref =
        Some(arkret_wire::GrantId::from_event_id(&EventId::from_digest(suite, [32; 32])).into());
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(raw, suite).unwrap();
    let seed = [78; 32];
    let vm = DidUrl::new("did:web:applet.example#producer").unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::from_seed(seed, vm.to_string()),
        SignEventOptions::new().with_created_at(now()),
    )
    .unwrap();
    let event = authored.into_event();
    let coordinate = |byte| arkret_wire::CommittedEventRef {
        event_id: EventId::from_digest(suite, [byte; 32]),
        commit_id: StreamCommitId::from_digest([byte; 32]),
        stream_ref: StreamRef::Realm {
            realm_id: realm_id(),
        },
        stream_position: 0,
    };
    let fact = ServiceHistoricalSignerFact {
        event_id: event.event_id.clone(),
        actor,
        verification_method: vm,
        key: ServiceHistoricalSigningKey {
            public_key_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(
                SigningKey::from_bytes(&seed).verifying_key().as_bytes(),
            ))
            .unwrap(),
            applet_id: applet,
            registration_epoch: Hash::new(format!("sha256:{}", "12".repeat(32))).unwrap(),
            registration_ref: coordinate(31),
            authorization_ref: coordinate(32),
            effective_scope: scope,
        },
        accepted_at: chain.item.commit.committed_at,
    };
    let mut full = chain.item.clone();
    full.event = event;
    full.commit.event_ref = full.event.event_id.clone();
    full.commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    let unsigned = canonical::unsigned_value(&full.commit, &["commit_id", "signature"]).unwrap();
    full.commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        canonical::canonical_json_bytes(&unsigned).unwrap(),
    ));
    full.commit = seal_commit(full.commit, STATION_B, &signing_key(0xB2));
    let source: HistoricalProducerSignerFact = fact.clone().into();
    assert!(
        arkret_models_kernel::authority_commit::validate_new_producer_admission_fact(
            &full.event,
            None,
            suite
        )
        .is_err()
    );
    crate::account_device_signer_evidence::verify_historical_producer_committed_event(
        &full,
        &source,
        &authority,
        &chain.keys,
        suite,
    )
    .unwrap();
    let mut replaced = fact.clone();
    replaced.key.public_key_base64url = Base64UrlString::new(arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&[79; 32]).verifying_key().as_bytes(),
    ))
    .unwrap();
    assert!(
        crate::account_device_signer_evidence::verify_historical_producer_event_signature(
            &full.event,
            &replaced.into(),
            suite
        )
        .is_err()
    );
    let mut replaced = fact.clone();
    replaced.key.registration_epoch = Hash::new(format!("sha256:{}", "13".repeat(32))).unwrap();
    assert!(
        crate::account_device_signer_evidence::verify_historical_producer_committed_event(
            &full,
            &replaced.into(),
            &authority,
            &chain.keys,
            suite
        )
        .is_err()
    );
    let mut replaced = fact;
    replaced.key.authorization_ref = coordinate(33);
    assert!(
        crate::account_device_signer_evidence::verify_historical_producer_committed_event(
            &full,
            &replaced.into(),
            &authority,
            &chain.keys,
            suite
        )
        .is_err()
    );
}

#[test]
fn human_pcr_rejects_even_a_fully_service_signed_handoff_chain() {
    let chain = chain_with_purpose("principal_control");
    verify_history_signatures(
        &chain.bundle.genesis_event,
        &chain.bundle.genesis_commit,
        &chain.bundle.authority_transitions,
        &chain.keys,
    )
    .unwrap();
    let error = verify_realm_authority_bundle(
        &chain.bundle,
        &RealmAuthorityFreshness::new(now(), Base64UrlString::new(NONCE).unwrap()),
        &chain.keys,
    )
    .unwrap_err();
    assert!(error.to_string().contains("Human PCR"), "{error}");
    assert!(chain.bundle.validate_shape().is_err());
}

#[test]
fn agent_pcr_rejects_even_a_fully_service_signed_handoff_chain() {
    let chain = chain_with_purpose("agent_control");
    verify_history_signatures(
        &chain.bundle.genesis_event,
        &chain.bundle.genesis_commit,
        &chain.bundle.authority_transitions,
        &chain.keys,
    )
    .unwrap();
    let error = verify_realm_authority_bundle(
        &chain.bundle,
        &RealmAuthorityFreshness::new(now(), Base64UrlString::new(NONCE).unwrap()),
        &chain.keys,
    )
    .unwrap_err();
    assert!(error.to_string().contains("Agent PCR"), "{error}");
    assert!(chain.bundle.validate_shape().is_err());
}

#[test]
fn agent_original_station_reads_and_same_identity_updates_remain_valid() {
    assert_fixed_station_endpoint_and_key_updates("agent_control");
}

#[test]
fn immutable_genesis_restriction_distinguishes_human_from_delegated_subjects() {
    use arkret_wire::{ActorId, AuthorizationRef, GenesisGovernance};
    let original = chain_with_purpose("principal_control").bundle.genesis_event;
    let governance = GenesisGovernance::from_genesis(&original).unwrap();
    assert!(governance.is_human());
    governance.validate_current(&core_id(STATION_A), 0).unwrap();
    assert!(governance.validate_current(&core_id(STATION_B), 0).is_err());
    assert!(governance.validate_current(&core_id(STATION_A), 1).is_err());
    assert!(governance.require_transferable().is_err());
    let mut delegated = original.clone();
    delegated.executed_by = Some(ActorId::service(core_id(STATION_A)));
    assert!(GenesisGovernance::from_genesis(&delegated).is_err());
    delegated.authorization_ref =
        Some(AuthorizationRef::new(original.event_id.to_string()).unwrap());
    assert_eq!(
        GenesisGovernance::from_genesis(&delegated).unwrap(),
        GenesisGovernance::Organization
    );
    GenesisGovernance::Organization
        .require_transferable()
        .unwrap();
    let agent_genesis = chain_with_purpose("agent_control").bundle.genesis_event;
    let agent = GenesisGovernance::from_genesis(&agent_genesis).unwrap();
    assert!(matches!(agent, GenesisGovernance::Agent(_)));
    assert!(agent.is_principal_control());
    agent.validate_current(&core_id(STATION_A), 0).unwrap();
    assert!(agent.validate_current(&core_id(STATION_B), 0).is_err());
    assert!(agent.validate_current(&core_id(STATION_A), 1).is_err());
    assert!(agent.require_transferable().is_err());
    for mutation in [
        "foreign_controller",
        "foreign_governor",
        "service_controller",
        "self_controller",
    ] {
        let mut invalid = agent_genesis.clone();
        match mutation {
            "foreign_controller" => {
                invalid.executed_by = Some(ActorId::account(arkret_wire::AccountId::new(
                    DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
                    core_id(STATION_B),
                )))
            }
            "foreign_governor" => {
                invalid.payload.get_mut("object").unwrap()["governance_station_id"] =
                    json!(core_id(STATION_B));
            }
            "service_controller" => {
                invalid.executed_by = Some(ActorId::service(core_id(STATION_A)))
            }
            _ => invalid.executed_by = Some(invalid.actor_id.clone()),
        }
        assert!(
            GenesisGovernance::from_genesis(&invalid).is_err(),
            "{mutation}"
        );
    }
    delegated.payload = serde_json::from_value(json!({"object":{"purpose":"unknown"}})).unwrap();
    assert!(GenesisGovernance::from_genesis(&delegated).is_err());
}

#[test]
fn fixed_human_private_authority_accepts_same_station_endpoint_and_key_updates_without_a_tenure() {
    assert_fixed_station_endpoint_and_key_updates("principal_control");
}

#[test]
fn direct_governance_accepts_original_station_reads_and_same_identity_updates() {
    assert_fixed_station_endpoint_and_key_updates("direct_conversation");
}

fn assert_fixed_station_endpoint_and_key_updates(purpose: &str) {
    let mut chain = chain_with_purpose(purpose);
    chain.bundle.authority_transitions.clear();
    chain.bundle.current_assertion.current_service_id = core_id(STATION_A);
    chain.bundle.current_assertion.current_generation = 0;
    let head = CommitStreamHead {
        stream_ref: StreamRef::Realm {
            realm_id: chain.bundle.current_assertion.realm_id.clone(),
        },
        stream_position: 0,
        commit_id: chain.bundle.genesis_commit.commit_id.clone(),
    };
    chain.bundle.current_assertion.last_handoff_ref = None;
    chain.bundle.current_assertion.realm_stream_head = head;
    for rotated in [false, true] {
        let key = signing_key(if rotated { 0xC3 } else { 0xA1 });
        let method = if rotated {
            DidUrl::new(format!("{STATION_A}#rotated-authority")).unwrap()
        } else {
            method(STATION_A)
        };
        let mut doc = serde_json::to_value(route_document(STATION_A, &key)).unwrap();
        doc["verificationMethod"][0]["id"] = json!(method);
        doc["authentication"] = json!([method]);
        doc["assertionMethod"] = json!([method]);
        doc["service"][0]["serviceEndpoint"] = json!(if rotated {
            "https://new-deployment.example/"
        } else {
            "https://old-deployment.example/"
        });
        let resolution = crate::build_authenticated_did_web_service_resolution(
            core_id(STATION_A),
            "station".into(),
            serde_json::from_value(doc).unwrap(),
            now(),
        )
        .unwrap();
        chain.bundle.current_route_record = resolution.clone();
        chain.bundle.current_assertion.signature = sign_detached_object(
            &canonical::unsigned_value(&chain.bundle.current_assertion, &["signature"]).unwrap(),
            DetachedSignatureContext::RealmAuthorityCurrentAssertion,
            method.clone(),
            issued_at(),
            &key,
        )
        .unwrap();
        chain.keys = chain.keys.with_key(&method, public(&key));
        let verified = verify(&chain).unwrap();
        assert_eq!(verified.current_generation(), 0);
        assert_eq!(verified.current_service_id(), &core_id(STATION_A));
    }
}

#[test]
fn a_different_delegated_genesis_cannot_reclassify_an_existing_human_realm() {
    let mut chain = chain_with_purpose("principal_control");
    let human_realm = chain.bundle.current_assertion.realm_id.clone();
    let mut fake = chain.bundle.genesis_event.clone();
    fake.executed_by = Some(arkret_wire::ActorId::service(core_id(STATION_A)));
    fake.authorization_ref = Some(fake.event_id.clone().into());
    fake.refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    assert_ne!(fake.require_realm_id().unwrap(), human_realm);
    chain.bundle.genesis_event = fake;
    assert!(chain.bundle.validate_shape().is_err());
    assert!(verify(&chain).is_err());
}

#[test]
fn direct_governance_rejects_a_fully_signed_handoff_and_foreign_current() {
    let chain = chain_with_purpose("direct_conversation");
    verify_history_signatures(
        &chain.bundle.genesis_event,
        &chain.bundle.genesis_commit,
        &chain.bundle.authority_transitions,
        &chain.keys,
    )
    .unwrap();
    let restriction =
        arkret_wire::GenesisGovernance::from_genesis(&chain.bundle.genesis_event).unwrap();
    assert!(!restriction.is_principal_control());
    assert!(!restriction.is_human());
    restriction
        .validate_current(&core_id(STATION_A), 0)
        .unwrap();
    assert!(
        restriction
            .validate_current(&core_id(STATION_B), 0)
            .is_err()
    );
    assert!(
        restriction
            .validate_current(&core_id(STATION_A), 1)
            .is_err()
    );
    assert!(restriction.require_transferable().is_err());
    assert!(chain.bundle.validate_shape().is_err());
    let error = verify(&chain).unwrap_err();
    assert!(error.to_string().contains("Direct Conversation"), "{error}");
    let error = walk_history_parts(
        &chain.bundle.current_assertion.realm_id,
        &chain.bundle.genesis_event,
        &chain.bundle.genesis_commit,
        &chain.bundle.authority_transitions,
    )
    .unwrap_err();
    assert!(error.to_string().contains("Direct Conversation"), "{error}");
}

#[test]
fn non_organization_public_bundle_omits_and_rejects_the_new_fact() {
    let chain = chain();
    verify_realm_authority_bundle(&chain.bundle, &freshness(), &chain.keys).unwrap();
    let original = serde_json::to_value(&chain.bundle).unwrap();
    assert!(original.get("producer_signer_fact").is_none());
    let mut with_null = original;
    with_null["producer_signer_fact"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<RealmAuthorityBundle>(with_null).is_err());
    let mut with_fact = serde_json::to_value(&chain.bundle).unwrap();
    with_fact["producer_signer_fact"] = serde_json::json!({});
    assert!(serde_json::from_value::<RealmAuthorityBundle>(with_fact).is_err());
}

#[test]
fn artifact_generation_lookup_cannot_borrow_a_returned_stations_later_window() {
    let fixture = chain();
    let verified = verify(&fixture).unwrap();
    let old = fixture.bundle.authority_transitions[0]
        .handoff
        .from_service_id
        .clone();
    let end = fixture.bundle.authority_transitions[0]
        .change_commit
        .committed_at;
    assert!(verified.authorizes_generation_issuer_at(&old, 0, end));
    assert!(!verified.authorizes_generation_issuer_at(
        &old,
        0,
        end + SignedDuration::from_millis(1)
    ));
    assert!(!verified.authorizes_generation_issuer_at(&old, 1, end));
    assert!(!verified.authorizes_generation_issuer_at(&old, 3, end));

    // Pure generation-table counterexample only: no new bundle or acceptance
    // is asserted by editing this private unit-test value. A repeated Service
    // in a later generation must not lend its new window to generation zero.
    let mut returned = verified;
    let mut later = returned.generations[&0].clone();
    later.effective_from = end + SignedDuration::from_secs(2);
    later.frozen_at = None;
    returned.generations.insert(2, later);
    let at = end + SignedDuration::from_secs(3);
    assert!(returned.authorizes_issuer_at(&old, None, at));
    assert!(!returned.authorizes_generation_issuer_at(&old, 0, at));
    assert!(returned.authorizes_generation_issuer_at(&old, 2, at));
}

// Genuine Service histories and a genuinely verified authority chain qualify
// the pure delivery verifier. No native retirement/import fact is asserted.
mod cleanup_delivery {
    use arkret_models_crypto::{
        ContentRecoveryScopeCleanupResponseBody, ContentRecoveryScopeCleanupRetired,
        ContentRetiredScopeCleanup, ContentScopeRetirementDeliveryAttestation,
        ContentScopeRetirementProof,
    };
    use arkret_models_identity::AuthenticatedServiceResolution;
    use arkret_models_kernel::content_history::ContentRecoveryScopeCleanupInline;
    use rand_core::SeedableRng as _;

    use super::*;

    pub(super) fn service(seed: u8, label: &str) -> (Did, AuthenticatedServiceResolution) {
        service_with_rotation(seed, label, None)
    }

    pub(super) fn service_with_rotation(
        seed: u8,
        label: &str,
        rotate: Option<(Timestamp, u8)>,
    ) -> (Did, AuthenticatedServiceResolution) {
        let endpoint = format!("https://cleanup-{label}.example/");
        let registration =
            arkret_models_identity::service_identity::CanonicalServiceUrl::new(&endpoint).unwrap();
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([seed.wrapping_add(1); 32]);
        let inception = arkret_signatures::webvh::prepare_service_inception_with_did_key_seed(
            &mut rng,
            &arkret_signatures::webvh::ServiceInceptionInput {
                principal_endpoint: &registration.as_url(),
                local_id: "service",
                also_known_as: &[],
                version_created_at: now() - SignedDuration::from_secs(200),
                did_key_fragment: Some("realm-authority"),
            },
            &[seed; 32],
        )
        .unwrap();
        let did = Did::new(inception.did.clone()).unwrap();
        let mut log = vec![inception.log_entry.clone()];
        let mut state = inception.log_entry["state"].clone();
        if let Some((at, next_seed)) = rotate {
            use arkret_signatures::webvh::{ServiceRotationInput, prepare_service_rotation};
            state["verificationMethod"][0]["publicKeyMultibase"] =
                json!(multibase(&signing_key(next_seed)));
            let rotation = prepare_service_rotation(&ServiceRotationInput {
                did: did.as_str(),
                previous_entries: &log,
                state: &state,
                current_update_seed: &inception.next_update_key_seed,
                next_update_public_key_multibase: &multibase(&signing_key(
                    next_seed.wrapping_add(1),
                )),
                version_created_at: at,
            })
            .unwrap();
            log.push(rotation.log_entry);
        }
        let resolution = crate::build_authenticated_webvh_service_resolution(
            project_did_to_core_id(&did).unwrap(),
            "station".into(),
            serde_json::from_value(state).unwrap(),
            log,
            vec![],
            now(),
        )
        .unwrap();
        (did, resolution)
    }

    struct Fixture {
        chain: Chain,
        authority: VerifiedRealmAuthority,
        source: ContentRecoveryScopeCleanupInline,
        response: ContentRecoveryScopeCleanupResponseBody,
        original: AuthenticatedServiceResolution,
        current: AuthenticatedServiceResolution,
        old_did: Did,
        new_did: Did,
    }

    impl Fixture {
        fn new() -> Self {
            let (old_did, original) = service(0xA1, "old-g");
            let (new_did, current) = service(0xB2, "current-g");
            assert_ne!(old_did, new_did);
            assert_ne!(
                signing_key(0xA1).verifying_key(),
                signing_key(0xB2).verifying_key()
            );
            let chain = chain_with_station_sources(
                "collaboration",
                old_did.as_str(),
                new_did.as_str(),
                current.clone(),
            );
            let authority = verify(&chain).unwrap();
            assert_eq!(authority.current_service_id(), &current.service_id);
            let mut source =
                crate::content_scope_cleanup::original_cleanup_source_for_delivery_test(
                    now() - SignedDuration::from_secs(10),
                );
            source.attestation.inventory_entry.effective_scope = ScopeRef::Realm {
                realm_id: chain.bundle.current_assertion.realm_id.clone(),
            };
            source.attestation.destination_service_id = current.service_id.clone();
            source.attestation.signature =
                arkret_signatures::keypackages::sign_keypackage_signing_input(
                    &[173; 32],
                    source.attestation.verification_method.as_str(),
                    &source.attestation.signing_bytes().unwrap(),
                )
                .unwrap()
                .signature;
            let a = &source.attestation;
            let proof = ContentScopeRetirementProof::Removed {
                replacement: a.replacement.clone(),
                inventory_digest: a.inventory_digest.clone(),
                inventory_entry_digest: Hash::new(
                    arkret_canonical::canonical_sha256(&a.inventory_entry).unwrap(),
                )
                .unwrap(),
                request_digest: a.intent_digest().unwrap(),
                effective_scope: a.inventory_entry.effective_scope.clone(),
                genesis_event_ref: a.inventory_entry.genesis_event_ref.clone(),
                governance_station_id: original.service_id.clone(),
                governance_generation: 0,
                scope_cut: arkret_wire::CommittedEventRef {
                    event_id: chain.bundle.genesis_event.event_id.clone(),
                    commit_id: chain.bundle.genesis_commit.commit_id.clone(),
                    stream_ref: chain.bundle.genesis_commit.stream_ref.clone(),
                    stream_position: 0,
                },
                group_state_ref: a.inventory_entry.genesis_event_ref.clone(),
                epoch: 0,
                nonce_base64url: a.nonce_base64url.clone(),
                attested_at: issued_at(),
                verification_method: method(old_did.as_str()),
                signature: a.signature.clone(),
            };
            let delivery = ContentScopeRetirementDeliveryAttestation {
                request_digest: a.intent_digest().unwrap(),
                authorization_digest: Hash::new(arkret_canonical::canonical_sha256(a).unwrap())
                    .unwrap(),
                proof_digest: Hash::new(arkret_canonical::canonical_sha256(&proof).unwrap())
                    .unwrap(),
                recipient_service_id: source.origin_resolution.service_id.clone(),
                governance_station_id: current.service_id.clone(),
                governance_generation: 1,
                nonce_base64url: a.nonce_base64url.clone(),
                delivery_challenge_base64url: a.delivery_challenge_base64url.clone(),
                attested_at: now(),
                expires_at: now() + SignedDuration::from_secs(60),
                verification_method: method(new_did.as_str()),
                signature: a.signature.clone(),
            };
            let response = ContentRecoveryScopeCleanupResponseBody::Retired(
                ContentRecoveryScopeCleanupRetired {
                    cleanup: ContentRetiredScopeCleanup {
                        retirement_proof: proof,
                    },
                    delivery_attestation: delivery,
                },
            );
            let mut fixture = Self {
                chain,
                authority,
                source,
                response,
                original,
                current,
                old_did,
                new_did,
            };
            fixture.resign();
            fixture
        }
        fn retired(&mut self) -> &mut ContentRecoveryScopeCleanupRetired {
            let ContentRecoveryScopeCleanupResponseBody::Retired(result) = &mut self.response
            else {
                unreachable!()
            };
            result
        }
        fn resign(&mut self) {
            let ContentRecoveryScopeCleanupResponseBody::Retired(result) = &mut self.response
            else {
                unreachable!()
            };
            let proof = &mut result.cleanup.retirement_proof;
            let signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
                &[0xA1; 32],
                method(self.old_did.as_str()).as_str(),
                &proof.signing_bytes().unwrap(),
            )
            .unwrap()
            .signature;
            let (ContentScopeRetirementProof::Removed {
                signature: slot, ..
            }
            | ContentScopeRetirementProof::Terminated {
                signature: slot, ..
            }) = proof;
            *slot = signature;
            let delivery = &mut result.delivery_attestation;
            delivery.proof_digest =
                Hash::new(arkret_canonical::canonical_sha256(proof).unwrap()).unwrap();
            delivery.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
                &[0xB2; 32],
                method(self.new_did.as_str()).as_str(),
                &delivery.signing_bytes().unwrap(),
            )
            .unwrap()
            .signature;
        }
        fn verify(
            &self,
            at: Timestamp,
        ) -> crate::Result<arkret_models_crypto::ContentRecoveryScopeCleanupSelfResponseBody>
        {
            crate::content_scope_cleanup::verify_content_scope_cleanup_delivery(
                &self.response,
                &self.source,
                Some(&self.original),
                Some(&self.current),
                &self.authority,
                at,
            )
        }
    }

    #[test]
    fn historical_proof_and_current_delivery_use_distinct_genuine_station_histories() {
        let f = Fixture::new();
        let verified = f.verify(now()).unwrap();
        assert_eq!(
            verified.delivery,
            arkret_models_crypto::ContentRecoveryScopeCleanupSelfDelivery::try_from(&f.response)
                .unwrap()
        );
        assert_eq!(
            verified
                .attestor_signing_key
                .unwrap()
                .public_key_base64url
                .as_str(),
            arkret_canonical::base64url_encode(signing_key(0xA1).verifying_key().to_bytes())
        );
        let bytes = arkret_canonical::canonical_json_bytes(&f.response).unwrap();
        let reopened: ContentRecoveryScopeCleanupResponseBody =
            serde_json::from_slice(&bytes).unwrap();
        let result = crate::content_scope_cleanup::verify_content_scope_cleanup_delivery(
            &reopened,
            &f.source,
            Some(&f.original),
            Some(&f.current),
            &f.authority,
            now(),
        )
        .unwrap();
        assert_eq!(
            result.delivery,
            arkret_models_crypto::ContentRecoveryScopeCleanupSelfDelivery::try_from(&f.response)
                .unwrap()
        );
    }

    #[test]
    fn wrong_historical_generation_or_its_closed_tenure_cannot_borrow_current_delivery() {
        for change_generation in [false, true] {
            let mut f = Fixture::new();
            let ContentScopeRetirementProof::Removed {
                governance_generation,
                attested_at,
                ..
            } = &mut f.retired().cleanup.retirement_proof
            else {
                unreachable!()
            };
            if change_generation {
                *governance_generation = 1;
            } else {
                *attested_at = now();
            }
            f.resign();
            assert!(f.verify(now()).is_err());
        }
    }

    #[test]
    fn renewed_signatures_do_not_hide_wrong_challenge_audience_or_delivery_window() {
        for mode in 0..5 {
            let mut f = Fixture::new();
            let d = &mut f.retired().delivery_attestation;
            match mode {
                0 => d.delivery_challenge_base64url = arkret_canonical::base64url_encode([231; 32]),
                1 => d.recipient_service_id = core_id(STATION_A),
                2 => d.expires_at = d.attested_at + SignedDuration::from_secs(301),
                3 => {
                    d.attested_at = now() - SignedDuration::from_secs(2);
                    d.expires_at = now();
                }
                _ => d.governance_generation = 0,
            }
            f.resign();
            assert!(f.verify(now()).is_err());
        }
    }

    #[test]
    fn proof_and_delivery_signatures_cannot_exchange_keys_or_histories() {
        let mut f = Fixture::new();
        let old_method = method(f.old_did.as_str());
        let proof = &mut f.retired().cleanup.retirement_proof;
        let bad = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &[0xB2; 32],
            old_method.as_str(),
            &proof.signing_bytes().unwrap(),
        )
        .unwrap()
        .signature;
        let ContentScopeRetirementProof::Removed { signature, .. } = proof else {
            unreachable!()
        };
        *signature = bad;
        let result = f.retired();
        result.delivery_attestation.proof_digest = Hash::new(
            arkret_canonical::canonical_sha256(&result.cleanup.retirement_proof).unwrap(),
        )
        .unwrap();
        let current_method = method(f.new_did.as_str());
        let delivery = &mut f.retired().delivery_attestation;
        delivery.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &[0xB2; 32],
            current_method.as_str(),
            &delivery.signing_bytes().unwrap(),
        )
        .unwrap()
        .signature;
        assert!(f.verify(now()).is_err());
        let mut wrong_delivery = Fixture::new();
        let wrong_method = method(wrong_delivery.new_did.as_str());
        let delivery = &mut wrong_delivery.retired().delivery_attestation;
        delivery.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &[0xA1; 32],
            wrong_method.as_str(),
            &delivery.signing_bytes().unwrap(),
        )
        .unwrap()
        .signature;
        assert!(wrong_delivery.verify(now()).is_err());
        let f = Fixture::new();
        assert!(
            crate::content_scope_cleanup::verify_content_scope_cleanup_delivery(
                &f.response,
                &f.source,
                Some(&f.current),
                Some(&f.original),
                &f.authority,
                now(),
            )
            .is_err()
        );
    }

    #[test]
    fn current_bundle_cutoff_is_independent_from_still_live_source_and_delivery() {
        let mut f = Fixture::new();
        f.chain.bundle.current_assertion.expires_at = now() + SignedDuration::from_secs(20);
        f.chain.bundle.current_assertion.signature = sign_detached_object(
            &canonical::unsigned_value(&f.chain.bundle.current_assertion, &["signature"]).unwrap(),
            DetachedSignatureContext::RealmAuthorityCurrentAssertion,
            method(f.new_did.as_str()),
            now(),
            &signing_key(0xB2),
        )
        .unwrap();
        f.authority = verify(&f.chain).unwrap();
        f.verify(now()).unwrap();
        assert!(f.source.attestation.expires_at > now() + SignedDuration::from_secs(21));
        assert!(f.verify(now() + SignedDuration::from_secs(21)).is_err());
    }
    fn commit_at(mut value: StreamCommit, did: &str, seed: u8, at: Timestamp) -> StreamCommit {
        value.committed_at = at;
        value.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            canonical::canonical_json_bytes(
                &canonical::unsigned_value(&value, &["commit_id", "signature"]).unwrap(),
            )
            .unwrap(),
        ));
        value.signature = sign_detached_object(
            &canonical::unsigned_value(&value, &["signature"]).unwrap(),
            DetachedSignatureContext::StreamCommit,
            method(did),
            at,
            &signing_key(seed),
        )
        .unwrap();
        value
    }

    #[test]
    fn returned_station_generation_does_not_reopen_its_original_proof_window() {
        let mut f = Fixture::new();
        let realm = f.chain.bundle.current_assertion.realm_id.clone();
        let return_at = now() - SignedDuration::from_secs(10);
        let predecessor = f.chain.item.commit.clone();
        let previous = f.chain.bundle.authority_transitions[0].handoff.clone();
        let mut change = event(EventKind::RealmGovernanceStationChange, 3);
        change.scope_ref = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        change.created_at = return_at;
        change.payload=serde_json::from_value(json!({"expected_governance_generation":"1","expected_realm_stream_commit_id":predecessor.commit_id,"new_governance_station_id":f.original.service_id})).unwrap();
        change
            .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        let change_commit = commit_at(
            commit_for_realm(
                &realm,
                0x61,
                3,
                Some(predecessor.commit_id),
                &change.event_id,
                1,
                StreamCommitAuthorityRef::Handoff(previous.handoff_id.clone()),
                f.new_did.as_str(),
                &signing_key(0xB2),
            ),
            f.new_did.as_str(),
            0xB2,
            return_at,
        );
        let mut handoff = previous;
        handoff.handoff_id = RealmAuthorityHandoffId::from_digest([0x62; 32]);
        handoff.from_generation = 1;
        handoff.to_generation = 2;
        handoff.from_service_id = f.current.service_id.clone();
        handoff.to_service_id = f.original.service_id.clone();
        handoff.change_event_ref = change.event_id.clone();
        handoff.change_commit_id = change_commit.commit_id.clone();
        handoff.snapshot_ref = RealmSnapshotId::from_digest([0x63; 32]);
        let old_head = CommitStreamHead {
            stream_ref: change_commit.stream_ref.clone(),
            stream_position: 3,
            commit_id: change_commit.commit_id.clone(),
        };
        handoff.final_stream_heads_digest =
            Hash::new(arkret_canonical::canonical_sha256(&vec![old_head]).unwrap()).unwrap();
        let core = canonical::unsigned_value(
            &handoff,
            &[
                "handoff_id",
                "old_authority_signature",
                "new_authority_acceptance_signature",
            ],
        )
        .unwrap();
        handoff.handoff_id = RealmAuthorityHandoffId::from_digest(arkret_canonical::sha256_bytes(
            canonical::canonical_json_bytes(&core).unwrap(),
        ));
        let unsigned = canonical::unsigned_value(
            &handoff,
            &[
                "old_authority_signature",
                "new_authority_acceptance_signature",
            ],
        )
        .unwrap();
        handoff.old_authority_signature = sign_detached_object(
            &unsigned,
            DetachedSignatureContext::RealmAuthorityHandoffOld,
            method(f.new_did.as_str()),
            return_at,
            &signing_key(0xB2),
        )
        .unwrap();
        handoff.new_authority_acceptance_signature = sign_detached_object(
            &unsigned,
            DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
            method(f.old_did.as_str()),
            return_at,
            &signing_key(0xA1),
        )
        .unwrap();
        let mut latest = event(EventKind::MessageCreate, 4);
        latest.scope_ref = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        latest.created_at = now() - SignedDuration::from_secs(5);
        latest
            .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        let latest_commit = commit_at(
            commit_for_realm(
                &realm,
                0x64,
                4,
                Some(change_commit.commit_id.clone()),
                &latest.event_id,
                2,
                StreamCommitAuthorityRef::Handoff(handoff.handoff_id.clone()),
                f.old_did.as_str(),
                &signing_key(0xA1),
            ),
            f.old_did.as_str(),
            0xA1,
            now() - SignedDuration::from_secs(5),
        );
        f.chain
            .bundle
            .authority_transitions
            .push(RealmAuthorityTransition {
                change_event: change,
                change_commit,
                handoff: handoff.clone(),
            });
        f.chain.bundle.current_assertion.current_generation = 2;
        f.chain.bundle.current_assertion.current_service_id = f.original.service_id.clone();
        f.chain.bundle.current_route_record = f.original.clone();
        f.chain.bundle.current_assertion.realm_stream_head = CommitStreamHead {
            stream_ref: latest_commit.stream_ref.clone(),
            stream_position: 4,
            commit_id: latest_commit.commit_id.clone(),
        };
        f.chain.item = CommittedEventFullView {
            event: latest,
            commit: latest_commit,
        };
        f.chain.bundle.current_assertion.signature.created_at =
            now() - SignedDuration::from_secs(1);
        let assertion = &mut f.chain.bundle.current_assertion;
        assertion.current_generation = 2;
        assertion.current_service_id = f.original.service_id.clone();
        assertion.last_handoff_ref = Some(handoff.handoff_id);
        assertion.signature = sign_detached_object(
            &canonical::unsigned_value(assertion, &["signature"]).unwrap(),
            DetachedSignatureContext::RealmAuthorityCurrentAssertion,
            method(f.old_did.as_str()),
            now() - SignedDuration::from_secs(1),
            &signing_key(0xA1),
        )
        .unwrap();
        f.authority = verify(&f.chain).unwrap();
        assert_eq!(f.authority.current_generation(), 2);
        assert_eq!(
            f.authority.authority_service_at(0),
            f.authority.authority_service_at(2)
        );
        f.source.attestation.destination_service_id = f.original.service_id.clone();
        f.source.attestation.signature =
            arkret_signatures::keypackages::sign_keypackage_signing_input(
                &[173; 32],
                f.source.attestation.verification_method.as_str(),
                &f.source.attestation.signing_bytes().unwrap(),
            )
            .unwrap()
            .signature;
        let old_method = method(f.old_did.as_str());
        let authorization_digest =
            Hash::new(arkret_canonical::canonical_sha256(&f.source.attestation).unwrap()).unwrap();
        let current_service = f.authority.current_service_id().clone();
        let result = f.retired();
        let d = &mut result.delivery_attestation;
        d.authorization_digest = authorization_digest;
        d.governance_station_id = current_service;
        d.governance_generation = 2;
        d.verification_method = old_method.clone();
        d.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &[0xA1; 32],
            old_method.as_str(),
            &d.signing_bytes().unwrap(),
        )
        .unwrap()
        .signature;
        f.current = f.original.clone();
        f.verify(now()).unwrap();
        // Genuine G0 -> G1 -> G0 history, no editing of Verified generations.
        assert!(
            f.authority
                .authorizes_issuer_at(&f.original.service_id, None, now())
        );
        let proof = &mut f.retired().cleanup.retirement_proof;
        let ContentScopeRetirementProof::Removed { attested_at, .. } = proof else {
            unreachable!()
        };
        *attested_at = now();
        let sig = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &[0xA1; 32],
            old_method.as_str(),
            &proof.signing_bytes().unwrap(),
        )
        .unwrap()
        .signature;
        let ContentScopeRetirementProof::Removed { signature, .. } = proof else {
            unreachable!()
        };
        *signature = sig;
        let result = f.retired();
        let d = &mut result.delivery_attestation;
        d.proof_digest = Hash::new(
            arkret_canonical::canonical_sha256(&result.cleanup.retirement_proof).unwrap(),
        )
        .unwrap();
        d.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &[0xA1; 32],
            old_method.as_str(),
            &d.signing_bytes().unwrap(),
        )
        .unwrap()
        .signature;
        assert!(f.verify(now()).is_err());
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod consume_handoff;
