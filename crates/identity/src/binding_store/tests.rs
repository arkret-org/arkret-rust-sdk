use arkret_wire::DidUrl;

use super::*;
use crate::binding::{LimitedTrust, VerifiedDidBindingDocumentInput};
use crate::binding_digest::MethodEvidence;

const KEY_MATERIAL: &str = "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";

fn hash(seed: u8) -> Hash {
    Hash::new(format!("sha256:{}", format!("{seed:02x}").repeat(32))).expect("valid hash")
}

fn trust_domain(scope: &str) -> TrustDomainId {
    TrustDomainId::new(format!("ak:trust_domain:{scope}")).expect("valid trust domain")
}

fn did() -> Did {
    Did::new("did:webvh:z6mkfixture:store.example".to_owned()).expect("valid did")
}

fn document_for(did: &Did, fragment: &str) -> W3cDidDocument {
    W3cDidDocument {
        id: did.clone(),
        verification_methods: BTreeMap::from([(
            format!("{did}#{fragment}"),
            KEY_MATERIAL.to_owned(),
        )]),
        also_known_as: Vec::new(),
        // Fixed timestamp so the canonical digest is reproducible.
        updated_at: None,
        raw_properties: BTreeMap::new(),
    }
}

struct Fixture {
    did: Did,
    trust_domain: TrustDomainId,
    purpose: DidBindingPurpose,
    fragment: &'static str,
    history_head: Option<String>,
    policy_digest: Hash,
    verified_at: Timestamp,
    refresh_at: Option<Timestamp>,
    expires_at: Option<Timestamp>,
    status: DidBindingStatus,
}

impl Fixture {
    fn new() -> Self {
        Self {
            did: did(),
            trust_domain: trust_domain("local"),
            purpose: DidBindingPurpose::Principal,
            fragment: "key-1",
            history_head: Some("1-abc".to_owned()),
            policy_digest: hash(0x44),
            // A protocol instant is millisecond-precision; taking a raw
            // `arkret_canonical::Timestamp::now()` here would give the fixture sub-millisecond
            // digits the constructor floors away.
            verified_at: arkret_canonical::canonical::normalize_timestamp_canonical(
                Timestamp::now(),
            ),
            refresh_at: None,
            expires_at: None,
            status: DidBindingStatus::Active,
        }
    }

    fn accepted(&self) -> AcceptedDidBinding {
        let document = document_for(&self.did, self.fragment);
        let verification_method =
            DidUrl::new(format!("{}#{}", self.did, self.fragment)).expect("valid did url");
        // The receipt is what the acceptance is built from, so the fixture
        // derives the digest from it rather than picking a literal: a
        // hand-written `evidence_digest` is precisely what the store now
        // refuses.
        let receipt = DidBindingEvidenceReceipt::new(
            self.did.method(),
            document_canonical_digest(&document).expect("digest"),
            &MethodEvidence::none(),
        );
        let binding = VerifiedDidBinding::from_verified_document(
            &document,
            VerifiedDidBindingDocumentInput {
                trust_domain: self.trust_domain.clone(),
                purpose: self.purpose,
                verification_method: Some(verification_method),
                history_head: self.history_head.clone(),
                version_id: Some("1-abc".to_owned()),
                limited_trust: LimitedTrust::for_proofless_method(
                    self.history_head.as_deref(),
                    Some("1-abc"),
                )
                .record_for(),
                evidence_digest: receipt.digest().expect("digest"),
                evidence_dependencies: receipt.evidence_dependencies().expect("dependencies"),
                policy_digest: self.policy_digest.clone(),
                verified_at: self.verified_at,
                refresh_at: self.refresh_at,
                expires_at: self.expires_at,
                status: self.status,
            },
        )
        .expect("valid binding");
        AcceptedDidBinding::new(binding, document, receipt).expect("consistent pairing")
    }
}

fn store_with(fixtures: &[Fixture]) -> InMemoryVerifiedDidBindingStore {
    let store = InMemoryVerifiedDidBindingStore::default();
    for fixture in fixtures {
        store.accept(fixture.accepted()).expect("accept");
    }
    store
}

// -- pairing --

#[test]
fn accept_rejects_a_document_that_is_not_the_pinned_one() {
    let fixture = Fixture::new();
    let accepted = fixture.accepted();
    // Hand-build a binding whose digest points at a different document.
    let other = document_for(&fixture.did, "key-2");
    let error = AcceptedDidBinding::new(
        accepted.binding().clone(),
        other,
        accepted.evidence_receipt().clone(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        BindingStoreError::DocumentDigestMismatch { .. }
    ));
}

#[test]
fn accept_rejects_a_document_belonging_to_another_did() {
    let fixture = Fixture::new();
    let other_did = Did::new("did:webvh:z6mkfixture:other.example".to_owned()).expect("valid did");
    let accepted = fixture.accepted();
    let error = AcceptedDidBinding::new(
        accepted.binding().clone(),
        document_for(&other_did, "key-1"),
        accepted.evidence_receipt().clone(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        BindingStoreError::DocumentIdMismatch { .. }
    ));
}

// -- serde round-trip through the validating constructor --

#[test]
fn serde_round_trip_preserves_the_pairing() {
    let accepted = Fixture::new().accepted();
    let json = serde_json::to_string(&accepted).expect("serialize");
    let restored: AcceptedDidBinding = serde_json::from_str(&json).expect("deserialize");

    // `W3cDidDocument` re-materializes `raw_properties` on the way back in;
    // equality is over the normalized projection, so the round trip is
    // `==` and the pairing invariant survives: the restored document still
    // hashes to the pinned digest — which `AcceptedDidBinding::new` just
    // proved by not rejecting it.
    assert_eq!(restored, accepted);
    assert_eq!(
        &document_canonical_digest(restored.document()).expect("digest"),
        accepted.binding().document_digest()
    );
}

#[test]
fn deserialization_rejects_a_tampered_document() {
    // The reason persistence previously had to be split into
    // `(binding, document)` and rebuilt through `AcceptedDidBinding::new`:
    // a `Deserialize` that filled the fields directly would let an edited
    // stored document come back as a trusted acceptance. This one runs the
    // same digest check, so the split is no longer necessary.
    let fixture = Fixture::new();
    let accepted = fixture.accepted();
    let mut value = serde_json::to_value(&accepted).expect("serialize");
    value["document"]["verificationMethod"][0]["publicKeyMultibase"] =
        serde_json::json!("z6MkAttackerControlledKeyMaterialValue00000000");

    let error = serde_json::from_value::<AcceptedDidBinding>(value).unwrap_err();
    assert!(
        error.to_string().contains("digest"),
        "a tampered document must fail the pairing check, got: {error}"
    );
}

#[test]
fn deserialization_rejects_a_document_for_another_did() {
    let accepted = Fixture::new().accepted();
    let other_did = Did::new("did:webvh:z6mkfixture:other.example".to_owned()).expect("valid did");
    let mut value = serde_json::to_value(&accepted).expect("serialize");
    value["document"]["id"] = serde_json::json!(other_did.as_str());
    assert!(serde_json::from_value::<AcceptedDidBinding>(value).is_err());
}

#[test]
fn deserialization_also_reruns_the_inner_binding_checks() {
    // Both halves are re-validated, not just their relationship.
    let accepted = Fixture::new().accepted();
    let mut value = serde_json::to_value(&accepted).expect("serialize");
    value["binding"]["method"] = serde_json::json!("web");
    assert!(serde_json::from_value::<AcceptedDidBinding>(value).is_err());
}

// -- stale vs hard-expired --

#[test]
fn hard_expired_entry_is_invisible_to_readers() {
    let mut fixture = Fixture::new();
    fixture.expires_at = Some(fixture.verified_at + SignedDuration::from_mins(10));
    let store = store_with(std::slice::from_ref(&fixture));
    let key = fixture.accepted().binding().key();

    let (hit, freshness) =
        store.get_with_freshness(&key, fixture.verified_at + SignedDuration::from_mins(5));
    assert!(hit.is_some());
    assert_eq!(freshness, BindingFreshness::Fresh);

    let (hit, freshness) =
        store.get_with_freshness(&key, fixture.verified_at + SignedDuration::from_mins(11));
    assert!(hit.is_none(), "hard-expired binding must read as absent");
    assert_eq!(freshness, BindingFreshness::Expired);
}

#[test]
fn past_refresh_point_returns_a_stale_entry_rather_than_nothing() {
    let mut fixture = Fixture::new();
    fixture.refresh_at = Some(fixture.verified_at + SignedDuration::from_mins(10));
    fixture.expires_at = Some(fixture.verified_at + SignedDuration::from_hours(24));
    let store = store_with(std::slice::from_ref(&fixture));
    let key = fixture.accepted().binding().key();

    let (hit, freshness) =
        store.get_with_freshness(&key, fixture.verified_at + SignedDuration::from_mins(30));
    let hit = hit.expect("stale binding must still be readable");
    assert_eq!(hit.binding().status(), DidBindingStatus::Stale);
    assert!(
        hit.binding().is_usable_for_ordinary_verification(),
        "a stale binding still serves ordinary verification without a resolver"
    );
    assert!(matches!(freshness, BindingFreshness::Stale { .. }));
}

#[test]
fn deactivated_status_is_not_overwritten_by_the_stale_downgrade() {
    let mut fixture = Fixture::new();
    fixture.status = DidBindingStatus::Deactivated;
    fixture.refresh_at = Some(fixture.verified_at + SignedDuration::from_mins(10));
    let store = store_with(std::slice::from_ref(&fixture));
    let key = fixture.accepted().binding().key();
    let hit = store
        .get(&key, fixture.verified_at + SignedDuration::from_mins(30))
        .expect("entry present");
    assert_eq!(hit.binding().status(), DidBindingStatus::Deactivated);
    assert!(!hit.binding().is_usable_for_ordinary_verification());
}

// -- §5 invalidation triggers, one test each --

#[test]
fn rotation_invalidates_only_the_rotated_verification_method() {
    let mut old = Fixture::new();
    old.fragment = "key-1";
    let mut new = Fixture::new();
    new.fragment = "key-2";
    let store = store_with(&[old, new]);
    assert_eq!(store.len(), 2);

    let rotated = DidUrl::new(format!("{}#key-1", did())).expect("valid did url");
    let removed =
        store.invalidate(&BindingInvalidation::default().with_verification_method(rotated));
    assert_eq!(removed, 1, "rotation removes exactly the superseded key");
    assert_eq!(store.len(), 1);
    assert_eq!(
        store.snapshot()[0]
            .binding()
            .verification_method()
            .map(DidUrl::as_str),
        Some(format!("{}#key-2", did()).as_str())
    );
}

#[test]
fn deactivation_invalidates_every_purpose_of_that_did_in_the_trust_domain() {
    let mut principal = Fixture::new();
    principal.purpose = DidBindingPurpose::Principal;
    let mut controller = Fixture::new();
    controller.purpose = DidBindingPurpose::Controller;
    let mut other_domain = Fixture::new();
    other_domain.trust_domain = trust_domain("federation.peer");
    let store = store_with(&[principal, controller, other_domain]);
    assert_eq!(store.len(), 3);

    let removed = store
        .invalidate(&BindingInvalidation::for_did(did()).with_trust_domain(trust_domain("local")));
    assert_eq!(removed, 2, "deactivation clears both local purposes");
    assert_eq!(store.len(), 1, "the other trust domain is untouched");
}

#[test]
fn witness_fork_invalidates_by_history_head() {
    let mut forked = Fixture::new();
    forked.history_head = Some("1-abc".to_owned());
    forked.fragment = "key-1";
    let mut sound = Fixture::new();
    sound.history_head = Some("2-def".to_owned());
    sound.fragment = "key-2";
    let store = store_with(&[forked, sound]);

    let removed =
        store.invalidate(&BindingInvalidation::default().with_history_head("1-abc".to_owned()));
    assert_eq!(removed, 1);
    assert_eq!(
        store.snapshot()[0].binding().history_head(),
        Some("2-def"),
        "only the forked head is dropped"
    );
}

#[test]
fn controller_delegation_change_invalidates_only_the_controller_purpose() {
    let mut controller = Fixture::new();
    controller.purpose = DidBindingPurpose::Controller;
    let mut principal = Fixture::new();
    principal.purpose = DidBindingPurpose::Principal;
    let store = store_with(&[controller, principal]);

    let removed = store.invalidate(
        &BindingInvalidation::for_did(did()).with_purpose(DidBindingPurpose::Controller),
    );
    assert_eq!(removed, 1);
    assert_eq!(
        store.snapshot()[0].binding().purpose(),
        DidBindingPurpose::Principal
    );
}

#[test]
fn service_delegation_change_invalidates_only_the_service_purpose() {
    let mut service = Fixture::new();
    service.purpose = DidBindingPurpose::Service;
    let mut endpoint = Fixture::new();
    endpoint.purpose = DidBindingPurpose::PrincipalServiceEndpoint;
    let store = store_with(&[service, endpoint]);

    let removed = store
        .invalidate(&BindingInvalidation::for_did(did()).with_purpose(DidBindingPurpose::Service));
    assert_eq!(removed, 1);
    assert_eq!(
        store.snapshot()[0].binding().purpose(),
        DidBindingPurpose::PrincipalServiceEndpoint
    );
}

#[test]
fn policy_digest_change_invalidates_only_the_superseded_policy() {
    let mut old_policy = Fixture::new();
    old_policy.policy_digest = hash(0x44);
    let mut new_policy = Fixture::new();
    new_policy.policy_digest = hash(0x55);
    let store = store_with(&[old_policy, new_policy]);
    assert_eq!(store.len(), 2, "policy digest is part of the store key");

    let removed = store.invalidate(&BindingInvalidation::for_policy_digest(hash(0x44)));
    assert_eq!(removed, 1);
    assert_eq!(store.snapshot()[0].binding().policy_digest(), &hash(0x55));
}

// -- negative: no collateral damage --

#[test]
fn invalidating_one_trust_domain_does_not_clear_another() {
    let mut local = Fixture::new();
    local.trust_domain = trust_domain("local");
    let mut peer = Fixture::new();
    peer.trust_domain = trust_domain("federation.peer");
    let store = store_with(&[local, peer]);

    let removed = store
        .invalidate(&BindingInvalidation::for_did(did()).with_trust_domain(trust_domain("local")));
    assert_eq!(removed, 1);
    let remaining = store.snapshot();
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        remaining[0].binding().trust_domain(),
        &trust_domain("federation.peer"),
        "an unrelated trust domain must survive"
    );
}

#[test]
fn invalidating_one_purpose_does_not_clear_another() {
    let mut issuer = Fixture::new();
    issuer.purpose = DidBindingPurpose::Issuer;
    let mut device = Fixture::new();
    device.purpose = DidBindingPurpose::DeviceSigner;
    let store = store_with(&[issuer, device]);

    let removed = store
        .invalidate(&BindingInvalidation::for_did(did()).with_purpose(DidBindingPurpose::Issuer));
    assert_eq!(removed, 1);
    assert_eq!(
        store.snapshot()[0].binding().purpose(),
        DidBindingPurpose::DeviceSigner,
        "an unrelated purpose must survive"
    );
}

#[test]
fn an_empty_selector_invalidates_nothing() {
    let store = store_with(&[Fixture::new()]);
    assert_eq!(store.invalidate(&BindingInvalidation::default()), 0);
    assert_eq!(store.len(), 1);
}

// -- capacity --

#[test]
fn capacity_evicts_the_oldest_verification_deterministically() {
    let store = InMemoryVerifiedDidBindingStore::new(2);
    let base = Timestamp::now();
    let mut first = Fixture::new();
    first.purpose = DidBindingPurpose::Principal;
    first.verified_at = base;
    let mut second = Fixture::new();
    second.purpose = DidBindingPurpose::Service;
    second.verified_at = base + SignedDuration::from_secs(1);
    let mut third = Fixture::new();
    third.purpose = DidBindingPurpose::Issuer;
    third.verified_at = base + SignedDuration::from_secs(2);

    store.accept(first.accepted()).expect("accept");
    store.accept(second.accepted()).expect("accept");
    store.accept(third.accepted()).expect("accept");

    assert_eq!(store.len(), 2);
    let purposes = store
        .snapshot()
        .iter()
        .map(|entry| entry.binding().purpose())
        .collect::<Vec<_>>();
    assert!(
        !purposes.contains(&DidBindingPurpose::Principal),
        "the oldest verification is evicted, got {purposes:?}"
    );
}

#[test]
fn re_accepting_the_same_key_replaces_the_entry() {
    let fixture = Fixture::new();
    let store = store_with(std::slice::from_ref(&fixture));
    let mut refreshed = Fixture::new();
    refreshed.verified_at = fixture.verified_at + SignedDuration::from_hours(1);
    store.accept(refreshed.accepted()).expect("accept");
    assert_eq!(store.len(), 1);
    assert_eq!(
        store.snapshot()[0].binding().verified_at(),
        refreshed.verified_at
    );
}
