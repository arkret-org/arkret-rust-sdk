use arkret_wire::{
    AccountId, ActorId, Audience, DidCoreId, DidUrl, Hash, ProducerEventProof,
    ProofBindingRequirements, RealmId,
};
use serde_json::json;

fn test_realm_id() -> RealmId {
    RealmId::new("ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI").unwrap()
}

fn actor() -> ActorId {
    ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        DidCoreId::new("ak:did_core:webvh:z6mkfixturestation").unwrap(),
    ))
}

fn zero_digest() -> Hash {
    Hash::new("sha256:0000000000000000000000000000000000000000000000000000000000000000").unwrap()
}

fn valid_proof() -> ProducerEventProof {
    ProducerEventProof {
        verification_method: DidUrl::new("did:webvh:z6mkfixture:alice.example#key-1").unwrap(),
        created_at: "2026-04-26T00:00:00.000Z".parse().unwrap(),
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some("A".repeat(86)),
    }
}

#[test]
fn proof_rejects_invalid_or_conflicting_carriers() {
    let mut serialized = serde_json::to_value(valid_proof()).unwrap();
    serialized["jws"] = json!("unregistered");
    assert!(serde_json::from_value::<ProducerEventProof>(serialized).is_err());
    for signature in [
        None,
        Some(String::new()),
        Some("A".repeat(85)),
        Some("a".repeat(86)),
    ] {
        let mut proof = valid_proof();
        proof.signature = signature;
        assert!(proof.validate().is_err());
    }
}

#[test]
fn event_binding_has_exactly_one_domain_prefix() {
    let proof = valid_proof();
    let bytes = proof
        .canonical_binding_bytes(&zero_digest(), &actor())
        .unwrap();
    let unsigned = bytes.strip_prefix(b"ak.event_proof.v1\n").unwrap();
    assert_eq!(
        unsigned,
        arkret_canonical::canonical_json_bytes(&proof.binding_object(&zero_digest(), &actor()))
            .unwrap()
    );
}

#[test]
fn proof_validate_accepts_valid_proof() {
    assert!(valid_proof().validate().is_ok());

    let mut bare_sig_proof = valid_proof();
    bare_sig_proof.signature = Some("A".repeat(86));
    assert!(bare_sig_proof.validate().is_ok());
}

#[test]
fn proof_wrapper_rejects_duplicate_outer_algorithm_selector() {
    let mut value = serde_json::to_value(valid_proof()).unwrap();
    value["alg"] = json!("Ed25519");
    let error = serde_json::from_value::<ProducerEventProof>(value).unwrap_err();
    assert!(error.to_string().contains("unknown field `alg`"));
}

#[test]
fn proof_validate_binding_matches_expected_fields() {
    let proof = valid_proof();
    let expected = proof.binding_payload(&zero_digest(), &actor());
    assert!(proof.validate_binding(&expected).is_ok());
}

#[test]
fn proof_validate_binding_rejects_mismatched_verification_method() {
    let proof = valid_proof();
    let mut expected = proof.binding_payload(&zero_digest(), &actor());
    expected.verification_method = DidUrl::new("did:webvh:z6mkfixture:bob.example#key-1").unwrap();
    assert!(proof.validate_binding(&expected).is_err());
}

#[test]
fn proof_validate_binding_rejects_mismatched_domain() {
    let proof = valid_proof();
    let mut expected = proof.binding_payload(&zero_digest(), &actor());
    expected.domain = Some("other.example".to_owned());
    assert!(proof.validate_binding(&expected).is_err());
}

#[test]
fn proof_validate_binding_rejects_mismatched_audience() {
    let mut proof = valid_proof();
    proof.audience = Some(Audience::Single("svc-a".to_owned()));
    let mut expected = proof.binding_payload(&zero_digest(), &actor());
    expected.audience = Some(Audience::Single("svc-b".to_owned()));
    assert!(proof.validate_binding(&expected).is_err());
}

#[test]
fn proof_validate_binding_accepts_multi_audience_covering_required_context() {
    let mut proof = valid_proof();
    proof.audience = Some(Audience::Multiple(vec![
        "did:webvh:z6mkfixture:service-a.example".to_owned(),
        "did:webvh:z6mkfixture:service-b.example".to_owned(),
    ]));
    let mut expected = proof.binding_payload(&zero_digest(), &actor());
    expected.audience = Some(Audience::Single(
        "did:webvh:z6mkfixture:service-b.example".to_owned(),
    ));
    assert!(proof.validate_binding(&expected).is_ok());
}

#[test]
fn proof_validate_binding_ignores_domain_and_audience_when_context_is_local() {
    let mut proof = valid_proof();
    proof.domain = Some("ak:trust_domain:example.net".to_owned());
    proof.audience = Some(Audience::Single(
        "did:webvh:z6mkfixture:service.example".to_owned(),
    ));
    let mut expected = proof.binding_payload(&zero_digest(), &actor());
    expected.domain = None;
    expected.audience = None;
    assert!(proof.validate_binding(&expected).is_ok());
}

#[test]
fn proof_validate_rejects_empty_domain_or_audience() {
    let mut proof = valid_proof();
    proof.domain = Some(" ".to_owned());
    assert!(proof.validate().is_err());

    let mut proof = valid_proof();
    proof.audience = Some(Audience::Multiple(vec![]));
    assert!(proof.validate().is_err());

    let mut proof = valid_proof();
    proof.audience = Some(Audience::Multiple(vec![
        "svc-a".to_owned(),
        "svc-a".to_owned(),
    ]));
    assert!(proof.validate().is_err());
}

#[test]
fn proof_validate_binding_rejects_excessive_time_drift() {
    let proof = valid_proof();
    let mut expected = proof.binding_payload(&zero_digest(), &actor());
    expected.created_at = "2026-04-26T01:00:00.000Z".parse().unwrap();
    assert!(proof.validate_binding(&expected).is_err());
}

#[test]
fn event_validate_proof_bindings_accepts_valid_proof() {
    let event = arkret_wire::test_support::raw_event(
        "ak.message.create",
        arkret_wire::ScopeRef::Realm {
            realm_id: test_realm_id(),
        },
        DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        DidCoreId::new("ak:did_core:webvh:z6mkfixtureps").unwrap(),
        json!({ "body": "hello" }),
    )
    .unwrap();

    let proof = ProducerEventProof {
        verification_method: DidUrl::new("did:webvh:z6mkfixture:alice.example#key-1").unwrap(),
        created_at: arkret_canonical::Timestamp::now(),
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some(arkret_wire::test_support::structural_only_event_signature(
            &Hash::new(
                event
                    .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
                    .unwrap(),
            )
            .unwrap(),
        )),
    };

    let mut signed_event = event;
    signed_event.producer_proof = Some(proof);
    assert!(
        signed_event
            .validate_proof_bindings_with_digest_suite(arkret_canonical::DigestSuite::Sha256,)
            .is_ok()
    );
}

#[test]
fn event_validate_proof_bindings_with_context_requires_cross_domain_binding() {
    let event = arkret_wire::test_support::raw_event(
        "ak.message.create",
        arkret_wire::ScopeRef::Realm {
            realm_id: test_realm_id(),
        },
        DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        DidCoreId::new("ak:did_core:webvh:z6mkfixtureps").unwrap(),
        json!({ "body": "hello" }),
    )
    .unwrap();

    let proof = ProducerEventProof {
        verification_method: DidUrl::new("did:webvh:z6mkfixture:alice.example#key-1").unwrap(),
        created_at: arkret_canonical::Timestamp::now(),
        domain: None,
        audience: Some(Audience::Single(
            "did:webvh:z6mkfixture:service.example".to_owned(),
        )),
        proof_purpose: None,
        signature: Some(arkret_wire::test_support::structural_only_event_signature(
            &Hash::new(
                event
                    .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
                    .unwrap(),
            )
            .unwrap(),
        )),
    };
    let mut signed_event = event;
    signed_event.producer_proof = Some(proof);
    let error = signed_event
        .validate_proof_bindings_with_context_and_digest_suite(
            Some("ak:trust_domain:example.net".to_owned()),
            Some(Audience::Single(
                "did:webvh:z6mkfixture:service.example".to_owned(),
            )),
            ProofBindingRequirements::cross_domain(),
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap_err();
    assert_eq!(
        error.error_code(),
        Some(arkret_wire::ErrorCode::SchemaViolation)
    );
    signed_event
        .producer_proof
        .as_mut()
        .expect("producer proof")
        .domain = Some("ak:trust_domain:example.net".to_owned());
    assert!(
        signed_event
            .validate_proof_bindings_with_context_and_digest_suite(
                Some("ak:trust_domain:example.net".to_owned()),
                Some(Audience::Single(
                    "did:webvh:z6mkfixture:service.example".to_owned()
                )),
                ProofBindingRequirements::cross_domain(),
                arkret_canonical::DigestSuite::Sha256,
            )
            .is_ok()
    );
}

#[test]
fn proof_verification_method_rejects_non_did_url() {
    // `ProducerEventProof.verification_method: DidUrl` replaces the old
    // `String` + emptiness/`starts_with("did:")` checks.
    assert!(DidUrl::new("").is_err());
    assert!(DidUrl::new("not-a-did").is_err());
    // Bare DID (no `#fragment`) is not a verification method.
    assert!(DidUrl::new("did:webvh:z6mkfixture:alice.example").is_err());
    assert!(DidUrl::new("did:webvh:z6mkfixture:alice.example#key-1").is_ok());
}
