use super::*;

fn hash(seed: u8) -> Hash {
    Hash::new(format!("sha256:{}", format!("{seed:02x}").repeat(32))).expect("valid hash")
}

fn trust_domain(scope: &str) -> TrustDomainId {
    TrustDomainId::new(format!("ak:trust_domain:{scope}")).expect("valid trust domain")
}

fn did() -> Did {
    Did::new("did:webvh:z6mkfixture:binding.example".to_owned()).expect("valid did")
}

/// A `low` accepted-only profile's requirement.
fn accepted_only() -> FreshnessRequirement {
    FreshnessRequirement {
        max_age: None,
        require_fresh: false,
    }
}

/// A `high` profile's requirement over `window`.
fn fresh_within(window: SignedDuration) -> FreshnessRequirement {
    FreshnessRequirement {
        max_age: Some(window),
        require_fresh: true,
    }
}

fn input() -> VerifiedDidBindingInput {
    let did = did();
    VerifiedDidBindingInput {
        method: did.method().to_owned(),
        verification_method: Some(DidUrl::new(format!("{did}#key-1")).expect("valid did url")),
        did,
        trust_domain: trust_domain("local"),
        purpose: DidBindingPurpose::Principal,
        document_digest: hash(0x11),
        history_head: Some("1-abc".to_owned()),
        version_id: Some("1-abc".to_owned()),
        limited_trust: None,
        evidence_digest: hash(0x33),
        evidence_dependencies: EvidenceDependencies::default(),
        policy_digest: hash(0x44),
        verified_at: Timestamp::now(),
        refresh_at: None,
        expires_at: None,
        status: DidBindingStatus::Active,
    }
}

#[test]
fn accepts_a_fully_pinned_binding() {
    let binding = VerifiedDidBinding::new(input()).expect("valid binding");
    assert!(binding.is_usable_for_ordinary_verification());
    assert_eq!(binding.limited_trust(), None);
}

#[test]
fn rejects_method_that_disagrees_with_the_did() {
    let mut input = input();
    input.method = "web".to_owned();
    assert!(matches!(
        VerifiedDidBinding::new(input),
        Err(BindingError::MethodMismatch { .. })
    ));
}

#[test]
fn rejects_verification_method_controlled_by_another_did() {
    let mut input = input();
    input.verification_method = Some(
        DidUrl::new("did:webvh:z6mkfixture:other.example#key-1".to_owned()).expect("valid did url"),
    );
    assert!(matches!(
        VerifiedDidBinding::new(input),
        Err(BindingError::VerificationMethodDidMismatch { .. })
    ));
}

#[test]
fn rejects_expiry_at_or_before_verification() {
    let mut input = input();
    input.expires_at = Some(input.verified_at);
    assert!(matches!(
        VerifiedDidBinding::new(input),
        Err(BindingError::ExpiryNotAfterVerification { .. })
    ));
}

#[test]
fn rejects_refresh_point_outside_the_window() {
    let mut before = input();
    before.refresh_at = Some(before.verified_at - SignedDuration::from_secs(1));
    assert!(matches!(
        VerifiedDidBinding::new(before),
        Err(BindingError::RefreshBeforeVerification { .. })
    ));

    let mut after = input();
    after.expires_at = Some(after.verified_at + SignedDuration::from_mins(5));
    after.refresh_at = Some(after.verified_at + SignedDuration::from_mins(6));
    assert!(matches!(
        VerifiedDidBinding::new(after),
        Err(BindingError::RefreshAfterExpiry { .. })
    ));
}

#[test]
fn rejects_missing_pins_without_a_limited_trust_record() {
    let mut input = input();
    input.history_head = None;
    input.version_id = None;
    assert!(matches!(
        VerifiedDidBinding::new(input),
        Err(BindingError::LimitedTrustNotRecorded {
            pin: "history_head"
        })
    ));
}

#[test]
fn rejects_a_limited_trust_state_that_contradicts_its_pin() {
    let mut input = input();
    input.history_head = None;
    input.limited_trust = Some(LimitedTrust {
        history_head_status: PinState::Pinned,
        version_id_status: PinState::MethodUnsupported,
    });
    assert!(matches!(
        VerifiedDidBinding::new(input),
        Err(BindingError::LimitedTrustMismatch {
            pin: "history_head",
            declared: PinState::Pinned,
            pinned: false,
        })
    ));
}

#[test]
fn rejects_a_limited_trust_record_on_a_fully_pinned_binding() {
    let mut input = input();
    input.limited_trust = Some(LimitedTrust {
        history_head_status: PinState::Pinned,
        version_id_status: PinState::Pinned,
    });
    assert!(matches!(
        VerifiedDidBinding::new(input),
        Err(BindingError::LimitedTrustNotApplicable { .. })
    ));
}

/// The distinction §5.5 exists for: a resolver that failed to surface a pin
/// its method supports must not be recorded as a method that has none.
#[test]
fn pin_states_separate_an_unsupported_method_from_a_silent_resolver() {
    assert_eq!(
        LimitedTrust::for_proofless_method(None, None),
        LimitedTrust {
            history_head_status: PinState::MethodUnsupported,
            version_id_status: PinState::MethodUnsupported,
        }
    );
    assert_eq!(
        LimitedTrust::for_evidence_bearing_method(None, Some("1-abc")),
        LimitedTrust {
            history_head_status: PinState::NotSurfaced,
            version_id_status: PinState::Pinned,
        }
    );
    assert_eq!(
        LimitedTrust::for_evidence_bearing_method(Some("1-abc"), Some("1-abc")).record_for(),
        None,
        "a fully pinned binding omits the record entirely"
    );
}

#[test]
fn deactivated_binding_is_never_usable() {
    let mut input = input();
    input.status = DidBindingStatus::Deactivated;
    let binding = VerifiedDidBinding::new(input).expect("valid binding");
    assert!(!binding.is_usable_for_ordinary_verification());
    assert!(!binding.is_usable_for_authority(&accepted_only(), Timestamp::now()));
}

#[test]
fn quarantined_binding_is_never_usable() {
    let mut input = input();
    input.status = DidBindingStatus::Quarantined;
    let binding = VerifiedDidBinding::new(input).expect("valid binding");
    assert!(!binding.is_usable_for_ordinary_verification());
}

#[test]
fn stale_binding_serves_ordinary_verification_but_not_a_fresh_authority_call() {
    let mut input = input();
    input.status = DidBindingStatus::Stale;
    let now = input.verified_at + SignedDuration::from_mins(30);
    let binding = VerifiedDidBinding::new(input).expect("valid binding");
    assert!(binding.is_usable_for_ordinary_verification());
    assert!(binding.is_usable_for_authority(&accepted_only(), now));
    assert!(!binding.is_usable_for_authority(&fresh_within(SignedDuration::from_hours(1)), now));
}

#[test]
fn max_age_bounds_authority_reuse() {
    let binding = VerifiedDidBinding::new(input()).expect("valid binding");
    let requirement = fresh_within(SignedDuration::from_mins(10));
    assert!(binding.is_usable_for_authority(
        &requirement,
        binding.verified_at() + SignedDuration::from_mins(5)
    ));
    assert!(!binding.is_usable_for_authority(
        &requirement,
        binding.verified_at() + SignedDuration::from_mins(11)
    ));
}

#[test]
fn generated_freshness_tier_preserves_profile_wire_contract() {
    let profile = FreshnessProfile::high_tier(
        DidFreshnessProfileId::RegistrationCurrentV1,
        SignedDuration::from_secs(30),
        None,
    );
    let mut value = serde_json::to_value(&profile).expect("profile serializes");
    assert_eq!(value["freshness_risk_tier"], "high");
    for tier in ["low", "medium", "high"] {
        value["freshness_risk_tier"] = serde_json::json!(tier);
        let parsed: FreshnessProfile = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), value);
    }
    value["freshness_risk_tier"] = serde_json::json!("critical");
    assert!(serde_json::from_value::<FreshnessProfile>(value).is_err());
}

#[test]
fn purpose_rejects_unknown_serde_values() {
    assert!(serde_json::from_str::<DidBindingPurpose>("\"principal\"").is_ok());
    assert!(serde_json::from_str::<DidBindingPurpose>("\"admin_action\"").is_ok());
    assert!(
        serde_json::from_str::<DidBindingPurpose>("\"totally_new_purpose\"").is_err(),
        "purpose must be a closed enum, not an arbitrary string"
    );
}

#[test]
fn status_rejects_unknown_serde_values() {
    assert!(serde_json::from_str::<DidBindingStatus>("\"quarantined\"").is_ok());
    assert!(serde_json::from_str::<DidBindingStatus>("\"probably_fine\"").is_err());
}

#[test]
fn deserialization_reruns_the_constructor_checks() {
    let mut tampered = input();
    tampered.method = "web".to_owned();
    let json = serde_json::to_string(&tampered).expect("serialize");
    assert!(
        serde_json::from_str::<VerifiedDidBinding>(&json).is_err(),
        "serde must not be a back door around the validating constructor"
    );

    let json = serde_json::to_string(&input()).expect("serialize");
    let round_tripped: VerifiedDidBinding = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(round_tripped.did().as_str(), did().as_str());
}

#[test]
fn from_verified_document_computes_the_digest_itself() {
    let did = Did::new("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH".to_owned())
        .expect("valid did");
    let document = W3cDidDocument::new(
        did.clone(),
        format!("{did}#k1"),
        "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
    );
    let binding = VerifiedDidBinding::from_verified_document(
        &document,
        VerifiedDidBindingDocumentInput {
            trust_domain: trust_domain("local"),
            purpose: DidBindingPurpose::DeviceSigner,
            verification_method: None,
            history_head: None,
            version_id: None,
            limited_trust: Some(LimitedTrust::for_proofless_method(None, None)),
            evidence_digest: hash(0x55),
            evidence_dependencies: EvidenceDependencies::default(),
            policy_digest: hash(0x66),
            verified_at: Timestamp::now(),
            refresh_at: None,
            expires_at: None,
            status: DidBindingStatus::Active,
        },
    )
    .expect("valid binding");

    assert_eq!(binding.method(), "key");
    assert_eq!(
        binding.document_digest(),
        &document_canonical_digest(&document).expect("digest")
    );
}

#[test]
fn document_digest_matches_the_cached_resolution_hash_format() {
    // The digest MUST stay byte-identical to the string the resolver cache
    // stores in `CachedResolution::document_hash`.
    let did = Did::new("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH".to_owned())
        .expect("valid did");
    let document = W3cDidDocument::new(
        did.clone(),
        format!("{did}#k1"),
        "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
    );
    let cached = crate::CachedResolution::new(
        document.clone(),
        Timestamp::now(),
        Timestamp::now() + SignedDuration::from_mins(5),
    )
    .expect("cache entry");
    assert_eq!(
        document_canonical_digest(&document)
            .expect("digest")
            .as_str(),
        cached.document_hash
    );
}
