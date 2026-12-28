//! Target binding and signature tests, not native membership or census proofs.

use arkret_models_crypto::{
    KeyPackagesClaimRequestBody, PeerKeyPackageClaimPurpose, PeerKeyPackageClaimShapeError,
    PeerKeyPackageRequesterAuthorization, PeerKeyPackagesClaimFields,
    keypackage_claim_authorization_signing_bytes,
};
use arkret_schema_conformance::spec_json_artifact;
use arkret_wire::{Hash, MlsGroupId, RealmId, ScopeRef, StrandId};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use serde_json::{Value, json};

fn fixture() -> Value {
    spec_json_artifact("fixtures/mimi-key-material-claim-fixture.json").unwrap()
}

fn unsigned_fixture_request() -> Value {
    let mut value = fixture()["request"].clone();
    let fields = value.as_object_mut().unwrap();
    assert!(fields.remove("requester_authorization").is_some());
    assert!(fields.remove("service_binding").is_some());
    value
}

fn request() -> KeyPackagesClaimRequestBody {
    serde_json::from_value(fixture()["request"].clone()).unwrap()
}

fn scopes(realm: &RealmId) -> Vec<ScopeRef> {
    vec![
        ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        ScopeRef::Call {
            parent_scope: Box::new(ScopeRef::Realm {
                realm_id: realm.clone(),
            }),
            call_id: arkret_wire::CallId::new(realm.as_str().replacen("ak:realm:", "ak:call:", 1))
                .unwrap(),
        },
    ]
}

#[test]
fn original_formal_signature_binds_complete_scope_and_cannot_be_retargeted() {
    let f = fixture();
    let mut request = request();
    request.validate_shape().unwrap();
    assert_eq!(serde_json::to_value(&request).unwrap(), f["request"]);
    let fields = request.unsigned_request();
    assert_eq!(
        serde_json::to_value(&fields).unwrap(),
        unsigned_fixture_request()
    );
    let public: [u8; 32] =
        arkret_canonical::base64url_decode(f["participant_public_key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    let key = VerifyingKey::from_bytes(&public).unwrap();
    let PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &request.requester_authorization
    else {
        panic!("formal fixture is a Device participant");
    };
    let signature = Signature::from_slice(
        &arkret_canonical::base64url_decode(signature.signature.as_str()).unwrap(),
    )
    .unwrap();
    let input = keypackage_claim_authorization_signing_bytes(
        &fields,
        &request.service_binding,
        &request.requester_authorization,
    )
    .unwrap();
    key.verify(&input, &signature).unwrap();
    request.intended_scope = scopes(request.intended_scope.require_realm_id().unwrap()).remove(1);
    request.mls_group_id = request.intended_scope.canonical_mls_group_id().unwrap();
    assert_eq!(
        request.validate_shape(),
        Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel)
    );
    request.claim_purpose = PeerKeyPackageClaimPurpose::CallParticipation;
    request.target_membership_commit_id = Some(arkret_wire::StreamCommitId::from_digest([2; 32]));
    request.validate_shape().unwrap();
    let retargeted = keypackage_claim_authorization_signing_bytes(
        &request.unsigned_request(),
        &request.service_binding,
        &request.requester_authorization,
    )
    .unwrap();
    assert_ne!(input, retargeted);
    assert!(key.verify(&retargeted, &signature).is_err());
}

#[test]
fn all_executable_scope_kinds_survive_the_unsigned_projection_without_defaulting() {
    let mut request = request();
    let mut groups = std::collections::BTreeSet::new();
    for scope in scopes(request.intended_scope.require_realm_id().unwrap()) {
        request.mls_group_id = scope.canonical_mls_group_id().unwrap();
        request.intended_scope = scope.clone();
        if matches!(scope, ScopeRef::Call { .. }) {
            request.claim_purpose = PeerKeyPackageClaimPurpose::CallParticipation;
            assert_eq!(
                request.validate_shape(),
                Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel)
            );
            request.target_membership_commit_id =
                Some(arkret_wire::StreamCommitId::from_digest([2; 32]));
        }
        request.validate_shape().unwrap();
        let fields = request.unsigned_request();
        fields.validate_shape().unwrap();
        assert_eq!(fields.intended_scope, scope);
        groups.insert(request.mls_group_id.to_string());
    }
    assert_eq!(groups.len(), 2);
}

#[test]
fn original_request_signature_binds_the_rejoin_commit() {
    let mut request = request();
    let unsigned = |request: &KeyPackagesClaimRequestBody| {
        keypackage_claim_authorization_signing_bytes(
            &request.unsigned_request(),
            &request.service_binding,
            &request.requester_authorization,
        )
        .unwrap()
    };
    let initial = unsigned(&request);
    let current_join = arkret_wire::StreamCommitId::from_digest([1; 32]);
    request.target_membership_commit_id = Some(current_join.clone());
    let rejoin = unsigned(&request);
    assert_ne!(initial, rejoin);
    assert_eq!(
        request.unsigned_request().target_membership_commit_id,
        Some(current_join)
    );
    request.target_membership_commit_id = Some(arkret_wire::StreamCommitId::from_digest([2; 32]));
    assert_ne!(rejoin, unsigned(&request));
    let mut wire = serde_json::to_value(request).unwrap();
    wire["target_membership_commit_id"] = Value::Null;
    assert!(serde_json::from_value::<KeyPackagesClaimRequestBody>(wire).is_err());
}

#[test]
fn wrong_realm_group_and_non_executable_scope_fail_before_claim_authoring() {
    let original = request();
    let mut bad_realm = original.clone();
    bad_realm.intended_scope = ScopeRef::realm(
        RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap(),
    );
    assert_ne!(bad_realm.intended_scope, original.intended_scope);
    let mut bad_group = original.clone();
    bad_group.mls_group_id = MlsGroupId::new("A".repeat(43)).unwrap();
    let mut non_executable = original;
    non_executable.intended_scope = ScopeRef::RealmGenesis;
    for changed in [bad_realm, bad_group, non_executable] {
        assert_eq!(
            changed.validate_shape(),
            Err(PeerKeyPackageClaimShapeError::InvalidEffectiveScope)
        );
        assert!(
            keypackage_claim_authorization_signing_bytes(
                &changed.unsigned_request(),
                &changed.service_binding,
                &changed.requester_authorization
            )
            .is_err()
        );
    }
}

#[test]
fn direct_claim_is_bound_to_its_original_realm_and_rejects_subscope_rebinding() {
    let mut request = request();
    request.claim_purpose = PeerKeyPackageClaimPurpose::DirectConversation;
    request.strand_id = Some(
        StrandId::new(
            request
                .intended_scope
                .require_realm_id()
                .unwrap()
                .as_str()
                .replacen("ak:realm:", "ak:strand:", 1),
        )
        .unwrap(),
    );
    request.pair_key = Some(Hash::new(format!("sha256:{}", "11".repeat(32))).unwrap());
    request.last_resort_allowed = Some(false);
    request.validate_shape().unwrap();
    let mut missing_pair = request.clone();
    missing_pair.pair_key = None;
    assert_eq!(
        missing_pair.validate_shape(),
        Err(PeerKeyPackageClaimShapeError::InvalidDirectConversationFields)
    );
    for scope in scopes(request.intended_scope.require_realm_id().unwrap())
        .into_iter()
        .skip(1)
    {
        request.mls_group_id = scope.canonical_mls_group_id().unwrap();
        request.intended_scope = scope;
        assert_eq!(
            request.validate_shape(),
            Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel)
        );
    }
}

#[test]
fn both_carriers_reject_missing_null_or_renamed_scope() {
    let f = fixture();
    for unsigned in [false, true] {
        let original = if unsigned {
            &unsigned_fixture_request()
        } else {
            &f["request"]
        };
        let scope = original["intended_scope"].clone();
        for renamed in [None, Some("intended_scope"), Some("scope")] {
            let mut changed = original.clone();
            changed.as_object_mut().unwrap().remove("intended_scope");
            if let Some(name) = renamed {
                changed[name] = if name == "scope" {
                    scope.clone()
                } else {
                    json!(null)
                };
            }
            if unsigned {
                assert!(serde_json::from_value::<PeerKeyPackagesClaimFields>(changed).is_err());
            } else {
                assert!(serde_json::from_value::<KeyPackagesClaimRequestBody>(changed).is_err());
            }
        }
    }
}

#[test]
fn realm_actor_target_and_requester_keep_their_realm_scope_ceiling() {
    let f = spec_json_artifact("fixtures/realm-actor-signature-kat-fixture.json").unwrap();
    let claim = &f["mls_claim_handoff"]["claim_attestation"];
    let mut wire = unsigned_fixture_request();
    wire.as_object_mut().unwrap().remove("target_account_id");
    wire["target_actor_id"] = claim["actor_id"].clone();
    wire["target_device_ids"] = json!([claim["endpoint"]["device_id"]]);
    wire["intended_scope"] = claim["intended_scope"].clone();
    wire["mls_group_id"] = claim["mls_group_id"].clone();
    let target: PeerKeyPackagesClaimFields = serde_json::from_value(wire).unwrap();
    target.validate_shape().unwrap();
    let mut requester = target.clone();
    requester.requester_account_id = None;
    requester.requester_actor_id = requester.target_actor_id.take();
    requester.target_account_id = request().target_account_id;
    for mut fields in [target, requester] {
        for scope in scopes(fields.intended_scope.require_realm_id().unwrap()) {
            fields.mls_group_id = scope.canonical_mls_group_id().unwrap();
            fields.intended_scope = scope.clone();
            if matches!(scope, ScopeRef::Call { .. }) {
                assert_eq!(
                    fields.validate_shape(),
                    Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel)
                );
            } else {
                fields.validate_shape().unwrap();
            }
        }
    }
}

#[test]
fn portable_claim_uses_the_original_destination_signature_and_exact_membership() {
    let f = fixture();
    let value = &f["outcome"]["claim_outcome"]["claims"][0]["claim_attestation"];
    let proof: arkret_models_crypto::KeyPackageClaimAttestation =
        serde_json::from_value(value.clone()).unwrap();
    proof.validate_shape().unwrap();
    assert_eq!(serde_json::to_value(&proof).unwrap(), *value);
    let public =
        arkret_canonical::base64url_decode(f["destination_public_key"].as_str().unwrap()).unwrap();
    let key = VerifyingKey::from_bytes(&public.try_into().unwrap()).unwrap();
    let raw = arkret_canonical::base64url_decode(proof.signature.signature.as_str()).unwrap();
    let signature = Signature::from_slice(&raw).unwrap();
    key.verify_strict(&proof.signing_bytes().unwrap(), &signature)
        .unwrap();
    let mut changed = proof;
    changed.source_station_id = changed.issuer_station_id.clone();
    assert!(changed.validate_shape().is_err());
    assert!(
        key.verify_strict(&changed.signing_bytes().unwrap(), &signature)
            .is_err()
    );
    let mut explicit_null = value.clone();
    explicit_null["target_membership_commit_id"] = Value::Null;
    assert!(
        serde_json::from_value::<arkret_models_crypto::KeyPackageClaimAttestation>(explicit_null)
            .is_err()
    );
}

fn sibling_request() -> Value {
    let mut value = fixture()["request"].clone();
    value["target_account_id"] = value["requester_account_id"].clone();
    value["service_binding"]["destination_id"] = value["service_binding"]["source_id"].clone();
    let event = |b| {
        arkret_wire::EventId::from_digest(arkret_canonical::canonical::DigestSuite::Sha256, [b; 32])
    };
    value["sidecar_device_allocation"] = json!({
        "device_generation": 2,
        "device_authorize_event_id": event(1),
        "genesis_event_id": event(2),
        "base_group_state_event_id": event(3),
        "epoch": "0"
    });
    value
}

#[test]
fn sidecar_sibling_authorization_and_digest_cover_the_complete_allocation() {
    let value = sibling_request();
    let inputs = |v: Value| {
        let body: KeyPackagesClaimRequestBody = serde_json::from_value(v.clone()).unwrap();
        body.validate_shape().unwrap();
        assert_eq!(serde_json::to_value(&body).unwrap(), v);
        let unsigned = body.unsigned_request();
        assert_eq!(
            serde_json::to_value(&unsigned).unwrap()["sidecar_device_allocation"],
            v["sidecar_device_allocation"]
        );
        (
            keypackage_claim_authorization_signing_bytes(
                &unsigned,
                &body.service_binding,
                &body.requester_authorization,
            )
            .unwrap(),
            arkret_canonical::canonical_sha256(&body).unwrap(),
        )
    };
    let baseline = inputs(value.clone());
    let event = json!(arkret_wire::EventId::from_digest(
        arkret_canonical::canonical::DigestSuite::Sha256,
        [9; 32]
    ));
    for (key, alternate) in [
        ("device_generation", json!(3)),
        ("device_authorize_event_id", event.clone()),
        ("genesis_event_id", event.clone()),
        ("base_group_state_event_id", event),
        ("epoch", json!("18446744073709551615")),
        (
            "permission_commit_id",
            json!(arkret_wire::StreamCommitId::from_digest([8; 32])),
        ),
    ] {
        let mut changed = value.clone();
        changed["sidecar_device_allocation"][key] = alternate;
        let other = inputs(changed);
        assert_ne!(baseline.0, other.0, "{key}");
        assert_ne!(baseline.1, other.1, "{key}");
    }
}

#[test]
fn sibling_claim_rejects_mixed_authorities_and_malformed_allocations() {
    let original = sibling_request();
    for (field, bad) in [
        ("device_generation", json!(0)),
        ("device_generation", json!(9_007_199_254_740_992u64)),
        ("permission_commit_id", Value::Null),
        ("epoch", json!(1)),
        ("epoch", json!("01")),
        ("unknown", json!(false)),
    ] {
        let mut changed = original.clone();
        changed["sidecar_device_allocation"][field] = bad;
        assert!(
            serde_json::from_value::<KeyPackagesClaimRequestBody>(changed).is_err(),
            "{field}"
        );
    }
    let requester = original["requester_authorization"]["requester_device_id"].clone();
    for (key, bad) in [
        (
            "target_account_id",
            fixture()["request"]["target_account_id"].clone(),
        ),
        (
            "service_binding",
            fixture()["request"]["service_binding"].clone(),
        ),
        ("target_device_ids", json!([requester])),
        (
            "target_device_ids",
            json!([requester, original["target_device_ids"][0]]),
        ),
        (
            "target_membership_commit_id",
            json!(arkret_wire::StreamCommitId::from_digest([7; 32])),
        ),
        ("last_resort_allowed", json!(true)),
        ("claim_kind", json!("call_participation")),
    ] {
        let mut changed = original.clone();
        changed[key] = bad;
        let body: KeyPackagesClaimRequestBody = serde_json::from_value(changed).unwrap();
        assert!(body.validate_shape().is_err(), "{key}");
        assert!(
            keypackage_claim_authorization_signing_bytes(
                &body.unsigned_request(),
                &body.service_binding,
                &body.requester_authorization
            )
            .is_err(),
            "{key}"
        );
    }
}
