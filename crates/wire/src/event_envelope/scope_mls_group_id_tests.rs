use super::*;

#[test]
fn realm_control_is_a_separate_commit_stream_without_mls_scope() {
    let (realm, ..) = kat_scopes();
    let realm_id = realm.require_realm_id().unwrap().clone();
    let private = ScopeRef::RealmControl {
        realm_id: realm_id.clone(),
    };
    let stream = crate::StreamRef::from_scope(&private, None).unwrap();
    assert_eq!(
        stream,
        crate::StreamRef::RealmControl {
            realm_id: realm_id.clone()
        }
    );
    assert_eq!(stream.scope_ref(), private);
    assert_eq!(stream.realm_id(), Some(&realm_id));
    assert_ne!(stream, crate::StreamRef::from_scope(&realm, None).unwrap());
    assert!(private.canonical_effective_scope_key_bytes().is_err());
    assert!(private.canonical_mls_group_id().is_err());
    assert!(private.requires_public_mls_handshake().is_err());
    let value = serde_json::json!({"kind":"realm_control", "realm_id":realm_id});
    assert_eq!(serde_json::to_value(&private).unwrap(), value);
    assert_eq!(serde_json::from_value::<ScopeRef>(value).unwrap(), private);
}

fn kat_scopes() -> (ScopeRef, ScopeRef) {
    let realm_id = RealmId::new("ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5").unwrap();
    let sidecar_realm_id =
        RealmId::new("ak:realm:AUD2WOhX-Xh47vBHtRJPMRfXRQXGiOWQqOrJGJnE8CaI").unwrap();
    (
        ScopeRef::Realm { realm_id },
        ScopeRef::Realm {
            realm_id: sidecar_realm_id,
        },
    )
}

/// `ak.vector.mls.group_id_derivation_kat.v1`, pinned to the expected
/// values of `fixtures/mls-group-id-derivation-fixture.json` rather than to
/// a second copy of the formula, so a drift in either direction shows up as
/// a changed constant instead of passing silently.
#[test]
fn group_id_derivation_matches_the_spec_known_answer_tests() {
    let (realm, sidecar) = kat_scopes();

    for (scope, scope_key_hex, group_id) in [
        (
            &realm,
            "616b3a7265616c6d3a41633161434b386151646e6b59496d7664483344466a71346a4443503139387058595743477a477556796a35",
            "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4",
        ),
        (
            &sidecar,
            "616b3a7265616c6d3a41554432574f68582d5868343776424874524a504d52665852515847694f5751714f724a474a6e4538436149",
            "iN0BJELqzCjD51Dxheawjcre9zmSdvU9dHOZO9vstI8",
        ),
    ] {
        assert_eq!(
            hex::encode(scope.canonical_effective_scope_key_bytes().unwrap()),
            scope_key_hex,
            "{scope:?}"
        );
        assert_eq!(
            scope.canonical_mls_group_id().unwrap().as_str(),
            group_id,
            "{scope:?}"
        );
        // The wire spelling is exactly the base64url of the raw bytes an
        // MLS group is created with; the two never diverge.
        assert_eq!(
            crate::base64url::base64url_encode(scope.canonical_mls_group_id_bytes().unwrap()),
            group_id
        );
        assert_eq!(scope.canonical_mls_group_id().unwrap().as_str().len(), 43);
    }
}

/// `ak.vector.mls.group_id_reversible_formula_rejected.v1`: the pre-2218
/// encoding decodes straight back to the scope id, and is not a second
/// accepted spelling of the same field.
#[test]
fn the_reversible_pre_2218_encoding_is_not_a_second_spelling() {
    let (realm, ..) = kat_scopes();
    let offered = "YWs6cmVhbG06QWMxYUNLOGFRZG5rWUltdmRIM0RGanE0akRDUDE5OHBYWVdDR3pHdVZ5ajU";
    assert_eq!(
        offered,
        crate::base64url::base64url_encode(realm.canonical_effective_scope_key_bytes().unwrap()),
        "the negative case must really be the old formula"
    );
    assert_ne!(realm.canonical_mls_group_id().unwrap().as_str(), offered);
    // It is not even a well-formed mls_group_id, so it fails closed at the
    // type boundary before any comparison is reached.
    assert!(MlsGroupId::new(offered).is_err());
}

#[test]
fn handshake_visibility_is_a_property_of_the_scope_not_of_the_group_id() {
    let (realm, sidecar) = kat_scopes();
    assert!(realm.requires_public_mls_handshake().unwrap());
    assert!(sidecar.requires_public_mls_handshake().unwrap());
    assert!(
        ScopeRef::RealmGenesis
            .requires_public_mls_handshake()
            .is_err()
    );
}

#[test]
fn genesis_has_no_executable_mls_scope() {
    assert!(ScopeRef::RealmGenesis.canonical_mls_group_id().is_err());
    assert!(
        ScopeRef::RealmGenesis
            .canonical_mls_group_id_bytes()
            .is_err()
    );
    assert!(
        ScopeRef::RealmGenesis
            .canonical_effective_scope_key_bytes()
            .is_err()
    );
}
