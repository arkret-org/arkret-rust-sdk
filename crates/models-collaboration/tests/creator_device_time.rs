use arkret_canonical::{DigestSuite, Timestamp};
use arkret_models_collaboration::mls_creator_bootstrap::{
    MlsCreatorBootstrapDeviceAuthority as Authority, MlsCreatorBootstrapIntent as Intent,
};
use arkret_models_crypto::{
    AccountDeviceGenerationEntry, DeviceAuthorizationWindow, DeviceGenerationState, DeviceKeyView,
    KeysQueryResponseBody, QueryAccountDeviceEntry, VerifiedDeviceProjection,
};
use arkret_wire::{
    AccountId, ActorId, DeviceId, DeviceTimeError as Time, DidCoreId, DidKey, DidUrl,
    EndpointBundleRef, EventId, NonEmptyString, RealmId, ScopeRef, WireError,
};

fn at(offset_ms: i64) -> Timestamp {
    Timestamp::from_parts(1_800_000_000, 0).unwrap() + jiff::SignedDuration::from_millis(offset_ms)
}

fn intent() -> Intent {
    Intent::new(
        ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )),
        ScopeRef::Realm {
            realm_id: RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [4; 32])),
        },
        DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap(),
        DidUrl::new("did:web:alice.example#device").unwrap(),
    )
    .unwrap()
}

fn projection(offset: i64) -> VerifiedDeviceProjection {
    VerifiedDeviceProjection {
        device_signing_key_did: DidKey::new(
            "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG",
        )
        .unwrap(),
        hpke_key: NonEmptyString::new("hpke-test").unwrap(),
        device_authorize_event_id: EventId::from_digest(DigestSuite::Sha256, [3; 32]),
        authorized_device_generation: 1,
        authorization_window: DeviceAuthorizationWindow {
            not_before: at(-60000),
            expires_at: None,
        },
        attested_at: at(offset),
        expires_at: at(offset + 30000),
    }
}

fn query(intent: &Intent, projection: VerifiedDeviceProjection) -> KeysQueryResponseBody {
    let account_id = intent.owner_actor_id().as_account_id().unwrap().clone();
    let row = DeviceKeyView {
        signer_evidence_ref: None,
        trust_algorithms: vec![NonEmptyString::new("Ed25519").unwrap()],
        device_projection: projection,
        endpoint_bundle_ref: EndpointBundleRef::from_digest([1; 32]),
    };
    KeysQueryResponseBody {
        device_keys: vec![QueryAccountDeviceEntry {
            account_id: account_id.clone(),
            device_keys: [(intent.creator_device_id().clone(), row)].into(),
        }],
        device_generations: vec![AccountDeviceGenerationEntry {
            account_id,
            generation_state: DeviceGenerationState {
                current_device_generation: 1,
            },
        }]
        .into(),
        failures: Default::default(),
        endpoint_auth_bundles: vec![],
    }
}

#[test]
fn creator_accepts_station_observation_ahead_on_both_paths_and_replay() {
    let intent = intent();
    for offset in [-29999, 0, 1, 30000] {
        let row = projection(offset);
        let cached = Authority::from_verified_projection(&intent, row.clone(), 1, at(0)).unwrap();
        let fresh = Authority::from_self_keys_query(&intent, &query(&intent, row), at(0)).unwrap();
        assert_eq!(cached, fresh);
        let restored: Authority =
            serde_json::from_value(serde_json::to_value(cached).unwrap()).unwrap();
        restored.validate_binding(&intent).unwrap();
    }
}

#[test]
fn creator_reports_time_failures_without_extending_grants_or_expiry() {
    let intent = intent();
    let reject = |row: VerifiedDeviceProjection, expected: Time| {
        for result in [
            Authority::from_verified_projection(&intent, row.clone(), 1, at(0)),
            Authority::from_self_keys_query(&intent, &query(&intent, row), at(0)),
        ] {
            assert!(
                matches!(result, Err(WireError::DeviceTime(ref why)) if why == &expected),
                "{result:?}"
            );
        }
    };
    reject(
        projection(30001),
        Time::ClockSkew {
            ahead_ms: 30001,
            limit_ms: 30000,
        },
    );
    reject(projection(-30000), Time::AttestationExpired);
    let mut row = projection(1);
    row.authorization_window.not_before = at(1);
    reject(row, Time::AuthorizationPending);
    let mut row = projection(-30000);
    row.authorization_window.expires_at = Some(at(0));
    reject(row, Time::AuthorizationExpired);
    let mut row = projection(0);
    row.expires_at = at(30001);
    reject(row, Time::InvalidWindow);
    let mut row = projection(0);
    row.authorization_window.expires_at = Some(at(29999));
    reject(row, Time::InvalidWindow);
    assert!(matches!(
        Authority::from_verified_projection(&intent, projection(1), 2, at(0)),
        Err(WireError::Protocol(_))
    ));
}
