use arkret_wire::{DidCoreId, RealmId, RequestId};

use super::*;
use crate::artifacts_keys::QueryAccountDeviceSelector;

fn account(principal: &str, station: &str) -> AccountId {
    AccountId::new(
        DidCoreId::new(principal).unwrap(),
        DidCoreId::new(station).unwrap(),
    )
}

fn device(index: u32) -> DeviceId {
    DeviceId::new(format!("ak:device:0196419b-0000-7000-8000-{index:012}")).unwrap()
}

fn selector(account_id: AccountId, devices: usize) -> QueryAccountDeviceSelector {
    QueryAccountDeviceSelector {
        account_id,
        device_ids: (0..devices).map(|index| device(index as u32 + 1)).collect(),
    }
}

fn request() -> PeerKeysQueryRequestBody {
    PeerKeysQueryRequestBody {
        request_id: RequestId::new("ak:request:01970000-0000-7000-8000-000000000061").unwrap(),
        requester_account_id: Some(account(
            "ak:did_core:web:alice.example",
            "ak:did_core:web:home.example",
        )),
        requester_actor_id: None,
        purpose: PeerKeysQueryPurpose::E2eeMessageEncryption,
        relationship_basis: PeerKeysRelationshipBasis::Contact {},
        device_key_selectors: vec![selector(
            account(
                "ak:did_core:web:bob.example",
                "ak:did_core:web:remote.example",
            ),
            2,
        )],
        owner_transfer_acceptance: None,
    }
}

#[test]
fn peer_request_pins_one_destination_station() {
    let request = request();
    request.validate().unwrap();
    assert_eq!(
        request.destination_station_id().unwrap().as_str(),
        "ak:did_core:web:remote.example"
    );

    let mut split = request;
    split.device_key_selectors.push(selector(
        account(
            "ak:did_core:web:carol.example",
            "ak:did_core:web:other.example",
        ),
        1,
    ));
    split
        .device_key_selectors
        .sort_by_key(|entry| arkret_canonical::canonical_json_bytes(&entry.account_id).unwrap());
    assert!(split.destination_station_id().is_err());
    assert!(split.validate().is_err());
}

#[test]
fn peer_query_rejects_aliases_and_dual_writes() {
    let body = serde_json::to_value(request()).unwrap();
    for alias in ["device_keys", "device_key_selector"] {
        let mut bad = body.clone();
        bad[alias] = body["device_key_selectors"].clone();
        assert!(serde_json::from_value::<PeerKeysQueryRequestBody>(bad.clone()).is_err());
        bad.as_object_mut().unwrap().remove("device_key_selectors");
        assert!(serde_json::from_value::<PeerKeysQueryRequestBody>(bad).is_err());
    }
}

#[test]
fn realm_peer_request_is_closed_and_only_for_same_realm_mls() {
    let mut request = request();
    let realm = RealmId::new("ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5").unwrap();
    request.requester_actor_id = Some(arkret_wire::ActorId::realm(
        arkret_wire::RealmActorId::new(
            realm.clone(),
            DidCoreId::new("ak:did_core:webvh:zRealmRequesterFixture").unwrap(),
        )
        .unwrap(),
    ));
    request.requester_account_id = None;
    request.purpose = PeerKeysQueryPurpose::MlsGroupAdmission;
    request.relationship_basis = PeerKeysRelationshipBasis::RealmMembership { realm_id: realm };
    request.validate().unwrap();
    let value = serde_json::to_value(&request).unwrap();
    assert!(value.get("requester_account_id").is_none());
    for field in ["requester_account_id", "requester_actor_id"] {
        let mut bad = value.clone();
        bad[field] = serde_json::Value::Null;
        assert!(serde_json::from_value::<PeerKeysQueryRequestBody>(bad).is_err());
    }
    let mut wrong = request.clone();
    wrong.purpose = PeerKeysQueryPurpose::CallMedia;
    assert!(wrong.validate().is_err());
    wrong = request.clone();
    wrong.relationship_basis = PeerKeysRelationshipBasis::Contact {};
    assert!(wrong.validate().is_err());
    wrong = request.clone();
    if let PeerKeysRelationshipBasis::RealmMembership { realm_id } = &mut wrong.relationship_basis {
        *realm_id = RealmId::new("ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj6").unwrap();
    }
    assert!(wrong.validate().is_err());
    wrong = request.clone();
    wrong.requester_account_id = Some(account(
        "ak:did_core:web:alice.example",
        "ak:did_core:web:home.example",
    ));
    assert!(wrong.validate().is_err());
    wrong = request.clone();
    wrong.requester_actor_id = None;
    assert!(wrong.validate().is_err());
    wrong = request.clone();
    wrong.requester_actor_id = Some(arkret_wire::ActorId::account(account(
        "ak:did_core:web:alice.example",
        "ak:did_core:web:home.example",
    )));
    assert!(wrong.validate().is_err());
    let mut outcome = PeerKeysQueryResponseBody {
        endpoint_auth_bundles: Vec::new(),
        reservation_check: None,
        request_id: request.request_id.clone(),
        requester_account_id: None,
        requester_actor_id: request.requester_actor_id.clone(),
        device_keys: vec![],
        device_generations: Default::default(),
        failures: Default::default(),
    };
    outcome.validate_for_request(&request).unwrap();
    outcome.requester_actor_id = None;
    assert!(outcome.validate().is_err());
    outcome.requester_account_id = Some(account(
        "ak:did_core:web:alice.example",
        "ak:did_core:web:home.example",
    ));
    assert!(outcome.validate_for_request(&request).is_err());
}

#[test]
fn contact_basis_carries_no_realm_and_realm_basis_does() {
    let contact = serde_json::to_value(PeerKeysRelationshipBasis::Contact {}).unwrap();
    assert_eq!(contact, serde_json::json!({"kind": "contact"}));
    let realm = serde_json::to_value(PeerKeysRelationshipBasis::RealmMembership {
        realm_id: RealmId::new("ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5").unwrap(),
    })
    .unwrap();
    assert_eq!(realm["kind"], "realm_membership");
    assert!(realm.get("realm_id").is_some());
    // A contact branch that smuggles a realm_id is not a valid wire shape.
    assert!(
        serde_json::from_value::<PeerKeysRelationshipBasis>(serde_json::json!({
            "kind": "contact",
            "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
        }))
        .is_err()
    );
}

#[test]
fn selector_bounds_fail_whole_rather_than_truncate() {
    let mut too_many_accounts = request();
    too_many_accounts.device_key_selectors = (0..17)
        .map(|index| {
            selector(
                account(
                    &format!("ak:did_core:web:p{index:02}.example"),
                    "ak:did_core:web:remote.example",
                ),
                1,
            )
        })
        .collect();
    too_many_accounts
        .device_key_selectors
        .sort_by_key(|entry| arkret_canonical::canonical_json_bytes(&entry.account_id).unwrap());
    assert!(too_many_accounts.validate().is_err());
    too_many_accounts.device_key_selectors.pop();
    too_many_accounts.validate().unwrap();
    let local = KeysQueryRequestBody {
        device_key_selectors: too_many_accounts.device_key_selectors.clone(),
        timeout_ms: None,
    };
    local.validate().unwrap();

    let mut empty = request();
    empty.device_key_selectors.clear();
    assert!(empty.validate().is_err());

    let mut too_many_devices = request();
    too_many_devices.device_key_selectors = vec![selector(
        account(
            "ak:did_core:web:bob.example",
            "ak:did_core:web:remote.example",
        ),
        33,
    )];
    assert!(too_many_devices.validate().is_err());

    let local = KeysQueryRequestBody {
        device_key_selectors: vec![selector(
            account(
                "ak:did_core:web:bob.example",
                "ak:did_core:web:home.example",
            ),
            32,
        )],
        timeout_ms: None,
    };
    local.validate().unwrap();
}

#[test]
fn directory_failures_are_a_closed_two_value_reason_space() {
    let unavailable = QueryFailure {
        account_id: None,
        device_id: None,
        reason_code: QueryFailureReason::DeviceDirectoryUnavailable,
        retry_after_ms: Some(NonZeroU64::new(500).unwrap()),
    };
    unavailable.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&unavailable).unwrap()["reason_code"],
        "device_directory_unavailable"
    );

    // A target-private failure must not leak timing through retry_after_ms.
    let private = QueryFailure {
        retry_after_ms: Some(NonZeroU64::new(500).unwrap()),
        reason_code: QueryFailureReason::DeviceResultUnavailable,
        ..unavailable
    };
    assert!(private.validate().is_err());

    // The free-form claim reason space is no longer reachable from a
    // directory read.
    assert!(
        serde_json::from_value::<QueryFailure>(serde_json::json!({
            "reason_code": "device_unknown"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<QueryFailure>(serde_json::json!({
            "reason_code": "device_result_unavailable",
            "algorithm": "ed25519"
        }))
        .is_err()
    );
}

#[test]
fn peer_outcome_must_answer_the_exact_request_and_selected_accounts() {
    let request = request();
    let outcome = PeerKeysQueryResponseBody {
        endpoint_auth_bundles: Vec::new(),
        reservation_check: None,
        request_id: request.request_id.clone(),
        requester_account_id: request.requester_account_id.clone(),
        requester_actor_id: request.requester_actor_id.clone(),
        device_keys: Vec::new(),
        device_generations: Default::default(),
        failures: vec![QueryFailure {
            account_id: None,
            device_id: None,
            reason_code: QueryFailureReason::DeviceResultUnavailable,
            retry_after_ms: None,
        }]
        .into(),
    };
    outcome.validate_for_request(&request).unwrap();

    let mut other_request = outcome.clone();
    other_request.request_id =
        RequestId::new("ak:request:01970000-0000-7000-8000-000000000062").unwrap();
    assert!(other_request.validate_for_request(&request).is_err());

    let mut other_requester = outcome;
    other_requester.requester_account_id = Some(account(
        "ak:did_core:web:mallory.example",
        "ak:did_core:web:home.example",
    ));
    assert!(other_requester.validate_for_request(&request).is_err());
}

#[test]
fn peer_outcome_rejects_an_unselected_account_row() {
    let request = request();
    let outcome = PeerKeysQueryResponseBody {
        endpoint_auth_bundles: Vec::new(),
        reservation_check: None,
        request_id: request.request_id.clone(),
        requester_account_id: request.requester_account_id.clone(),
        requester_actor_id: request.requester_actor_id.clone(),
        device_keys: Vec::new(),
        device_generations: vec![AccountDeviceGenerationEntry {
            account_id: account(
                "ak:did_core:web:carol.example",
                "ak:did_core:web:remote.example",
            ),
            generation_state: DeviceGenerationState {
                current_device_generation: 1,
            },
        }]
        .into(),
        failures: Default::default(),
    };
    assert!(outcome.validate_for_request(&request).is_err());
}
