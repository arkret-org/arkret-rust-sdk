use arkret_wire::{DidCoreId, EventId, StreamCommitId, StreamRef};
use serde_json::json;

use super::*;

const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
const DEVICE: &str = "ak:device:019a0000-0000-7000-8000-000000000001";
const METHOD: &str = "did:web:alice.example#device-1";

fn realm_id() -> RealmId {
    RealmId::new(REALM).unwrap()
}

fn account_id() -> AccountId {
    AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    )
}

fn actor() -> ActorId {
    ActorId::account(account_id())
}

fn committed_ref(position: u64, byte: u8) -> CommittedEventRef {
    CommittedEventRef {
        event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32]),
        commit_id: StreamCommitId::from_digest([byte; 32]),
        stream_ref: StreamRef::Realm {
            realm_id: realm_id(),
        },
        stream_position: position,
    }
}

fn public_key() -> Base64UrlString {
    Base64UrlString::new(arkret_wire::base64url::base64url_encode([7_u8; 32])).unwrap()
}

/// The revision is a later commit of the same stream, so the key is covered
/// by it without the two coordinates naming one commit twice.
fn resolved_key(authorization: CommittedEventRef, revision_position: u64) -> ResolvedSignerKey {
    ResolvedSignerKey {
        revision: CurrentRevision {
            commit_id: StreamCommitId::from_digest([0xfe; 32]),
            stream_position: revision_position,
        },
        public_key_base64url: public_key(),
        authorization_ref: authorization,
        governance_generation: 4,
    }
}

fn device_selector() -> SignerKeyQuerySelector {
    SignerKeyQuerySelector::CurrentAdmission {
        sender: CurrentSignerKeyQuerySender::AccountDevice {
            actor: actor(),
            device_id: DeviceId::new(DEVICE).unwrap(),
            verification_method: DidUrl::new(METHOD).unwrap(),
        },
    }
}

fn historical_agent_selector(reference: CommittedEventRef) -> SignerKeyQuerySelector {
    SignerKeyQuerySelector::HistoricalEvent {
        sender: HistoricalSignerKeyQuerySender::Agent {
            actor: actor(),
            verification_method: DidUrl::new(METHOD).unwrap(),
            committed_event_ref: HistoricalTargetRef::from_committed_ref(&reference),
        },
    }
}

fn accepted_at() -> Timestamp {
    "2026-09-20T00:00:00.000Z".parse().unwrap()
}

#[test]
fn historical_service_query_requires_its_closed_key_and_canonical_time() {
    let selector = SignerKeyQuerySelector::HistoricalEvent {
        sender: HistoricalSignerKeyQuerySender::Service {
            actor: ActorId::service(DidCoreId::new("ak:did_core:web:applet.example").unwrap()),
            verification_method: DidUrl::new("did:web:applet.example#producer").unwrap(),
            committed_event_ref: HistoricalTargetRef::from_committed_ref(&committed_ref(5, 5)),
        },
    };
    let key = ServiceHistoricalSigningKey {
        public_key_base64url: public_key(),
        applet_id: arkret_wire::AppletId::new("ak:applet:018f0f51-7b44-7a2e-8c2f-9b1d6e3a4c5d")
            .unwrap(),
        registration_epoch: arkret_wire::Hash::new(format!("sha256:{}", "12".repeat(32))).unwrap(),
        registration_ref: committed_ref(1, 1),
        authorization_ref: committed_ref(2, 2),
        effective_scope: arkret_wire::ScopeRef::Realm {
            realm_id: realm_id(),
        },
    };
    let result = SignerKeyResolution::HistoricalServiceResolved {
        selector: selector.clone(),
        key,
        accepted_at: accepted_at(),
    };
    result.validate(&realm_id()).unwrap();
    let value = serde_json::to_value(&result).unwrap();
    assert_eq!(
        serde_json::from_value::<SignerKeyResolution>(value.clone()).unwrap(),
        result
    );
    for member in ["key", "accepted_at"] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(member);
        assert!(serde_json::from_value::<SignerKeyResolution>(missing).is_err());
        let mut null = value.clone();
        null[member] = json!(null);
        assert!(serde_json::from_value::<SignerKeyResolution>(null).is_err());
    }
    let mut wrong = value;
    wrong["selector"]["sender_kind"] = json!("agent");
    assert!(serde_json::from_value::<SignerKeyResolution>(wrong).is_err());
    let mut current = serde_json::to_value(selector).unwrap();
    current["verification_mode"] = json!("current_admission");
    current
        .as_object_mut()
        .unwrap()
        .remove("committed_event_ref");
    assert!(serde_json::from_value::<SignerKeyQuerySelector>(current).is_err());
}

#[test]
fn a_device_selector_without_its_device_id_is_not_representable() {
    let value = json!({
        "verification_mode": "current_admission",
        "sender_kind": "account_device",
        "actor": actor(),
        "verification_method": METHOD,
    });
    assert!(serde_json::from_value::<SignerKeyQuerySelector>(value).is_err());
}

#[test]
fn an_agent_selector_carrying_a_device_id_is_not_representable() {
    let value = json!({
        "verification_mode": "current_admission",
        "sender_kind": "agent",
        "actor": actor(),
        "device_id": DEVICE,
        "verification_method": METHOD,
    });
    assert!(serde_json::from_value::<SignerKeyQuerySelector>(value).is_err());
}

#[test]
fn a_historical_selector_without_its_commit_coordinate_is_not_representable() {
    let value = json!({
        "verification_mode": "historical_event",
        "sender_kind": "agent",
        "actor": actor(),
        "verification_method": METHOD,
        "event_id": "ak:event:sha256:00",
    });
    assert!(serde_json::from_value::<SignerKeyQuerySelector>(value).is_err());
}

#[test]
fn selector_wire_uses_the_two_registered_axes_and_rejects_the_old_tag() {
    let value = serde_json::to_value(device_selector()).unwrap();
    assert_eq!(value["verification_mode"], "current_admission");
    assert_eq!(value["sender_kind"], "account_device");
    assert!(value.get("selector_kind").is_none());

    let old = json!({
        "selector_kind": "current_account_device",
        "actor": actor(),
        "device_id": DEVICE,
        "verification_method": METHOD,
    });
    assert!(serde_json::from_value::<SignerKeyQuerySelector>(old).is_err());
}

#[test]
fn a_resolved_result_without_a_key_is_not_representable() {
    let value = json!({ "status": "resolved", "selector": device_selector() });
    assert!(serde_json::from_value::<SignerKeyResolution>(value).is_err());

    let value = json!({
        "status": "unavailable",
        "selector": device_selector(),
        "key": resolved_key(committed_ref(4, 0x11), 9),
    });
    assert!(serde_json::from_value::<SignerKeyResolution>(value).is_err());
}

#[test]
fn historical_resolved_result_requires_bundle_id_and_registered_timestamp() {
    let bundle_id = format!("ak:endpoint_bundle:sha256:{}", "ab".repeat(32));
    let selector = historical_agent_selector(committed_ref(12, 0x11));
    let key = resolved_key(committed_ref(7, 0x22), 15);
    let value = json!({
        "selector": selector,
        "status": "resolved",
        "endpoint_bundle_id": bundle_id,
        "key": key,
        "accepted_at": "2026-09-20T00:00:00.000Z",
    });
    let result: SignerKeyResolution = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(result).unwrap(), value);

    let mut legacy = value.clone();
    legacy.as_object_mut().unwrap().remove("endpoint_bundle_id");
    legacy["endpoint_auth_bundle_id"] = json!(bundle_id);
    assert!(serde_json::from_value::<SignerKeyResolution>(legacy).is_err());

    let mut unbound = value.clone();
    unbound
        .as_object_mut()
        .unwrap()
        .remove("endpoint_bundle_id");
    assert!(serde_json::from_value::<SignerKeyResolution>(unbound).is_err());

    let mut missing = value.clone();
    missing.as_object_mut().unwrap().remove("accepted_at");
    assert!(serde_json::from_value::<SignerKeyResolution>(missing).is_err());

    let mut noncanonical = value;
    noncanonical["accepted_at"] = json!("2026-09-20T00:00:00Z");
    assert!(serde_json::from_value::<SignerKeyResolution>(noncanonical).is_err());

    let explicit_null = json!({
        "selector": historical_agent_selector(committed_ref(12, 0x11)),
        "status": "resolved",
        "endpoint_bundle_id": bundle_id,
        "key": resolved_key(committed_ref(7, 0x22), 15),
        "accepted_at": null,
    });
    assert!(serde_json::from_value::<SignerKeyResolution>(explicit_null).is_err());

    let current_with_timestamp = json!({
        "selector": device_selector(),
        "status": "resolved",
        "endpoint_bundle_id": bundle_id,
        "key": resolved_key(committed_ref(7, 0x22), 15),
        "accepted_at": "2026-09-20T00:00:00.000Z",
    });
    assert!(serde_json::from_value::<SignerKeyResolution>(current_with_timestamp).is_err());

    let unavailable_with_null_key = json!({
        "selector": device_selector(),
        "status": "unavailable",
        "key": null,
    });
    assert!(serde_json::from_value::<SignerKeyResolution>(unavailable_with_null_key).is_err());
}

#[test]
fn a_resolved_key_requires_its_verified_governance_generation() {
    let mut value = serde_json::to_value(resolved_key(committed_ref(7, 0x22), 15)).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .remove("governance_generation");
    assert!(serde_json::from_value::<ResolvedSignerKey>(value).is_err());
}

#[test]
fn historical_target_requires_a_json_safe_position_and_no_repeated_stream() {
    let reference = committed_ref(12, 0x11);
    let mut value =
        serde_json::to_value(HistoricalTargetRef::from_committed_ref(&reference)).unwrap();
    value["stream_position"] = serde_json::json!((1u64 << 53) - 1);
    let mut target: HistoricalTargetRef = serde_json::from_value(value.clone()).unwrap();
    target.stream_position += 1;
    assert!(serde_json::to_value(&target).is_err());
    value["stream_position"] = serde_json::json!(1u64 << 53);
    assert!(serde_json::from_value::<HistoricalTargetRef>(value.clone()).is_err());
    value["stream_position"] = serde_json::json!(12);
    value["stream_ref"] = serde_json::json!(reference.stream_ref);
    assert!(serde_json::from_value::<HistoricalTargetRef>(value).is_err());
}

#[test]
fn historical_target_and_authorization_are_independent_complete_coordinates() {
    let target = committed_ref(12, 0x11);
    let authorization = committed_ref(7, 0x22);
    let result = SignerKeyResolution::HistoricalResolved {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId::new(format!(
            "ak:endpoint_bundle:sha256:{}",
            "ac".repeat(32)
        ))
        .unwrap(),
        selector: historical_agent_selector(target),
        key: resolved_key(authorization, 15),
        accepted_at: accepted_at(),
    };
    result
        .validate(&realm_id())
        .expect("a target Event and its independently verified authorization may differ");
}

#[test]
fn target_and_authorization_coordinates_are_validated_separately() {
    let foreign_realm =
        RealmId::new("ak:realm:AQkDA7LFmM6XXBNpdAmM31bTMIpBgRDpMuNP9JKuT-JB").unwrap();
    let mut foreign_target = committed_ref(12, 0x11);
    foreign_target.stream_ref = StreamRef::Realm {
        realm_id: foreign_realm.clone(),
    };
    // The wire target has no stream. Enforce it at projection time.
    let target_error = HistoricalTargetRef::for_stream(
        &foreign_target,
        &StreamRef::Realm {
            realm_id: realm_id(),
        },
    )
    .expect_err("a target coordinate from another Realm must fail closed");
    assert!(target_error.to_string().contains("historical signer Event"));

    let target = committed_ref(12, 0x11);
    let selector = historical_agent_selector(target.clone());
    assert_eq!(
        selector
            .committed_event_ref()
            .unwrap()
            .with_stream(target.stream_ref.clone()),
        target
    );
    // Only the enclosing stream can scope the target. Even an identical
    // redundant stream is invalid, as is a conflicting Realm.
    for stream in [
        target.stream_ref,
        StreamRef::Realm {
            realm_id: foreign_realm.clone(),
        },
    ] {
        let mut wire = serde_json::to_value(&selector).unwrap();
        wire["committed_event_ref"]["stream_ref"] = json!(stream);
        assert!(serde_json::from_value::<SignerKeyQuerySelector>(wire).is_err());
    }

    let mut foreign_authorization = committed_ref(7, 0x22);
    foreign_authorization.stream_ref = StreamRef::Realm {
        realm_id: foreign_realm,
    };
    SignerKeyResolution::HistoricalResolved {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId::new(format!(
            "ak:endpoint_bundle:sha256:{}",
            "ac".repeat(32)
        ))
        .unwrap(),
        selector: historical_agent_selector(committed_ref(12, 0x11)),
        key: resolved_key(foreign_authorization, 15),
        accepted_at: accepted_at(),
    }
    .validate(&realm_id())
    .expect("Agent PCR authorization may be in another Realm than its target Event");
}

/// A Station key names its authorization by bare `event_id`. Lifting it
/// into a query answer needs the commit coordinate of that same Event, and
/// a coordinate that names a different Event is refused rather than
/// silently answering about some other authorization.
#[test]
fn a_station_key_is_lifted_only_onto_its_own_committed_event() {
    let station_key = StationSigningKey {
        actor: actor(),
        verification_method: DidUrl::new(METHOD).unwrap(),
        public_key_base64url: public_key(),
        authorization_ref: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x11; 32]),
    };
    let revision = CurrentRevision {
        commit_id: StreamCommitId::from_digest([0xfe; 32]),
        stream_position: 9,
    };

    ResolvedSignerKey::from_station_key(
        station_key.clone(),
        committed_ref(4, 0x11),
        revision.clone(),
        4,
        &device_selector(),
        &realm_id(),
    )
    .unwrap();

    let error = ResolvedSignerKey::from_station_key(
        station_key,
        committed_ref(4, 0x22),
        revision,
        4,
        &device_selector(),
        &realm_id(),
    )
    .expect_err("a foreign committed reference must fail closed");
    assert!(error.to_string().contains("another Event"), "{error}");
}

#[test]
fn a_key_authorized_past_its_revision_is_rejected() {
    let key = resolved_key(committed_ref(11, 0x11), 9);
    let error = key.validate().expect_err("an uncovered key must fail");
    assert!(error.to_string().contains("revision"), "{error}");
}

#[test]
fn an_outcome_answers_every_exact_selector_once() {
    let request = SignerKeysQueryRequestBody {
        known_endpoint_bundle_ids: Vec::new(),
        request_id: RequestId::new("ak:request:01904100-0000-7000-8000-000000000001").unwrap(),
        stream_ref: StreamRef::Realm {
            realm_id: realm_id(),
        },
        recipient_account_id: Some(account_id()),
        recipient_actor_id: None,
        queries: vec![device_selector()],
    };
    request.validate().unwrap();

    let outcome = SignerKeyQueryResponseBody {
        endpoint_auth_bundles: Vec::new(),
        request_id: request.request_id.clone(),
        stream_ref: StreamRef::Realm {
            realm_id: realm_id(),
        },
        recipient_account_id: Some(account_id()),
        recipient_actor_id: None,
        resolutions: vec![SignerKeyResolution::Unavailable {
            selector: device_selector(),
        }],
    };
    outcome.validate_for_request(&request).unwrap();

    let unasked = SignerKeyQueryResponseBody {
        resolutions: vec![SignerKeyResolution::Unavailable {
            selector: historical_agent_selector(committed_ref(4, 0x11)),
        }],
        ..outcome
    };
    assert!(unasked.validate_for_request(&request).is_err());
}
