use serde_json::json;

use super::*;

const DEVICE_SIGNING_KEY: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuVkhY7g94pVQyG98x";
const DEVICE_AUTHORIZE_EVENT: &str = "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e";
const PRINCIPAL_ID: &str = "ak:did_core:webvh:z6mkfixture";
const STATION_ID: &str = "ak:did_core:webvh:z6mkfixtureps";
const DEVICE_ID: &str = "ak:device:0196419b-0000-7000-8000-000000000001";

fn peer_row(generation: u64) -> serde_json::Value {
    let trust_algorithm = arkret_wire::generated::HPKE_SUITES[2].canonical_id;
    json!({
        "endpoint_auth_bundle_id": format!("ak:endpoint_bundle:sha256:{}", "a".repeat(64)),
            "signer_evidence_id": format!("ak:signer_evidence:sha256:{}", "a".repeat(64)),
        "trust_algorithms": [trust_algorithm],
        "device_projection_attestation": {
            "attestation": {
                "endpoint_auth_bundle_id": format!("ak:endpoint_bundle:sha256:{}", "a".repeat(64)),
                "account_id": {"principal_id": PRINCIPAL_ID, "station_id": STATION_ID},
                "device_id": DEVICE_ID,
                "device_signing_key_did": DEVICE_SIGNING_KEY,
                "hpke_key": "hpke-1",
                "device_authorize_event_id": DEVICE_AUTHORIZE_EVENT,
                "authorized_device_generation": generation,
                "authorization_window": {"not_before": "2026-08-01T00:00:00.000Z", "expires_at": null},
                "device_status": "active",
                "attested_at": "2026-08-15T00:00:00.000Z",
                "expires_at": "2026-08-15T00:10:00.000Z"
            },
            "proof": {
                "verification_method": "did:webvh:z6mkfixtureps:ps.example#signing-1",
                "created_at": "2026-08-15T00:00:00.000Z",
                "jws": "eyJhbGciOiJFZDI1NTE5In0..c2ln"
            }
        }
    })
}

fn self_row(generation: u64) -> serde_json::Value {
    let trust_algorithm = arkret_wire::generated::HPKE_SUITES[2].canonical_id;
    json!({
        "endpoint_auth_bundle_id": format!("ak:endpoint_bundle:sha256:{}", "a".repeat(64)),
            "signer_evidence_id": format!("ak:signer_evidence:sha256:{}", "a".repeat(64)),
        "trust_algorithms": [trust_algorithm],
        "device_projection": {
            "device_signing_key_did": DEVICE_SIGNING_KEY,
            "hpke_key": "hpke-1",
            "device_authorize_event_id": DEVICE_AUTHORIZE_EVENT,
            "authorized_device_generation": generation,
            "device_status": "active",
            "attested_at": "2026-08-15T00:00:00.000Z",
            "expires_at": "2026-08-15T00:10:00.000Z",
            "authorization_window": {"not_before": "2026-08-01T00:00:00.000Z", "expires_at": null}
        }
    })
}

#[test]
fn device_generation_must_be_current_and_fully_anchored() {
    let generation = DeviceGenerationState {
        current_device_generation: 7,
    };
    let record: DeviceKeyView = serde_json::from_value(self_row(7)).unwrap();
    assert!(record.is_usable_in_generation(Some(&generation)));
    assert!(!record.is_usable_in_generation(None));

    let stale: DeviceKeyView = serde_json::from_value(self_row(6)).unwrap();
    assert!(!stale.is_usable_in_generation(Some(&generation)));

    let peer: PeerDeviceKeyView = serde_json::from_value(peer_row(7)).unwrap();
    assert!(peer.is_usable_in_generation(Some(&generation)));
}

#[test]
fn a_device_row_requires_its_own_projection_member() {
    let mut without_attestation = peer_row(7);
    without_attestation
        .as_object_mut()
        .unwrap()
        .remove("device_projection_attestation");
    assert!(serde_json::from_value::<PeerDeviceKeyView>(without_attestation).is_err());

    let mut without_projection = self_row(7);
    without_projection
        .as_object_mut()
        .unwrap()
        .remove("device_projection");
    assert!(serde_json::from_value::<DeviceKeyView>(without_projection).is_err());
}

/// The two surfaces are different types on purpose. A client row can never
/// smuggle in an origin proof, and a peer row can never be read as a client
/// row by dropping one.
#[test]
fn self_and_peer_rows_are_not_interchangeable() {
    assert!(serde_json::from_value::<DeviceKeyView>(peer_row(7)).is_err());
    assert!(serde_json::from_value::<PeerDeviceKeyView>(self_row(7)).is_err());

    let mut smuggled = self_row(7);
    smuggled["device_projection_attestation"] =
        peer_row(7)["device_projection_attestation"].clone();
    assert!(
        serde_json::from_value::<DeviceKeyView>(smuggled).is_err(),
        "the self row is closed: it carries no origin attestation"
    );

    // The projection itself names no (account, device): it is positioned by
    // the enclosing entry and map key, so it cannot be replayed as a
    // free-standing statement about some other device.
    let projection = self_row(7)["device_projection"].clone();
    assert!(projection.get("account_id").is_none());
    assert!(projection.get("device_id").is_none());
}

/// A self row exposes no material from which a caller could assemble an
/// `AccountDeviceSignerEvidence`, which requires a complete signed
/// `DeviceProjectionAttestation`.
#[test]
fn a_self_row_offers_no_signed_evidence_to_reconstruct() {
    let record: DeviceKeyView = serde_json::from_value(self_row(7)).unwrap();
    record.validate_projection().unwrap();
    let value = serde_json::to_value(&record).unwrap();
    assert_eq!(
        value.as_object().unwrap().keys().collect::<Vec<_>>(),
        vec![
            "device_projection",
            "endpoint_auth_bundle_id",
            "signer_evidence_id",
            "trust_algorithms"
        ]
    );
    assert!(value.get("device_projection_attestation").is_none());
    assert!(value["device_projection"].get("proof").is_none());
}

#[test]
fn attestation_binding_rejects_a_swapped_or_edited_row() {
    let principal = AccountId::new(
        arkret_wire::DidCoreId::new(PRINCIPAL_ID).unwrap(),
        arkret_wire::DidCoreId::new(STATION_ID).unwrap(),
    );
    let device = DeviceId::new(DEVICE_ID).unwrap();
    let record: PeerDeviceKeyView = serde_json::from_value(peer_row(7)).unwrap();
    record
        .validate_attestation_binding(&principal, &device)
        .expect("attestation covers this row");

    let other_device = DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
    assert!(
        record
            .validate_attestation_binding(&principal, &other_device)
            .is_err()
    );
    assert!(
        record
            .project_verified_row(&principal, &other_device)
            .is_err()
    );

    let projected = record.project_verified_row(&principal, &device).unwrap();
    assert_eq!(projected.device_projection.authorized_device_generation, 7);

    let mut edited: PeerDeviceKeyView = serde_json::from_value(peer_row(7)).unwrap();
    edited.device_projection_attestation.attestation.device_id = other_device;
    assert!(
        edited
            .validate_attestation_binding(&principal, &device)
            .is_err(),
        "an attestation moved under another row key must be rejected"
    );
}

/// The transcript is context-separated from the resolution attestation, so
/// a signature about an account can never be replayed as a statement about
/// one of its devices.
#[test]
fn attestation_transcript_carries_its_own_context() {
    let record: PeerDeviceKeyView = serde_json::from_value(peer_row(7)).unwrap();
    let bytes = record
        .device_projection_attestation
        .proof_signing_bytes()
        .unwrap();
    let transcript = String::from_utf8(bytes).unwrap();
    assert!(
        transcript.contains(DEVICE_PROJECTION_ATTESTATION_CONTEXT),
        "{transcript}"
    );
    assert!(transcript.contains(DEVICE_ID), "{transcript}");
}

fn account(station: &str) -> AccountId {
    AccountId::new(
        arkret_wire::DidCoreId::new(PRINCIPAL_ID).unwrap(),
        arkret_wire::DidCoreId::new(station).unwrap(),
    )
}

#[test]
fn account_selectors_preserve_same_principal_at_distinct_stations() {
    let a = account("ak:did_core:web:a.example");
    let b = account("ak:did_core:web:b.example");
    let body = json!({"device_keys": [
        {"account_id": a, "device_ids": [DEVICE_ID]},
        {"account_id": b, "device_ids": [DEVICE_ID]}
    ]});
    let parsed: KeysQueryRequestBody = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(parsed.device_keys.len(), 2);
    assert_eq!(serde_json::to_value(parsed).unwrap(), body);
    let mut reversed = body;
    reversed["device_keys"].as_array_mut().unwrap().reverse();
    assert!(serde_json::from_value::<KeysQueryRequestBody>(reversed).is_err());
}

#[test]
fn account_collections_reject_duplicate_identities_with_different_values() {
    let id = account(STATION_ID);
    let query = json!({"device_keys": [
        {"account_id": id, "device_ids": [DEVICE_ID]},
        {"account_id": id, "device_ids": ["ak:device:0196419b-0000-7000-8000-000000000002"]}
    ]});
    assert!(serde_json::from_value::<KeysQueryRequestBody>(query).is_err());
    let duplicate = json!({"device_keys": [], "device_generations": [
        {"account_id": id, "generation_state": {"current_device_generation": 1}},
        {"account_id": id, "generation_state": {"current_device_generation": 2}}
    ]});
    assert!(serde_json::from_value::<KeysQueryResponseBody>(duplicate).is_err());
    for ids in [json!([]), json!([DEVICE_ID, DEVICE_ID])] {
        assert!(
            serde_json::from_value::<KeysQueryRequestBody>(json!({
                "device_keys": [{"account_id": id, "device_ids": ids}]
            }))
            .is_err()
        );
    }
}

#[test]
fn self_outcome_addresses_rows_by_entry_account_only() {
    let own = account(STATION_ID);
    let other = account("ak:did_core:web:other.example");
    let value = json!({"device_keys": [{
        "account_id": own, "device_keys": {DEVICE_ID: self_row(7)}
    }]});
    let outcome: KeysQueryResponseBody = serde_json::from_value(value).unwrap();
    assert!(outcome.devices_for(&own).is_some());
    assert!(outcome.devices_for(&other).is_none());
}

/// The peer surface still binds every signed row to its entry account, so a
/// row moved under another Station's account is rejected on deserialization.
#[test]
fn peer_outcome_rejects_cross_station_attestation_row_swaps() {
    let own = account(STATION_ID);
    let other = account("ak:did_core:web:other.example");
    let mut value = json!({
        "request_id": "ak:request:01970000-0000-7000-8000-000000000061",
        "requester_account_id": own,
        "device_keys": [{"account_id": own, "device_keys": {DEVICE_ID: peer_row(7)}}]
    });
    serde_json::from_value::<PeerKeysQueryResponseBody>(value.clone()).unwrap();
    value["device_keys"][0]["account_id"] = serde_json::to_value(other).unwrap();
    assert!(serde_json::from_value::<PeerKeysQueryResponseBody>(value).is_err());
}

#[test]
fn attestation_transcript_uses_one_complete_account_id() {
    let record: PeerDeviceKeyView = serde_json::from_value(peer_row(7)).unwrap();
    let bytes = record
        .device_projection_attestation
        .proof_signing_bytes()
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        value["account_id"],
        serde_json::to_value(account(STATION_ID)).unwrap()
    );
    assert!(value.get("principal_id").is_none());
    assert!(value.get("station_id").is_none());
}
