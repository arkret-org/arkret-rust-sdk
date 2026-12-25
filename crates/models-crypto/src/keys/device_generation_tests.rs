use serde_json::json;

use super::*;

const DEVICE_SIGNING_KEY: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuVkhY7g94pVQyG98x";
const DEVICE_AUTHORIZE_EVENT: &str = "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e";
const PRINCIPAL_ID: &str = "ak:did_core:webvh:z6mkfixture";
const STATION_ID: &str = "ak:did_core:webvh:z6mkfixtureps";
const DEVICE_ID: &str = "ak:device:0196419b-0000-7000-8000-000000000001";

pub(crate) fn bundle_entry(
    account_id: &AccountId,
    device_id: &DeviceId,
    generation: u64,
) -> arkret_wire::EndpointAuthBundleEntry {
    let trust_algorithm = arkret_wire::generated::HPKE_SUITES[2].canonical_id;
    let issued_at: Timestamp = "2026-08-01T00:00:00.000Z".parse().unwrap();
    let zero_digest = arkret_wire::Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap();
    let sig = arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap();
    let key32 =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([7u8; 32])).unwrap();
    let hpke32 =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([11u8; 32])).unwrap();
    let initial_recovery_policy = arkret_wire::EndpointRecoveryPolicyCore {
        policy_revision: 1,
        policy_digest: zero_digest,
        custody_mode: arkret_wire::EndpointCustodyMode::SelfCustodial,
        methods: vec![],
        cooldown_ms: 0,
        not_before: issued_at,
        expires_at: None,
    };
    let policy_digest = arkret_wire::Hash::new(arkret_canonical::sha256_digest(
        &arkret_canonical::canonical_json_bytes(&initial_recovery_policy).unwrap(),
    ))
    .unwrap();
    let mut generation_entries = Vec::with_capacity(generation as usize);
    let mut prev_cert_digest = None;
    let mut prev_policy_digest = None;
    for g in 1..=generation {
        let certificate = arkret_wire::AccountGenerationCert {
            account_id: account_id.clone(),
            device_generation: g,
            anchor_device_id: device_id.clone(),
            anchor_signing_key: key32.clone(),
            anchor_hpke_key: hpke32.clone(),
            anchor_algorithms: vec![trust_algorithm.to_owned()],
            initial_recovery_policy: initial_recovery_policy.clone(),
            previous_generation_cert_digest: prev_cert_digest,
            previous_policy_digest: prev_policy_digest,
            issued_at,
            anchor_device_pop_signature: sig.clone(),
            authority_proof: arkret_wire::EndpointAuthorityProof {
                method: arkret_wire::EndpointAuthorityMethod::DidRoot,
                signer_kids: vec![
                    arkret_wire::DidUrl::new("did:webvh:z6mkfixture:alice.example#root-1").unwrap(),
                ],
                device_witnesses: vec![],
                recovery_service_audience: None,
                signatures: vec![sig.clone()],
            },
        };
        prev_cert_digest = Some(
            arkret_wire::Hash::new(arkret_canonical::sha256_digest(
                &arkret_canonical::canonical_json_bytes(&certificate).unwrap(),
            ))
            .unwrap(),
        );
        prev_policy_digest = Some(policy_digest.clone());
        generation_entries.push(arkret_wire::EndpointGenerationEntry {
            certificate,
            policy_updates: vec![],
        });
    }
    let bundle = arkret_wire::EndpointAuthBundle {
        account_id: account_id.clone(),
        did_webvh_control_proof: arkret_wire::ResolutionMethodHistoryEvidence::WebvhLog {
            boundary: arkret_wire::ResolutionMethodEvidenceBoundary {
                from_method_history_head: "fixture-head".into(),
                to_method_history_head: "fixture-head".into(),
                from_version_id: "1-fixture".into(),
                to_version_id: "1-fixture".into(),
            },
            evidence: arkret_wire::DidBindingEvidenceReceipt {
                kind: arkret_wire::DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "webvh".into(),
                document_digest: policy_digest,
                method_proofs: vec![arkret_wire::DidBindingMethodProof {
                    kind: arkret_wire::DidBindingMethodProofKind::WebvhLog,
                    history_head: "fixture-head".into(),
                    witnesses: vec![],
                    witness_proofs_digest: arkret_wire::Hash::new(format!(
                        "sha256:{}",
                        "0".repeat(64)
                    ))
                    .unwrap(),
                }],
            },
            log_entries: vec![
                serde_json::from_value(json!({
                    "versionId": "1-fixture",
                    "versionTime": "2026-08-01T00:00:00.000Z",
                    "parameters": {"method": "did:webvh:1.0"},
                    "state": {"id": "did:webvh:z6mkfixture:alice.example"},
                    "proof": [{"type": "DataIntegrityProof"}]
                }))
                .unwrap(),
            ],
            witness_records: vec![],
        },
        generation_entries,
        capability_certificates: vec![],
        service_resolutions: vec![],
    };
    arkret_wire::EndpointAuthBundleEntry {
        endpoint_bundle_ref: bundle.content_ref().unwrap(),
        bundle,
    }
}

fn default_bundle_entry(generation: u64) -> arkret_wire::EndpointAuthBundleEntry {
    bundle_entry(
        &account(STATION_ID),
        &DeviceId::new(DEVICE_ID).unwrap(),
        generation,
    )
}

fn peer_row_for_entry(entry: &arkret_wire::EndpointAuthBundleEntry) -> serde_json::Value {
    let trust_algorithm = arkret_wire::generated::HPKE_SUITES[2].canonical_id;
    json!({
        "signer_evidence_ref": arkret_wire::SignerEvidenceRef::from_digest([0xaa; 32]),
        "trust_algorithms": [trust_algorithm],
        "endpoint_liveness_attestation": {
            "endpoint_bundle_ref": entry.endpoint_bundle_ref,
            "device_authorize_event_id": DEVICE_AUTHORIZE_EVENT,
            "attested_at": "2026-08-15T00:00:00.000Z",
            "expires_at": "2026-08-15T00:00:30.000Z",
            "verification_method": "did:webvh:z6mkfixtureps:ps.example#signing-1",
            "signature": "A".repeat(86)
        }
    })
}

fn peer_row(generation: u64) -> serde_json::Value {
    peer_row_for_entry(&default_bundle_entry(generation))
}

fn self_row(generation: u64) -> serde_json::Value {
    let trust_algorithm = arkret_wire::generated::HPKE_SUITES[2].canonical_id;
    json!({
        "endpoint_bundle_ref": arkret_wire::EndpointBundleRef::from_digest([0xaa; 32]),
        "signer_evidence_ref": arkret_wire::SignerEvidenceRef::from_digest([0xaa; 32]),
        "trust_algorithms": [trust_algorithm],
        "device_projection": {
            "device_signing_key_did": DEVICE_SIGNING_KEY,
            "hpke_key": "hpke-1",
            "device_authorize_event_id": DEVICE_AUTHORIZE_EVENT,
            "authorized_device_generation": generation,
            "attested_at": "2026-08-15T00:00:00.000Z",
            "expires_at": "2026-08-15T00:00:30.000Z",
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

    let entry = default_bundle_entry(7);
    let peer: PeerDeviceKeyView = serde_json::from_value(peer_row_for_entry(&entry)).unwrap();
    assert!(peer.is_usable_in_generation(&entry, Some(&generation)));
}

#[test]
fn a_device_row_requires_its_own_projection_member() {
    let mut without_attestation = peer_row(7);
    without_attestation
        .as_object_mut()
        .unwrap()
        .remove("endpoint_liveness_attestation");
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
    smuggled["endpoint_liveness_attestation"] =
        peer_row(7)["endpoint_liveness_attestation"].clone();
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
/// `EndpointLivenessAttestation`.
#[test]
fn a_self_row_offers_no_signed_evidence_to_reconstruct() {
    let record: DeviceKeyView = serde_json::from_value(self_row(7)).unwrap();
    record.validate_projection().unwrap();
    let value = serde_json::to_value(&record).unwrap();
    assert_eq!(
        value.as_object().unwrap().keys().collect::<Vec<_>>(),
        vec![
            "device_projection",
            "endpoint_bundle_ref",
            "signer_evidence_ref",
            "trust_algorithms"
        ]
    );
    assert!(value.get("endpoint_liveness_attestation").is_none());
    assert!(value["device_projection"].get("signature").is_none());
}

#[test]
fn attestation_binding_rejects_a_swapped_or_edited_row() {
    let principal = AccountId::new(
        arkret_wire::DidCoreId::new(PRINCIPAL_ID).unwrap(),
        arkret_wire::DidCoreId::new(STATION_ID).unwrap(),
    );
    let device = DeviceId::new(DEVICE_ID).unwrap();
    let entry = bundle_entry(&principal, &device, 7);
    let record: PeerDeviceKeyView = serde_json::from_value(peer_row_for_entry(&entry)).unwrap();
    record
        .validate_bundle_binding(&entry, &principal, &device)
        .expect("attestation and bundle cover this row");

    let other_device = DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
    assert!(
        record
            .validate_bundle_binding(&entry, &principal, &other_device)
            .is_err()
    );
    assert!(
        record
            .project_verified_row(&entry, &principal, &other_device)
            .is_err()
    );

    let projected = record
        .project_verified_row(&entry, &principal, &device)
        .unwrap();
    assert_eq!(projected.device_projection.authorized_device_generation, 7);
    assert!(
        projected
            .device_projection
            .hpke_key
            .as_str()
            .starts_with("z6LS")
    );

    let other_entry = bundle_entry(&principal, &other_device, 7);
    let mut duplicate = peer_row_for_entry(&entry);
    duplicate["endpoint_bundle_ref"] = serde_json::json!(entry.endpoint_bundle_ref);
    assert!(serde_json::from_value::<PeerDeviceKeyView>(duplicate).is_err());
    let mut edited: PeerDeviceKeyView = serde_json::from_value(peer_row_for_entry(&entry)).unwrap();
    edited.endpoint_liveness_attestation.endpoint_bundle_ref =
        other_entry.endpoint_bundle_ref.clone();
    assert!(
        edited
            .validate_bundle_binding(&entry, &principal, &device)
            .is_err(),
        "an attestation whose bundle ref differs from the supplied bundle must be rejected"
    );
}

/// The transcript is context-separated by `ak.endpoint_liveness_attestation.v1\n`
/// and binds `endpoint_bundle_ref` without disclosing PCR stream coordinates.
#[test]
fn attestation_transcript_carries_its_own_context() {
    let entry = default_bundle_entry(7);
    let record: PeerDeviceKeyView = serde_json::from_value(peer_row_for_entry(&entry)).unwrap();
    let bytes = record
        .endpoint_liveness_attestation
        .signing_bytes()
        .unwrap();
    assert!(bytes.starts_with(ENDPOINT_LIVENESS_ATTESTATION_DOMAIN));
    let payload_json = &bytes[ENDPOINT_LIVENESS_ATTESTATION_DOMAIN.len()..];
    let transcript = std::str::from_utf8(payload_json).unwrap();
    assert!(
        transcript.contains(entry.endpoint_bundle_ref.as_str()),
        "{transcript}"
    );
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
    let body = json!({"device_key_selectors": [
        {"account_id": a, "device_ids": [DEVICE_ID]},
        {"account_id": b, "device_ids": [DEVICE_ID]}
    ]});
    let parsed: KeysQueryRequestBody = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(parsed.device_key_selectors.len(), 2);
    assert_eq!(serde_json::to_value(parsed).unwrap(), body);
    for alias in ["device_keys", "device_key_selector"] {
        let mut obsolete = body.clone();
        obsolete[alias] = body["device_key_selectors"].clone();
        assert!(serde_json::from_value::<KeysQueryRequestBody>(obsolete.clone()).is_err());
        obsolete
            .as_object_mut()
            .unwrap()
            .remove("device_key_selectors");
        assert!(serde_json::from_value::<KeysQueryRequestBody>(obsolete).is_err());
    }
    let mut reversed = body;
    reversed["device_key_selectors"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert!(serde_json::from_value::<KeysQueryRequestBody>(reversed).is_err());
}

#[test]
fn account_collections_reject_duplicate_identities_with_different_values() {
    let id = account(STATION_ID);
    let query = json!({"device_key_selectors": [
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
                "device_key_selectors": [{"account_id": id, "device_ids": ids}]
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

/// The peer surface still binds every signed row to its entry account's Station,
/// so a row moved under another Station's account is rejected on deserialization.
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
fn attestation_transcript_omits_pcr_coordinates_and_redundant_keys() {
    let entry = default_bundle_entry(7);
    let record: PeerDeviceKeyView = serde_json::from_value(peer_row_for_entry(&entry)).unwrap();
    let bytes = record
        .endpoint_liveness_attestation
        .signing_bytes()
        .unwrap();
    let value: serde_json::Value =
        serde_json::from_slice(&bytes[ENDPOINT_LIVENESS_ATTESTATION_DOMAIN.len()..]).unwrap();
    assert_eq!(
        value["endpoint_bundle_ref"],
        serde_json::to_value(&entry.endpoint_bundle_ref).unwrap()
    );
    assert!(value.get("account_id").is_none());
    assert!(value.get("device_id").is_none());
    assert!(value.get("event_authorization").is_none());
    assert!(value.get("signature").is_none());
}
