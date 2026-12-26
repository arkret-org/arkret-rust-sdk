//! Measure canonical bytes after actual WebVH, root, candidate and issuer verification.
//! These fixed samples are regression evidence, not a new per-bundle wire limit.
use arkret_canonical::{Timestamp, base64url_encode, canonical_json_bytes};
use arkret_identity::WebvhEndpointVerifier;
use arkret_models_identity::{
    CurrentDeviceSigningKey, CurrentSignerKeyQuerySender, MAX_SIGNER_KEY_QUERIES,
    SELF_SIGNER_OUTCOME_MAX_BYTES, SignerKeyQueryResponseBody, SignerKeyQuerySelector,
    SignerKeyResolution, SignerKeysQueryRequestBody,
};
use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
use arkret_signatures::endpoint_auth::{sign_endpoint_input, verify_endpoint_auth_bundle};
use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
use arkret_wire::{
    ActorId, Base64UrlString, DeviceId, DidCoreId, DidUrl, EndpointAuthBundleEntry,
    EndpointAuthPins, EndpointSubject, ErrorCode, GenesisSalt, RequestId, StreamRef, WireError,
};
use ed25519_dalek::SigningKey;
use jiff::SignedDuration;
use serde::Serialize;

fn bytes(value: &impl Serialize) -> usize {
    canonical_json_bytes(value).unwrap().len()
}

fn public_key(seed: u8) -> Base64UrlString {
    Base64UrlString::new(base64url_encode(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .as_bytes(),
    ))
    .unwrap()
}

fn delegate(
    parent: &EndpointAuthBundleEntry,
    issuer_seed: u8,
    seed: u8,
    at: Timestamp,
) -> EndpointAuthBundleEntry {
    let mut bundle = parent.bundle.clone();
    let anchor = &bundle.generation_entries[0].certificate;
    let issuer_device_id = match bundle
        .capability_certificates
        .last()
        .map(|c| &c.endpoint_subject)
    {
        Some(EndpointSubject::HumanDevice { device_id, .. }) => device_id.clone(),
        None => anchor.anchor_device_id.clone(),
        _ => panic!("only human devices may issue"),
    };
    let hpke = arkret_crypto::hpke::x25519_public_key(&[seed + 100; 32]).unwrap();
    let proposal = EndpointCapabilityProposal {
        account_id: bundle.account_id.clone(),
        device_generation: anchor.device_generation,
        delegation_depth: u64::try_from(bundle.capability_certificates.len()).unwrap() + 1,
        issuer_device_id,
        endpoint_subject: EndpointSubject::HumanDevice {
            device_id: DeviceId::new(format!("ak:device:01964137-0000-7000-8000-{seed:012x}"))
                .unwrap(),
            signing_key: public_key(seed),
            hpke_key: Base64UrlString::new(base64url_encode(hpke)).unwrap(),
            algorithms: anchor.anchor_algorithms.clone(),
        },
        candidate_issued_at: at,
        not_before: at,
        expires_at: at + SignedDuration::from_hours((90) * 24),
    };
    let pop = sign_endpoint_input(&proposal.signing_input().unwrap(), &[seed; 32]).unwrap();
    let proof = proposal.clone().with_candidate_pop(pop).unwrap();
    let signature = sign_endpoint_input(
        &proof.issuer_signing_input(&proposal, at).unwrap(),
        &[issuer_seed; 32],
    )
    .unwrap();
    let certificate = proof
        .finish(&proposal, at, &public_key(issuer_seed), signature)
        .unwrap();
    bundle.capability_certificates.push(certificate);
    EndpointAuthBundleEntry {
        endpoint_bundle_ref: bundle.content_ref().unwrap(),
        bundle,
    }
}

fn verified(
    fixture: &HumanPcrOriginalsFixture,
    entry: &EndpointAuthBundleEntry,
    at: Timestamp,
) -> SignerKeyResolution {
    let anchor = &entry.bundle.generation_entries[0].certificate;
    let subject = entry
        .bundle
        .capability_certificates
        .last()
        .map(|c| c.endpoint_subject.clone())
        .unwrap_or_else(|| EndpointSubject::HumanDevice {
            device_id: anchor.anchor_device_id.clone(),
            signing_key: anchor.anchor_signing_key.clone(),
            hpke_key: anchor.anchor_hpke_key.clone(),
            algorithms: anchor.anchor_algorithms.clone(),
        });
    let pins = EndpointAuthPins::default();
    let verifier = WebvhEndpointVerifier::new(entry, &fixture.account, at, &pins).unwrap();
    verify_endpoint_auth_bundle(entry, &fixture.account, &subject, at, &verifier).unwrap();
    let EndpointSubject::HumanDevice {
        device_id,
        signing_key,
        ..
    } = subject
    else {
        panic!("expected a human device")
    };
    let verification_method =
        DidUrl::new(format!("{}#{device_id}", fixture.resolution.did)).unwrap();
    SignerKeyResolution::CurrentDeviceResolved {
        endpoint_bundle_ref: entry.endpoint_bundle_ref.clone(),
        selector: SignerKeyQuerySelector::CurrentAdmission {
            sender: CurrentSignerKeyQuerySender::AccountDevice {
                actor: ActorId::account(fixture.account.clone()),
                device_id,
                verification_method,
            },
        },
        key: CurrentDeviceSigningKey {
            public_key_base64url: signing_key,
        },
    }
}

fn originals(at: Timestamp) -> HumanPcrOriginalsFixture {
    HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
        station_id: &DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        endpoint: &"https://station.example/".parse().unwrap(),
        root_seed: [66; 32],
        next_root_seed: [67; 32],
        device_seed: [95; 32],
        device_hpke_private_key: [68; 32],
        device_id: DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000d").unwrap(),
        genesis_salt: GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        created_at: at,
    })
    .unwrap()
}

fn messages(
    fixture: &HumanPcrOriginalsFixture,
) -> (SignerKeysQueryRequestBody, SignerKeyQueryResponseBody) {
    let response = SignerKeyQueryResponseBody {
        endpoint_auth_bundles: vec![],
        request_id: RequestId::new("ak:request:d8764019-0000-7000-8000-000000000000").unwrap(),
        stream_ref: StreamRef::Realm {
            realm_id: arkret_test_kit::subjects::realm_id(),
        },
        recipient_account_id: Some(fixture.account.clone()),
        recipient_actor_id: None,
        resolutions: vec![],
    };
    let request = SignerKeysQueryRequestBody {
        request_id: response.request_id.clone(),
        stream_ref: response.stream_ref.clone(),
        recipient_account_id: response.recipient_account_id.clone(),
        recipient_actor_id: None,
        queries: vec![],
        known_endpoint_bundle_refs: vec![],
    };
    (request, response)
}

#[test]
fn verified_webvh_path_sizes_and_cache_savings() {
    let at = "2026-09-10T00:00:00Z".parse().unwrap();
    let fixture = originals(at);
    let (mut request, mut response) = messages(&fixture);
    let anchor = &fixture.endpoint_auth_bundle;
    let first = delegate(anchor, 95, 96, at);
    let second = delegate(&first, 96, 97, at);
    for (entry, expected) in [(anchor, 3350), (&first, 4240), (&second, 5131)] {
        assert_eq!(bytes(&entry.bundle), expected);
        let row = verified(&fixture, entry, at);
        request.queries = vec![row.selector().clone()];
        response.resolutions = vec![row];
        response.endpoint_auth_bundles = vec![entry.clone()];
        response.validate_for_request(&request).unwrap();
        println!(
            "depth={} bundle={} entry={} dictionary={} response={} id={}",
            entry.bundle.capability_certificates.len(),
            bytes(&entry.bundle),
            bytes(entry),
            bytes(&response.endpoint_auth_bundles),
            bytes(&response),
            entry.endpoint_bundle_ref
        );
        response.endpoint_auth_bundles.clear();
        assert!(response.validate_for_request(&request).is_err());
        request
            .known_endpoint_bundle_refs
            .push(entry.endpoint_bundle_ref.clone());
        response.validate_for_request(&request).unwrap();
        println!("cached_response={}", bytes(&response));
        assert_eq!(bytes(&response), 398);
        request.known_endpoint_bundle_refs.clear();
    }
}

fn two_hop_batch(rotations: u8) -> (SignerKeysQueryRequestBody, SignerKeyQueryResponseBody) {
    let mut at = "2026-09-10T00:00:00Z".parse().unwrap();
    let mut fixture = originals(at);
    // Each signed DID rotation extends the complete control proof without
    // changing the root that signed the original generation at registration.
    for i in 0..rotations {
        at += SignedDuration::from_secs(1);
        let next = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            SigningKey::from_bytes(&[68 + i; 32])
                .verifying_key()
                .as_bytes(),
        );
        let previous = &fixture.log.entries;
        let rotation = arkret_signatures::webvh::prepare_principal_rotation(
            &arkret_signatures::webvh::PrincipalRotationInput {
                did: fixture.resolution.did.as_str(),
                local_id: "holder-pcr",
                previous_entries: previous,
                version_created_at: at,
                current_root_seed: &[67 + i; 32],
                next_root_public_key_multibase: &next,
                state: &previous.last().unwrap()["state"],
            },
        )
        .unwrap();
        let document = serde_json::from_value(rotation.log_entry["state"].clone()).unwrap();
        fixture.log.entries.push(rotation.log_entry);
        let entry = &mut fixture.endpoint_auth_bundle;
        entry.bundle.did_webvh_control_proof =
            arkret_identity::build_webvh_method_history_evidence(
                &document,
                fixture.log.entries.clone(),
                vec![],
            )
            .unwrap();
        entry.endpoint_bundle_ref = entry.bundle.content_ref().unwrap();
    }
    let first = delegate(&fixture.endpoint_auth_bundle, 95, 96, at);
    let (mut request, mut response) = messages(&fixture);
    for seed in (14..=65).chain(80..=91) {
        let entry = delegate(&first, 96, seed, at);
        let row = verified(&fixture, &entry, at);
        request.queries.push(row.selector().clone());
        response.resolutions.push(row);
        response.endpoint_auth_bundles.push(entry);
    }
    assert_eq!(request.queries.len(), MAX_SIGNER_KEY_QUERIES);
    (request, response)
}

fn measure(
    request: &SignerKeysQueryRequestBody,
    response: &mut SignerKeyQueryResponseBody,
) -> usize {
    response
        .endpoint_auth_bundles
        .sort_by(|a, b| a.endpoint_bundle_ref.cmp(&b.endpoint_bundle_ref));
    let size = bytes(response);
    println!(
        "selectors={} request={} dictionary={} response={} limit={}",
        request.queries.len(),
        bytes(request),
        bytes(&response.endpoint_auth_bundles),
        size,
        SELF_SIGNER_OUTCOME_MAX_BYTES
    );
    request.validate().unwrap();
    size
}

#[test]
fn full_batch_at_inception_is_within_budget() {
    let (request, mut response) = two_hop_batch(0);
    assert_eq!(measure(&request, &mut response), 349_131);
    response.validate_for_request(&request).unwrap();
}

#[test]
fn rotated_history_response_limit_is_enforced_without_truncation() {
    assert_eq!(SELF_SIGNER_OUTCOME_MAX_BYTES, 1024 * 1024);
    assert_eq!(
        arkret_models_identity::SELF_SIGNER_RESULT_MAX_BYTES,
        16 * 1024
    );
    assert_eq!(
        arkret_models_identity::SELF_SIGNER_REQUEST_MAX_BYTES,
        64 * 1024
    );
    let (request, mut response) = two_hop_batch(3);
    assert_eq!(measure(&request, &mut response), 551_051);
    response.validate_for_request(&request).unwrap();

    let (mut request, mut response) = two_hop_batch(11);
    let mut rejected = 0;
    while measure(&request, &mut response) > SELF_SIGNER_OUTCOME_MAX_BYTES {
        assert!(matches!(
            response.validate_for_request(&request),
            Err(WireError::ProtocolCode {
                code: ErrorCode::PayloadTooLarge,
                ..
            })
        ));
        rejected += 1;
        let row = response.resolutions.pop().unwrap();
        request.queries.pop().unwrap();
        response
            .endpoint_auth_bundles
            .retain(|entry| Some(&entry.endpoint_bundle_ref) != row.endpoint_bundle_ref());
    }
    assert!(rejected > 0);
    response.validate_for_request(&request).unwrap();
}

#[test]
fn frozen_signer_slots_reject_swapped_device_originals_and_preserve_unavailable() {
    use arkret_models_identity::SignerKeyQueryResponseWire;
    let at = "2026-09-10T00:00:00Z".parse().unwrap();
    let fixture = originals(at);
    let (mut request, mut response) = messages(&fixture);
    for seed in 20..24 {
        let entry = delegate(&fixture.endpoint_auth_bundle, 95, seed, at);
        let row = verified(&fixture, &entry, at);
        request.queries.push(row.selector().clone());
        if seed == 20 || seed == 23 {
            response.resolutions.push(row);
            response.endpoint_auth_bundles.push(entry);
        } else {
            response.resolutions.push(SignerKeyResolution::Unavailable {
                selector: row.selector().clone(),
            });
        }
    }
    response
        .endpoint_auth_bundles
        .sort_by(|a, b| a.endpoint_bundle_ref.cmp(&b.endpoint_bundle_ref));
    let wire: SignerKeyQueryResponseWire =
        serde_json::from_value(serde_json::to_value(&response).unwrap()).unwrap();
    assert_eq!(wire.clone().bind(&request).unwrap(), response);
    let mut swapped = wire.clone();
    swapped.resolutions.swap(0, 3);
    assert!(swapped.bind(&request).is_err());
    let mut less = wire.clone();
    less.resolutions.remove(1);
    assert!(less.bind(&request).is_err());
    let mut more = wire.clone();
    more.resolutions.push(wire.resolutions[1].clone());
    assert!(more.bind(&request).is_err());
    let mut wrong = wire.clone();
    wrong.request_id = RequestId::new("ak:request:d8764019-0000-7000-8000-000000000001").unwrap();
    assert!(wrong.bind(&request).is_err());
    let mut missing = wire.clone();
    missing.endpoint_auth_bundles.clear();
    assert!(missing.bind(&request).is_err());
    let mut wrong = wire;
    wrong.stream_ref = StreamRef::Realm {
        realm_id: arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [88; 32],
        )),
    };
    assert!(wrong.bind(&request).is_err());
}

#[test]
fn genesis_event_has_no_public_blob_dependencies() {
    let fixture = originals("2026-10-14T00:00:00.000Z".parse().unwrap());
    assert!(
        arkret_event_draft::pcr_public_blob_dependencies(&fixture.unit.events[0])
            .unwrap()
            .is_empty()
    );
}
