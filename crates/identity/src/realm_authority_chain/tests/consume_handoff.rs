//! A fresh verifier receives only frozen public evidence. The issuing
//! Stations, their signing keys and a network client are not needed on replay.
use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};

use arkret_models_crypto::{
    KeyPackageConsumeReceipt, KeyPackageConsumeReceiptProjection, KeyPackagesConsumeResponseBody,
    RecipientMlsDurableReceipt, RecipientMlsDurableSigner,
};
use arkret_signatures::keypackages::{
    sign_keypackage_signing_input, verify_keypackage_signing_input,
};
use arkret_wire::{ActorId, DeviceId, EndpointId, KeyPackageClaimAttestation, RealmActorId};

use super::*;
use crate::keypackage_claim_receipt::{
    verified_keypackage_consume_signing_key, verify_keypackage_claim_attestation,
};

#[derive(serde::Serialize, serde::Deserialize)]
struct Replay {
    route: RealmAuthorityBundle,
    original: AuthenticatedServiceResolution,
    accepting: AuthenticatedServiceResolution,
    claim: KeyPackageClaimAttestation,
    request: RecipientMlsDurableReceipt,
    response: KeyPackagesConsumeResponseBody,
    first_receipt: Vec<u8>,
    resigned_with_later_key: arkret_models_crypto::KeyOperationSignature,
}

// Build the second transition from the accepted G2 stream head. Its old
// authority signature uses the *rotated* G2 key under the same method ID.
fn handoff_to_g3(chain: Chain, g2: &Did) -> RealmAuthorityBundle {
    let (g3, route) = cleanup_delivery::service(0xC3, "g3");
    let mut bundle = chain.bundle;
    let previous = &bundle.authority_transitions[0].handoff;
    let at = issued_at() + SignedDuration::from_secs(4);
    let mut change = event(EventKind::RealmGovernanceStationChange, 53);
    change.scope_ref = chain.item.event.scope_ref.clone();
    change.payload = serde_json::from_value(json!({
        "expected_governance_generation": "1",
        "expected_realm_stream_commit_id": chain.item.commit.commit_id,
        "new_governance_station_id": route.service_id,
    }))
    .unwrap();
    change
        .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let key = signing_key(0xB3);
    let successor = signing_key(0xC3);
    let mut commit = chain.item.commit;
    commit.previous_commit_ref = Some(commit.commit_id.clone());
    commit.stream_position += 1;
    commit.event_ref = change.event_id.clone();
    commit.committed_at = at;
    let commit = seal_commit(commit, g2.as_str(), &key);
    let handoff = seal_handoff_for_stations(
        RealmAuthorityHandoff {
            from_generation: 1,
            to_generation: 2,
            from_service_id: previous.to_service_id.clone(),
            to_service_id: route.service_id.clone(),
            final_stream_heads_digest: hash('c'),
            private_state_digest: hash('d').as_str().to_owned(),
            snapshot_ref: RealmSnapshotId::from_digest([0x45; 32]),
            change_event_ref: change.event_id.clone(),
            change_commit_id: commit.commit_id.clone(),
            ..previous.clone()
        },
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
        &key,
        &successor,
        (g2.as_str(), g3.as_str()),
        at,
    );
    let assertion = &mut bundle.current_assertion;
    assertion.current_generation = 2;
    assertion.current_service_id = route.service_id.clone();
    assertion.last_handoff_ref = Some(handoff.handoff_id.clone());
    assertion.realm_stream_head.stream_position = commit.stream_position;
    assertion.realm_stream_head.commit_id = commit.commit_id.clone();
    assertion.signature = sign_detached_object(
        &canonical::unsigned_value(assertion, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method(g3.as_str()),
        now(),
        &successor,
    )
    .unwrap();
    bundle.current_route_record = route;
    bundle.authority_transitions.push(RealmAuthorityTransition {
        change_event: change,
        change_commit: commit,
        handoff,
    });
    bundle
}

fn freeze() -> Replay {
    let (g1, original) = cleanup_delivery::service(0xA1, "g1");
    let (g2, accepting) = cleanup_delivery::service_with_rotation(
        0xB2,
        "g2",
        Some((issued_at() + SignedDuration::from_secs(3), 0xB3)),
    );
    let chain =
        chain_with_station_sources("collaboration", g1.as_str(), g2.as_str(), accepting.clone());
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    let sample = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "consume_receipt_single_source_coordinates")
        .unwrap();
    let mut receipt: KeyPackageConsumeReceipt =
        serde_json::from_value(sample["signed_receipt"].clone()).unwrap();
    let request = &mut receipt.recipient_durable_receipt;
    let actor = ActorId::realm(
        RealmActorId::new(
            chain.bundle.current_assertion.realm_id.clone(),
            arkret_wire::BotId::new("ak:bot:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB").unwrap(),
        )
        .unwrap(),
    );
    let device = DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").unwrap();
    let device_key = signing_key(43);
    let fragment = multibase(&device_key);
    let signer = DidUrl::new(format!("did:key:{fragment}#{fragment}")).unwrap();
    request.recipient = RecipientMlsDurableSigner::RealmDevice {
        recipient_actor_id: actor.clone(),
        recipient_device_id: device.clone(),
        device_verification_method: signer.clone(),
    };
    request.effective_scope = chain.item.event.scope_ref.clone();
    request.recipient_id = original.service_id.clone();
    request.durable_at = issued_at() + SignedDuration::from_secs(1);
    request.signature = sign_keypackage_signing_input(
        &[43; 32],
        signer.as_str(),
        &request.canonical_signing_bytes().unwrap(),
    )
    .unwrap();
    let mut claim = KeyPackageClaimAttestation {
        issuer_station_id: original.service_id.clone(),
        source_station_id: original.service_id.clone(),
        claim_request_token: request.claim_request_token.clone(),
        request_digest: hash('f'),
        claim_id: request.claim_id.clone(),
        intended_scope: request.effective_scope.clone(),
        mls_group_id: request.effective_scope.canonical_mls_group_id().unwrap(),
        target_membership_commit_id: None,
        requester_actor_id: actor.clone(),
        actor_id: actor,
        endpoint: EndpointId::Device { device_id: device },
        authorization_event_ref: EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [24; 32],
        ),
        keypackage_ref: request.keypackage_ref.clone(),
        leaf_signature_key_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(
            device_key.verifying_key().as_bytes(),
        ))
        .unwrap(),
        claim_authority_ref: Some(chain.bundle.genesis_commit.authority_ref.clone()),
        claimed_at: issued_at(),
        expires_at: expires_at(),
        leaf_allocation_digest: None,
        endpoint_bundle_ref: None,
        signature: request.signature.clone(),
    };
    claim.signature = sign_keypackage_signing_input(
        &[0xA1; 32],
        method(g1.as_str()).as_str(),
        &claim.signing_bytes().unwrap(),
    )
    .unwrap();
    receipt.request_digest =
        Hash::new(arkret_canonical::canonical_sha256(&request).unwrap()).unwrap();
    receipt.consumed_at = issued_at() + SignedDuration::from_secs(2);
    receipt.signature = sign_keypackage_signing_input(
        &[0xB2; 32],
        method(g2.as_str()).as_str(),
        &receipt.canonical_signing_bytes().unwrap(),
    )
    .unwrap();
    let response = KeyPackagesConsumeResponseBody {
        consume_receipt: KeyPackageConsumeReceiptProjection::from_receipt(&receipt),
        consume_signing_key: verified_keypackage_consume_signing_key(
            &receipt,
            &accepting.service_id,
            &accepting,
        )
        .unwrap(),
    };
    Replay {
        route: handoff_to_g3(chain, &g2),
        original,
        accepting,
        claim,
        response,
        first_receipt: canonical::canonical_json_bytes(&receipt).unwrap(),
        resigned_with_later_key: sign_keypackage_signing_input(
            &[0xB3; 32],
            method(g2.as_str()).as_str(),
            &receipt.canonical_signing_bytes().unwrap(),
        )
        .unwrap(),
        request: receipt.recipient_durable_receipt,
    }
}

fn replay(frozen: Replay) {
    let Replay {
        route,
        original,
        accepting,
        claim,
        request,
        response,
        first_receipt,
        resigned_with_later_key,
    } = frozen;
    let mut keys = RealmAuthorityKeyMap::new();
    for transition in &route.authority_transitions {
        let handoff = &transition.handoff;
        for (issuer, signature) in [
            (&handoff.from_service_id, &handoff.old_authority_signature),
            (
                &handoff.to_service_id,
                &handoff.new_authority_acceptance_signature,
            ),
        ] {
            let evidence = [&original, &accepting, &route.current_route_record]
                .into_iter()
                .find(|resolution| &resolution.service_id == issuer)
                .unwrap();
            let document =
                crate::authenticated_service_document_at(evidence, issuer, signature.created_at)
                    .unwrap();
            let kid = &signature.verification_method;
            crate::validate_verification_method_relationship(
                &document,
                kid,
                &document.id,
                crate::DidVerificationRelationship::AssertionMethod,
            )
            .unwrap();
            keys.insert_at(
                kid,
                signature.created_at,
                crate::public_key_material_from_document(&document, kid).unwrap(),
            );
        }
    }
    let authority = verify_realm_authority_bundle(&route, &freshness(), &keys).unwrap();
    let g1 = &original.service_id;
    let g2 = &accepting.service_id;
    let g3 = authority.current_service_id();
    assert_eq!(g3, &route.current_route_record.service_id);
    assert!(authority.authorizes_issuer_at(
        g1,
        claim.claim_authority_ref.as_ref(),
        claim.claimed_at
    ));
    assert_eq!(&request.recipient_id, g1);
    assert_eq!(claim.claim_id, request.claim_id);
    assert_eq!(claim.claim_request_token, request.claim_request_token);
    assert_eq!(claim.keypackage_ref, request.keypackage_ref);
    assert_eq!(claim.intended_scope, request.effective_scope);
    verify_keypackage_claim_attestation(&claim, g1, &original).unwrap();
    assert!(verify_keypackage_claim_attestation(&claim, g1, &accepting).is_err());
    let RecipientMlsDurableSigner::RealmDevice {
        recipient_actor_id,
        recipient_device_id,
        device_verification_method,
    } = &request.recipient
    else {
        panic!("Realm device expected")
    };
    assert_eq!(&claim.actor_id, recipient_actor_id);
    assert_eq!(
        claim.endpoint,
        EndpointId::Device {
            device_id: recipient_device_id.clone()
        }
    );
    let device_key: [u8; 32] =
        arkret_canonical::base64url_decode(claim.leaf_signature_key_base64url.as_str())
            .unwrap()
            .try_into()
            .unwrap();
    verify_keypackage_signing_input(
        &device_key,
        device_verification_method.as_str(),
        &request.canonical_signing_bytes().unwrap(),
        &request.signature,
    )
    .unwrap();
    let receipt = response
        .consume_receipt
        .reconstruct(request.clone())
        .unwrap();
    assert_eq!(
        canonical::canonical_json_bytes(&receipt).unwrap(),
        first_receipt
    );
    assert!(authority.authorizes_successor_at(g1, g2, receipt.consumed_at));
    assert!(!authority.authorizes_issuer_at(g1, None, receipt.consumed_at));
    assert!(!authority.authorizes_issuer_at(g3, None, receipt.consumed_at));
    let key = verified_keypackage_consume_signing_key(&receipt, g2, &accepting).unwrap();
    assert_eq!(
        key.verification_method,
        response.consume_signing_key.verification_method
    );
    assert_eq!(
        key.public_key_base64url,
        response.consume_signing_key.public_key_base64url
    );
    let rotated = keys
        .public_key_at(
            &key.verification_method,
            route.authority_transitions[1].change_commit.committed_at,
        )
        .unwrap();
    assert!(
        verify_keypackage_signing_input(
            &rotated.ed25519_bytes().unwrap(),
            key.verification_method.as_str(),
            &receipt.canonical_signing_bytes().unwrap(),
            &receipt.signature,
        )
        .is_err()
    );
    // The new key really signed the same transcript. It cannot backdate a
    // receipt into the old key's lifetime, even with an identical method ID.
    let mut backdated = receipt.clone();
    backdated.signature = resigned_with_later_key;
    verify_keypackage_signing_input(
        &rotated.ed25519_bytes().unwrap(),
        key.verification_method.as_str(),
        &backdated.canonical_signing_bytes().unwrap(),
        &backdated.signature,
    )
    .unwrap();
    assert!(verified_keypackage_consume_signing_key(&backdated, g2, &accepting).is_err());
    for foreign in [&original, &route.current_route_record] {
        assert!(
            verified_keypackage_consume_signing_key(&receipt, &foreign.service_id, foreign)
                .is_err()
        );
    }
    let mut wrong_request = request;
    wrong_request.mls_epoch += 1;
    assert!(response.consume_receipt.reconstruct(wrong_request).is_err());
    let mut incomplete = route;
    incomplete.authority_transitions.remove(0);
    assert!(verify_realm_authority_bundle(&incomplete, &freshness(), &keys).is_err());
}

#[test]
fn g3_replays_original_g1_claim_and_g2_consume_after_same_method_rotation() {
    const CHILD: &str = "ARKRET_TEST_COLD_CONSUME_REPLAY";
    if std::env::var_os(CHILD).is_some() {
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes).unwrap();
        replay(serde_json::from_slice(&bytes).unwrap());
        return;
    }
    let bytes = canonical::canonical_json_bytes(&freeze()).unwrap();
    let mut process = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", std::thread::current().name().unwrap()])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    process.stdin.take().unwrap().write_all(&bytes).unwrap();
    let result = process.wait_with_output().unwrap();
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(
        result.status.success() && stdout.contains("1 passed"),
        "{stdout}"
    );
}
