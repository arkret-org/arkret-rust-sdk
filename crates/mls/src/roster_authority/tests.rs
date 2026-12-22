use arkret_identity::{DidKeyResolver, DidResolver};
use arkret_models_crypto::KeyOperationSignature;
use arkret_models_identity::{
    AuthenticatedServiceResolution, DidBindingEvidenceKind, DidBindingEvidenceReceipt,
    ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence,
};
use arkret_wire::{
    ActorId, Base64UrlString, BlobRef, Did, EndpointId, EventId, Hash, KeypackageClaimId,
    MlsGroupId, MlsWelcomeDeliveryId, NonEmptyString, RealmId, ScopeRef, project_did_to_core_id,
};

use super::*;

#[test]
fn terminal_claim_signature_binds_original_result_and_actual_station_history() {
    use arkret_models_crypto::{KeyPackageClaimTerminalReceipt, KeyPackageClaimTerminalState};
    let (_, pages, resolution) = signed_two_page_roster();
    let MlsRosterRecord::Add {
        claim_attestation: attestation,
        ..
    } = &pages[1].records[0]
    else {
        panic!("Add fixture")
    };
    let mut receipt = KeyPackageClaimTerminalReceipt {
        domain: NonEmptyString::new(
            arkret_wire::DomainSeparationId::KEYPACKAGE_CLAIM_TERMINAL_RECEIPT_V1,
        )
        .unwrap(),
        claim_request_token: attestation.claim_request_token.clone(),
        request_digest: attestation.request_digest.clone(),
        terminal_state: KeyPackageClaimTerminalState::NeverClaimed,
        keypackage_refs: None,
        source_id: attestation.source_station_id.clone(),
        destination_id: resolution.service_id.clone(),
        terminal_at: attestation.claimed_at,
        signature: attestation.signature.clone(),
    };
    receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[41; 32],
        attestation.signature.kid.as_str(),
        &receipt.canonical_signing_bytes().unwrap(),
    )
    .unwrap();
    arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_terminal_receipt_signature(
        &receipt,
        &resolution.service_id,
        &resolution,
    )
    .unwrap();
    let mut changed = receipt.clone();
    changed.source_id = DidCoreId::new("ak:did_core:web:changed.example").unwrap();
    assert!(
        arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_terminal_receipt_signature(
            &changed,
            &resolution.service_id,
            &resolution
        )
        .is_err()
    );
    let other = DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert!(
        arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_terminal_receipt_signature(&receipt, &other, &resolution)
            .is_err()
    );
    let mut untrusted = resolution.clone();
    untrusted.service_kind = "applet".into();
    assert!(
        arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_terminal_receipt_signature(
            &receipt,
            &resolution.service_id,
            &untrusted
        )
        .is_err()
    );
    untrusted = resolution.clone();
    let mut projection = serde_json::to_value(&untrusted.normalized_did_document).unwrap();
    projection["assertion_methods"] = serde_json::json!([]);
    untrusted.normalized_did_document = serde_json::from_value(projection).unwrap();
    assert!(
        arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_terminal_receipt_signature(
            &receipt,
            &resolution.service_id,
            &untrusted
        )
        .is_err()
    );
}

#[test]
fn realm_consume_uses_accepting_governor_without_rewriting_original_claim_issuer() {
    use arkret_models_crypto::{
        KeyPackageConsumeReceipt, RecipientMlsDurableReceipt, RecipientMlsDurableSigner,
    };
    use arkret_wire::{DeviceId, DidUrl, DomainSeparationId, RealmActorId};
    let (_, pages, resolution) = signed_two_page_roster();
    let MlsRosterRecord::Add {
        claim_attestation: attestation,
        ..
    } = &pages[1].records[0]
    else {
        panic!("Add fixture")
    };
    let old = DidCoreId::new("ak:did_core:web:original-claim.example").unwrap();
    let device_key = ed25519_dalek::SigningKey::from_bytes(&[43; 32]);
    let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        device_key.verifying_key().as_bytes(),
    );
    let device_did = Did::new(format!("did:key:{multibase}")).unwrap();
    let method = DidUrl::new(format!("{device_did}#{multibase}")).unwrap();
    let actor = ActorId::realm(
        RealmActorId::new(
            attestation
                .intended_scope
                .require_realm_id()
                .unwrap()
                .clone(),
            DidCoreId::new("ak:did_core:webvh:zRealmActorFixture").unwrap(),
        )
        .unwrap(),
    );
    let signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[43; 32],
        method.as_str(),
        b"placeholder",
    )
    .unwrap();
    let mut durable = RecipientMlsDurableReceipt {
        claim_id: attestation.claim_id.clone(),
        domain: NonEmptyString::new(DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1).unwrap(),
        claim_request_token: attestation.claim_request_token.clone(),
        keypackage_ref: NonEmptyString::new(arkret_canonical::sha256_digest(b"package")).unwrap(),
        recipient: RecipientMlsDurableSigner::RealmDevice {
            recipient_actor_id: actor.clone(),
            recipient_device_id: DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001")
                .unwrap(),
            device_verification_method: method.clone(),
        },
        recipient_id: old.clone(),
        effective_scope: attestation.intended_scope.clone(),
        mls_epoch: 1,
        welcome_ref: MlsWelcomeDeliveryId::new(
            "ak:mls_welcome_delivery:01904100-0000-7000-8000-000000000074",
        )
        .unwrap(),
        welcome_digest: Hash::new(arkret_canonical::sha256_digest(b"welcome")).unwrap(),
        durable_at: attestation.claimed_at,
        signature,
    };
    durable.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[43; 32],
        method.as_str(),
        &durable.canonical_signing_bytes().unwrap(),
    )
    .unwrap();
    let mut receipt = KeyPackageConsumeReceipt {
        domain: NonEmptyString::new(DomainSeparationId::KEYPACKAGE_CONSUME_RECEIPT_V1).unwrap(),
        request_digest: Hash::new(arkret_canonical::canonical_sha256(&durable).unwrap()).unwrap(),
        recipient_durable_receipt: durable,
        consumed_at: attestation.claimed_at,
        signature: attestation.signature.clone(),
    };
    receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[41; 32],
        attestation.signature.kid.as_str(),
        &receipt.canonical_signing_bytes().unwrap(),
    )
    .unwrap();
    arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_consume_receipt_signature(
        &receipt,
        &resolution.service_id,
        &resolution,
    )
    .unwrap();
    assert!(
        arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_consume_receipt_signature(&receipt, &old, &resolution)
            .is_err()
    );
    let mut changed = receipt.clone();
    changed.recipient_durable_receipt.recipient_id = resolution.service_id.clone();
    assert!(
        arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_consume_receipt_signature(
            &changed,
            &resolution.service_id,
            &resolution
        )
        .is_err()
    );
    receipt.recipient_durable_receipt.recipient = RecipientMlsDurableSigner::Device {
        recipient_account_id: arkret_wire::AccountId::new(
            actor.signing_principal_id().unwrap().clone(),
            old,
        ),
        recipient_device_id: DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001")
            .unwrap(),
        device_verification_method: method,
    };
    receipt.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[41; 32],
        attestation.signature.kid.as_str(),
        &receipt.canonical_signing_bytes().unwrap(),
    )
    .unwrap();
    assert!(
        arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_consume_receipt_signature(
            &receipt,
            &resolution.service_id,
            &resolution
        )
        .is_err()
    );
}

#[test]
fn roster_station_signatures_require_historical_assertion_method() {
    let seed = [41_u8; 32];
    let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(signer.verifying_key().as_bytes());
    let did = Did::new(format!("did:key:{multibase}")).unwrap();
    let station = project_did_to_core_id(&did).unwrap();
    let document = DidKeyResolver::new().resolve_did(&did).unwrap().document;
    let head = arkret_canonical::sha256_digest(did.as_str().as_bytes());
    let version = format!(
        "synthetic-did-sha256:{}",
        head.trim_start_matches("sha256:")
    );
    let resolution = AuthenticatedServiceResolution {
        service_id: station.clone(),
        service_kind: "station".to_owned(),
        method_history_evidence: ResolutionMethodHistoryEvidence::DidKeyExpansion {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: head.clone(),
                to_method_history_head: head,
                from_version_id: version.clone(),
                to_version_id: version,
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "key".to_owned(),
                document_digest: arkret_models_identity::normalized_did_document_digest(&document)
                    .unwrap(),
                method_proofs: vec![],
            },
        },
        normalized_did_document: (&document).try_into().unwrap(),
    };
    let method = format!("{}#{multibase}", did.as_str());
    let bytes = b"ak.mls_roster_authority_manifest.v1\n{\"fixture\":true}";
    let signature =
        arkret_signatures::keypackages::sign_keypackage_signing_input(&seed, &method, bytes)
            .unwrap();
    let at = "2026-09-29T00:00:00Z".parse().unwrap();
    assert!(verify_station_signature(&station, at, &signature, bytes, &resolution).is_ok());
    assert!(verify_station_signature(&station, at, &signature, b"changed", &resolution).is_err());
    let mut revoked = document.clone();
    revoked.raw_properties.remove("assertionMethod");
    assert!(verify_station_signature_in_document(&signature, bytes, &revoked).is_err());
    let mut non_assertion = document;
    non_assertion
        .raw_properties
        .insert("assertionMethod".to_owned(), serde_json::json!([]));
    assert!(verify_station_signature_in_document(&signature, bytes, &non_assertion).is_err());
}

fn event() -> EventId {
    EventId::new("ak:event:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ape").unwrap()
}

fn manifest() -> (
    MlsRosterAuthorityReadRequestBody,
    MlsRosterAuthorityManifest,
) {
    let realm_id = RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
    let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let scope = ScopeRef::Realm { realm_id };
    let request = MlsRosterAuthorityReadRequestBody {
        effective_scope: scope,
        genesis_event_ref: event(),
        target_commit_event_ref: event(),
        target_epoch: 0,
        caller_actor_id: ActorId::service(station.clone()),
        cursor: None,
    };
    let manifest = MlsRosterAuthorityManifest {
        governance_station_id: station,
        effective_scope: request.effective_scope.clone(),
        genesis_event_ref: event(),
        group_info_ref: BlobRef::new(format!("ak:blob:sha256:{}", "1".repeat(64))).unwrap(),
        ratchet_tree_ref: BlobRef::new(format!("ak:blob:sha256:{}", "2".repeat(64))).unwrap(),
        target_commit_event_ref: event(),
        target_epoch: 0,
        authority_head_commit_event_ref: event(),
        caller_actor_id: request.caller_actor_id.clone(),
        total_record_count: 1,
        page_count: 1,
        records_digest: Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
        issued_at: "2026-09-29T00:00:00Z".parse().unwrap(),
        signature: KeyOperationSignature {
            kid: NonEmptyString::new("did:web:station.example#signing-1").unwrap(),
            signature_algorithm: Some(NonEmptyString::new("Ed25519").unwrap()),
            signature: Base64UrlString::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                .unwrap(),
        },
    };
    (request, manifest)
}

#[test]
fn roster_manifest_signature_transcript_rejects_mutations_and_wrong_domain() {
    let (request, mut manifest) = manifest();
    manifest.validate_for_request(&request).unwrap();
    let mut zero_pages = manifest.clone();
    zero_pages.page_count = 0;
    assert!(zero_pages.validate_for_request(&request).is_err());
    let mut extra_pages = manifest.clone();
    extra_pages.page_count = 2;
    assert!(extra_pages.validate_for_request(&request).is_err());
    let mut full_page = manifest.clone();
    full_page.total_record_count = 256;
    full_page.validate_for_request(&request).unwrap();
    let mut genesis_scope_request = request.clone();
    genesis_scope_request.effective_scope = ScopeRef::RealmGenesis;
    assert!(genesis_scope_request.validate().is_err());
    let mut wrong_cut_request = request.clone();
    wrong_cut_request.target_epoch = 1;
    assert!(manifest.validate_for_request(&wrong_cut_request).is_err());
    let signing_bytes = manifest.signing_bytes().unwrap();
    assert!(signing_bytes.starts_with(b"ak.mls_roster_authority_manifest.v1\n"));
    let seed = [23; 32];
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public_key = signing_key.verifying_key().to_bytes();
    let kid = "did:web:station.example#signing-1";
    manifest.signature =
        arkret_signatures::keypackages::sign_keypackage_signing_input(&seed, kid, &signing_bytes)
            .unwrap();
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &public_key,
        kid,
        &manifest.signing_bytes().unwrap(),
        &manifest.signature,
    )
    .unwrap();
    let signed_manifest = manifest.clone();
    for mutate in [
        |manifest: &mut MlsRosterAuthorityManifest| {
            manifest.group_info_ref =
                BlobRef::new(format!("ak:blob:sha256:{}", "3".repeat(64))).unwrap();
        },
        |manifest: &mut MlsRosterAuthorityManifest| {
            manifest.ratchet_tree_ref =
                BlobRef::new(format!("ak:blob:sha256:{}", "4".repeat(64))).unwrap();
        },
    ] {
        let mut tampered = signed_manifest.clone();
        mutate(&mut tampered);
        assert!(
            arkret_signatures::keypackages::verify_keypackage_signing_input(
                &public_key,
                kid,
                &tampered.signing_bytes().unwrap(),
                &tampered.signature,
            )
            .is_err()
        );
    }
    manifest.total_record_count = 257;
    assert!(
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &public_key,
            kid,
            &manifest.signing_bytes().unwrap(),
            &manifest.signature,
        )
        .is_err()
    );
    assert!(manifest.validate_for_request(&request).is_err());
    let mut wrong_domain = b"ak.keypackage_claim_attestation.v1\n".to_vec();
    wrong_domain
        .extend_from_slice(&signing_bytes[b"ak.mls_roster_authority_manifest.v1\n".len()..]);
    assert!(
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &public_key,
            kid,
            &wrong_domain,
            &manifest.signature,
        )
        .is_err()
    );
}

pub(super) fn webvh_endpoint(
    station: &DidCoreId,
    device_seed: [u8; 32],
) -> arkret_test_kit::pcr_genesis::HumanPcrOriginalsFixture {
    use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
    HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
        station_id: station,
        endpoint: &"https://principal.example/".parse().unwrap(),
        root_seed: [7; 32],
        next_root_seed: [8; 32],
        device_seed,
        device_hpke_private_key: [51; 32],
        device_id: "ak:device:01904100-0000-7000-8000-000000000001"
            .parse()
            .unwrap(),
        genesis_salt: arkret_wire::GenesisSalt::new(arkret_canonical::base64url_encode([61; 32]))
            .unwrap(),
        created_at: "2026-01-01T00:00:00Z".parse().unwrap(),
    })
    .unwrap()
}

fn agent_package(
    at: arkret_canonical::Timestamp,
    actor: &ActorId,
    method: &str,
    authorization: &EventId,
) -> (
    Base64UrlString,
    NonEmptyString,
    Base64UrlString,
    arkret_wire::EndpointAuthBundleEntry,
) {
    let signer = ed25519_dalek::SigningKey::from_bytes(&[47; 32]);
    let key = Base64UrlString::new(arkret_canonical::base64url_encode(
        signer.verifying_key().to_bytes(),
    ))
    .unwrap();
    use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
    use arkret_signatures::endpoint_auth::sign_endpoint_input;
    let account = actor.as_account_id().unwrap();
    let owner = webvh_endpoint(&account.station_id, [46; 32]);
    let mut bundle = owner.endpoint_auth_bundle.bundle;
    let proposal = EndpointCapabilityProposal {
        account_id: owner.account,
        device_generation: 1,
        delegation_depth: 1,
        issuer_device_id: owner.device_id,
        endpoint_subject: arkret_wire::EndpointSubject::OwnedAgentRuntime {
            agent_id: account.principal_id.clone(),
            key_id: arkret_wire::AgentKeyId::new(method.split_once('#').unwrap().1).unwrap(),
            verification_method: DidUrl::new(method).unwrap(),
            signing_key: key.clone(),
            agent_key_scope_digest: Hash::new(
                arkret_canonical::canonical_sha256(&["read"]).unwrap(),
            )
            .unwrap(),
        },
        candidate_issued_at: at - jiff::SignedDuration::from_mins(2),
        not_before: at - jiff::SignedDuration::from_mins(2),
        expires_at: at + jiff::SignedDuration::from_hours(2),
    };
    let proof = proposal
        .clone()
        .with_candidate_pop(
            sign_endpoint_input(&proposal.signing_input().unwrap(), &[47; 32]).unwrap(),
        )
        .unwrap();
    let input = proof.issuer_signing_input(&proposal, at).unwrap();
    let cert = proof
        .finish(
            &proposal,
            at,
            &bundle.generation_entries[0].certificate.anchor_signing_key,
            sign_endpoint_input(&input, &[46; 32]).unwrap(),
        )
        .unwrap();
    bundle.capability_certificates.push(cert);
    let entry = arkret_wire::EndpointAuthBundleEntry {
        endpoint_bundle_id: bundle.content_id().unwrap(),
        bundle,
    };
    let identity = crate::ArkretMlsIdentity::new_agent(
        actor.clone(),
        DidUrl::new(method).unwrap(),
        authorization.clone(),
        crate::ArkretMlsSigner::from_ed25519_signing_key(signer),
    )
    .unwrap();
    let record = identity
        .with_endpoint_auth_bundle(entry.clone())
        .unwrap()
        .key_package_record()
        .unwrap();
    let mut wire = vec![0, 1];
    wire.extend(arkret_canonical::base64url_decode(&record.keypackage).unwrap());
    (
        Base64UrlString::new(arkret_canonical::base64url_encode(wire)).unwrap(),
        NonEmptyString::new(record.keypackage_ref.as_str()).unwrap(),
        key,
        entry,
    )
}

pub(super) fn signed_two_page_roster() -> (
    MlsRosterAuthorityReadRequestBody,
    Vec<MlsRosterAuthorityReadResponseBody>,
    AuthenticatedServiceResolution,
) {
    let seed = [41_u8; 32];
    let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(signer.verifying_key().as_bytes());
    let did = Did::new(format!("did:key:{multibase}")).unwrap();
    let station = project_did_to_core_id(&did).unwrap();
    let method = format!("{}#{multibase}", did.as_str());
    let document = DidKeyResolver::new().resolve_did(&did).unwrap().document;
    let head = arkret_canonical::sha256_digest(did.as_str().as_bytes());
    let version = format!(
        "synthetic-did-sha256:{}",
        head.trim_start_matches("sha256:")
    );
    let resolution = AuthenticatedServiceResolution {
        service_id: station.clone(),
        service_kind: "station".to_owned(),
        method_history_evidence: ResolutionMethodHistoryEvidence::DidKeyExpansion {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: head.clone(),
                to_method_history_head: head,
                from_version_id: version.clone(),
                to_version_id: version,
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "key".to_owned(),
                document_digest: arkret_models_identity::normalized_did_document_digest(&document)
                    .unwrap(),
                method_proofs: vec![],
            },
        },
        normalized_did_document: document.try_into().unwrap(),
    };
    let (mut request, mut manifest) = manifest();
    let genesis = request.genesis_event_ref.clone();
    let commit = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [12; 32]);
    request.target_commit_event_ref = commit.clone();
    request.target_epoch = 1;
    manifest.governance_station_id = station.clone();
    manifest.target_commit_event_ref = commit.clone();
    manifest.target_epoch = 1;
    manifest.authority_head_commit_event_ref = commit.clone();
    manifest.total_record_count = 2;
    manifest.page_count = 2;
    // The fixture signs a freshly generated KeyPackage and a contemporaneous receipt.
    let at =
        arkret_canonical::Timestamp::from_parts(arkret_canonical::Timestamp::now().as_second(), 0)
            .unwrap();
    manifest.issued_at = at;
    let actor = ActorId::account(arkret_wire::AccountId::new(
        station.clone(),
        station.clone(),
    ));
    let authorization = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [14; 32]);
    let (wire, package_ref, leaf_key, entry) = agent_package(at, &actor, &method, &authorization);
    let mut attestation = arkret_wire::KeyPackageClaimAttestation {
        endpoint_bundle_id: Some(entry.endpoint_bundle_id.clone()),
        issuer_station_id: station.clone(),
        source_station_id: station,
        claim_request_token: Base64UrlString::new("0123456789012345678901").unwrap(),
        request_digest: Hash::new(arkret_canonical::sha256_digest(b"original command")).unwrap(),
        claim_id: KeypackageClaimId::new(
            "ak:keypackage_claim:01904100-0000-7000-8000-000000000073",
        )
        .unwrap(),
        intended_scope: request.effective_scope.clone(),
        mls_group_id: request.effective_scope.canonical_mls_group_id().unwrap(),
        target_membership_commit_id: None,
        requester_actor_id: actor.clone(),
        actor_id: actor.clone(),
        endpoint: EndpointId::AgentRuntime {
            verification_method: DidUrl::new(&method).unwrap(),
        },
        authorization_event_ref: authorization,
        keypackage_ref: package_ref,
        leaf_signature_key_base64url: leaf_key,
        claim_authority_ref: None,
        claimed_at: at,
        expires_at: at + jiff::SignedDuration::from_hours(1),
        leaf_allocation_digest: None,
        signature: KeyOperationSignature {
            kid: NonEmptyString::new(&method).unwrap(),
            signature_algorithm: None,
            signature: Base64UrlString::new("AQ").unwrap(),
        },
    };
    attestation.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &seed,
        &method,
        &attestation.signing_bytes().unwrap(),
    )
    .unwrap();
    let records = [
        MlsRosterRecord::Genesis {
            committed_at: at,
            genesis_event_ref: genesis,
            actor_id: actor.clone(),
            leaf_signature_key_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(
                [5; 32],
            ))
            .unwrap(),
            endpoint: EndpointId::AgentRuntime {
                verification_method: DidUrl::new(method.clone()).unwrap(),
            },
            authorization_event_ref: EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [15; 32],
            ),
        },
        MlsRosterRecord::Add {
            committed_at: at,
            commit_event_ref: commit,
            consumed_proposal_ordinal: 0,
            sender_actor_id: actor,
            proposal_wire_base64url: wire,
            claim_attestation: attestation,
            commit_stream_position: 2,
            epoch: 1,
            claim_issuer_resolution: resolution.clone(),
        },
    ];
    manifest.records_digest =
        Hash::new(arkret_canonical::canonical_sha256(&records).unwrap()).unwrap();
    manifest.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &seed,
        &method,
        &manifest.signing_bytes().unwrap(),
    )
    .unwrap();
    let pages = vec![
        MlsRosterAuthorityReadResponseBody {
            endpoint_auth_bundles: Vec::new(),
            manifest: manifest.clone(),
            page_index: 0,
            records: vec![records[0].clone()],
            next_cursor: Some("ak:cursor:AQ".to_owned()),
            has_more: true,
        },
        MlsRosterAuthorityReadResponseBody {
            endpoint_auth_bundles: vec![entry],
            manifest,
            page_index: 1,
            records: vec![records[1].clone()],
            next_cursor: None,
            has_more: false,
        },
    ];
    (request, pages, resolution)
}

#[test]
fn roster_requests_and_signed_pages_share_the_opaque_cursor_bound() {
    let (mut request, mut pages, _) = signed_two_page_roster();
    let mut member =
        arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody {
            effective_scope: request.effective_scope.clone(),
            target_commit_event_ref: request.target_commit_event_ref.clone(),
            target_epoch: request.target_epoch,
            caller_actor_id: request.caller_actor_id.clone(),
            cursor: None,
        };
    for (cursor, valid) in [
        (
            format!(
                "ak:cursor:{}",
                "A".repeat(arkret_wire::CURSOR_MAX_SUFFIX_LEN)
            ),
            true,
        ),
        (
            format!(
                "ak:cursor:{}",
                "A".repeat(arkret_wire::CURSOR_MAX_SUFFIX_LEN + 1)
            ),
            false,
        ),
        ("AQ".to_owned(), false),
    ] {
        request.cursor = Some(cursor.clone());
        member.cursor = Some(cursor.clone());
        pages[0].next_cursor = Some(cursor);
        assert_eq!(request.validate().is_ok(), valid);
        assert_eq!(member.validate().is_ok(), valid);
        assert_eq!(pages[0].validate_continuation().is_ok(), valid);
    }
}

#[test]
fn self_roster_preserves_original_records_and_rejects_key_or_transcript_substitution() {
    let (request, pages, resolution) = signed_two_page_roster();
    let governance = &pages[0].manifest.governance_station_id;
    let head = &pages[0].manifest.authority_head_commit_event_ref;
    let projected = pages
        .iter()
        .cloned()
        .map(|page| {
            let expected_size = mls_self_roster_authority_page_encoded_size(&page).unwrap();
            let result = project_mls_self_roster_authority_page(
                page,
                &request,
                governance,
                head,
                &resolution,
            )
            .unwrap();
            assert_eq!(
                arkret_canonical::canonical_json_bytes(&result)
                    .unwrap()
                    .len(),
                expected_size
            );
            result
        })
        .collect::<Vec<_>>();
    verify_mls_self_roster_authority_pages(&projected, &request, governance, head).unwrap();
    let member =
        arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody {
            effective_scope: request.effective_scope.clone(),
            target_commit_event_ref: request.target_commit_event_ref.clone(),
            target_epoch: request.target_epoch,
            caller_actor_id: request.caller_actor_id.clone(),
            cursor: None,
        };
    assert_eq!(
        verify_mls_member_roster_authority_pages(&projected, &member).unwrap(),
        request
    );
    assert!(verify_mls_member_roster_authority_pages(&projected[..1], &member).is_err());
    assert!(verify_mls_member_roster_authority_pages(&projected[1..], &member).is_err());
    for field in ["installation_nonce", "full_manifest_digest"] {
        let mut legacy = serde_json::to_value(&member).unwrap();
        legacy[field] = serde_json::json!(if field == "installation_nonce" {
            arkret_canonical::base64url_encode([7; 32])
        } else {
            arkret_canonical::canonical_sha256(&projected[0].roster.manifest).unwrap()
        });
        assert!(
            serde_json::from_value::<
                arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
            >(legacy.clone())
            .is_err()
        );
        legacy["genesis_event_id"] = serde_json::to_value(&request.genesis_event_ref).unwrap();
        assert!(serde_json::from_value::<MlsRosterAuthorityReadRequestBody>(legacy).is_err());
    }
    let mut legacy = serde_json::to_value(&projected[0].roster).unwrap();
    legacy["installation"] = serde_json::json!({});
    assert!(serde_json::from_value::<MlsRosterAuthorityReadResponseBody>(legacy).is_err());

    let mut unexpected_genesis = serde_json::to_value(&member).unwrap();
    unexpected_genesis["genesis_event_id"] =
        serde_json::to_value(&request.genesis_event_ref).unwrap();
    assert!(
        serde_json::from_value::<
            arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
        >(unexpected_genesis)
        .is_err()
    );
    for field in [
        "effective_scope",
        "mls_group_id",
        "target_commit_event_id",
        "target_epoch",
        "caller_actor_id",
    ] {
        let mut changed = member.clone();
        match field {
            "effective_scope" => {
                changed.effective_scope = ScopeRef::Realm {
                    realm_id: RealmId::from_event_id(&event()),
                }
            }
            "mls_group_id" => {
                let mut raw = serde_json::to_value(&changed).unwrap();
                raw["mls_group_id"] = serde_json::json!(
                    MlsGroupId::new(arkret_canonical::base64url_encode([19; 32])).unwrap()
                );
                assert!(serde_json::from_value::<MlsRosterAuthorityReadRequestBody>(raw).is_err());
                continue;
            }
            "target_commit_event_id" => {
                changed.target_commit_event_ref =
                    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [19; 32])
            }
            "target_epoch" => changed.target_epoch += 1,
            _ => {
                changed.caller_actor_id = arkret_wire::ActorId::service(
                    DidCoreId::new("ak:did_core:web:other.example").unwrap(),
                )
            }
        }
        assert!(
            verify_mls_member_roster_authority_pages(&projected, &changed).is_err(),
            "{field}"
        );
    }
    assert_eq!(
        arkret_canonical::canonical_json_bytes(
            &projected
                .iter()
                .map(|page| &page.roster)
                .collect::<Vec<_>>()
        )
        .unwrap(),
        arkret_canonical::canonical_json_bytes(&pages).unwrap()
    );
    let mut changed = projected.clone();
    changed[1].add_signing_keys.clear();
    assert!(verify_mls_self_roster_authority_pages(&changed, &request, governance, head).is_err());
    let mut changed = projected.clone();
    changed[0].add_signing_keys = changed[1].add_signing_keys.clone();
    assert!(verify_mls_self_roster_authority_pages(&changed, &request, governance, head).is_err());
    let mut changed = projected.clone();
    changed[1].add_signing_keys[0]
        .claim_attestation_signing_key
        .public_key_base64url =
        Base64UrlString::new(arkret_canonical::base64url_encode([9; 32])).unwrap();
    assert!(verify_mls_self_roster_authority_pages(&changed, &request, governance, head).is_err());
    let mut changed = projected.clone();
    changed[1].add_signing_keys[0].record_digest =
        Hash::new(format!("sha256:{}", "9".repeat(64))).unwrap();
    assert!(verify_mls_self_roster_authority_pages(&changed, &request, governance, head).is_err());
    let mut changed = projected.clone();
    changed[0].manifest_signing_key.verification_method =
        DidUrl::new("did:web:other.example#key").unwrap();
    assert!(verify_mls_self_roster_authority_pages(&changed, &request, governance, head).is_err());
    let mut changed = projected;
    changed[1].roster.records.reverse();
    changed.reverse();
    assert!(verify_mls_self_roster_authority_pages(&changed, &request, governance, head).is_err());
    let mut changed = pages[1].clone();
    if let MlsRosterRecord::Add {
        claim_issuer_resolution,
        ..
    } = &mut changed.records[0]
    {
        claim_issuer_resolution.service_kind = "agent".into();
    }
    assert!(
        project_mls_self_roster_authority_page(changed, &request, governance, head, &resolution)
            .is_err()
    );
}

#[test]
fn self_roster_station_uses_native_webvh_history_at_each_original_signature_time() {
    use arkret_models_identity::service_identity::{CanonicalServiceUrl, ServiceRegistrationKey};
    use arkret_signatures::webvh::{
        ServiceRegistrationInceptionInput, ServiceRotationInput,
        prepare_service_registration_inception_with_did_key_seed, prepare_service_rotation,
    };
    use rand_core::SeedableRng as _;
    let (request, mut pages, _) = signed_two_page_roster();
    let at = pages[0].manifest.issued_at;
    let claim_at = at - jiff::SignedDuration::from_mins(1);
    let old_seed = [41; 32];
    let new_seed = [42; 32];
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([43; 32]);
    let registration = ServiceRegistrationKey::new(
        arkret_wire::ServiceKind::Station,
        CanonicalServiceUrl::new("https://roster.example/").unwrap(),
    )
    .unwrap();
    let endpoint = "https://identity.example/".parse().unwrap();
    let inception = prepare_service_registration_inception_with_did_key_seed(
        &mut rng,
        &ServiceRegistrationInceptionInput {
            provider_endpoint: &endpoint,
            registration_key: &registration,
            also_known_as: &[],
            version_created_at: claim_at - jiff::SignedDuration::from_secs(1),
            did_key_fragment: Some("notary-key"),
        },
        &old_seed,
    )
    .unwrap();
    let did = Did::new(&inception.did).unwrap();
    let station = project_did_to_core_id(&did).unwrap();
    let method = format!("{}#notary-key", did.as_str());
    let mut state = inception.log_entry["state"].clone();
    state["verificationMethod"][0]["publicKeyMultibase"] =
        serde_json::json!(arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            ed25519_dalek::SigningKey::from_bytes(&new_seed)
                .verifying_key()
                .as_bytes()
        ));
    let rotation = prepare_service_rotation(&ServiceRotationInput {
        did: did.as_str(),
        previous_entries: std::slice::from_ref(&inception.log_entry),
        state: &state,
        current_update_seed: &inception.next_update_key_seed,
        next_update_public_key_multibase: &arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            ed25519_dalek::SigningKey::from_bytes(&[44; 32])
                .verifying_key()
                .as_bytes(),
        ),
        version_created_at: claim_at + jiff::SignedDuration::from_secs(1),
    })
    .unwrap();
    let resolution = arkret_identity::build_authenticated_webvh_service_resolution(
        station.clone(),
        "station".into(),
        serde_json::from_value(state).unwrap(),
        vec![inception.log_entry.clone(), rotation.log_entry],
        vec![],
        at,
    )
    .unwrap();
    if let MlsRosterRecord::Add {
        claim_attestation: proof,
        claim_issuer_resolution,
        proposal_wire_base64url,
        ..
    } = &mut pages[1].records[0]
    {
        *claim_issuer_resolution = resolution.clone();
        proof.issuer_station_id = station.clone();
        proof.actor_id = ActorId::account(arkret_wire::AccountId::new(
            station.clone(),
            station.clone(),
        ));
        proof.claimed_at = claim_at;
        let (wire, reference, key, entry) = agent_package(
            claim_at,
            &proof.actor_id,
            &method,
            &proof.authorization_event_ref,
        );
        *proposal_wire_base64url = wire;
        proof.keypackage_ref = reference;
        proof.leaf_signature_key_base64url = key;
        proof.endpoint_bundle_id = Some(entry.endpoint_bundle_id.clone());
        proof.endpoint = EndpointId::AgentRuntime {
            verification_method: DidUrl::new(&method).unwrap(),
        };
        proof.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &old_seed,
            &method,
            &proof.signing_bytes().unwrap(),
        )
        .unwrap();
        pages[1].endpoint_auth_bundles = vec![entry];
    }
    let digest = Hash::new(
        arkret_canonical::canonical_sha256(
            &pages
                .iter()
                .flat_map(|page| &page.records)
                .collect::<Vec<_>>(),
        )
        .unwrap(),
    )
    .unwrap();
    for page in &mut pages {
        page.manifest.governance_station_id = station.clone();
        page.manifest.records_digest = digest.clone();
        page.manifest.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &new_seed,
            &method,
            &page.manifest.signing_bytes().unwrap(),
        )
        .unwrap();
    }
    let head = &pages[0].manifest.authority_head_commit_event_ref;
    let projected = pages
        .iter()
        .cloned()
        .map(|page| {
            project_mls_self_roster_authority_page(page, &request, &station, head, &resolution)
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_ne!(
        projected[1].manifest_signing_key.public_key_base64url,
        projected[1].add_signing_keys[0]
            .claim_attestation_signing_key
            .public_key_base64url
    );
    verify_mls_self_roster_authority_pages(&projected, &request, &station, head).unwrap();
    let mut wrong = projected;
    wrong[1].add_signing_keys[0].claim_attestation_signing_key =
        wrong[1].manifest_signing_key.clone();
    assert!(verify_mls_self_roster_authority_pages(&wrong, &request, &station, head).is_err());
    let mut broken = pages[1].clone();
    if let MlsRosterRecord::Add {
        claim_issuer_resolution,
        ..
    } = &mut broken.records[0]
        && let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
            &mut claim_issuer_resolution.method_history_evidence
    {
        log_entries.remove(0);
    }
    assert!(
        project_mls_self_roster_authority_page(broken, &request, &station, head, &resolution)
            .is_err()
    );
}

fn resign_roster_pages(pages: &mut [MlsRosterAuthorityReadResponseBody]) {
    let records = pages
        .iter()
        .flat_map(|page| page.records.iter())
        .collect::<Vec<_>>();
    let mut manifest = pages[0].manifest.clone();
    manifest.records_digest =
        Hash::new(arkret_canonical::canonical_sha256(&records).unwrap()).unwrap();
    manifest.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[41; 32],
        manifest.signature.kid.as_str(),
        &manifest.signing_bytes().unwrap(),
    )
    .unwrap();
    for page in pages {
        page.manifest = manifest.clone();
    }
}

#[test]
fn sidecar_add_attestation_preserves_exact_scope_and_historical_signature_checks() {
    let (_request, pages, resolution) = signed_two_page_roster();
    let MlsRosterRecord::Add {
        claim_attestation: attestation,
        ..
    } = &pages[1].records[0]
    else {
        panic!("the second record is an Add");
    };
    let mut attestation = attestation.clone();
    attestation.intended_scope = ScopeRef::Realm {
        realm_id: RealmId::new("ak:realm:ASZ1iAvlGxgLC_-P6WHoR9vfijpaxbI5hoSwBx8zWTcT").unwrap(),
    };
    attestation.mls_group_id = attestation.intended_scope.canonical_mls_group_id().unwrap();
    let kid = attestation.signature.kid.to_string();
    attestation.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[41; 32],
        &kid,
        &attestation.signing_bytes().unwrap(),
    )
    .unwrap();
    let check = |proof: &arkret_wire::KeyPackageClaimAttestation| {
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            proof,
            &resolution.service_id,
            &resolution,
        )
    };
    check(&attestation).unwrap();
    let mut another_sidecar = attestation.clone();
    another_sidecar.intended_scope = ScopeRef::Realm {
        realm_id: RealmId::new("ak:realm:AQdmOQIzsGDs6LjeW5Icy92GXh1n9_6SGgVCJJ_2a3FV").unwrap(),
    };
    assert!(check(&another_sidecar).is_err());
    let mut wrong = attestation.clone();
    wrong.intended_scope = ScopeRef::RealmGenesis;
    assert!(wrong.validate_shape().is_err());
    wrong = attestation.clone();
    wrong.intended_scope = ScopeRef::realm(
        RealmId::new("ak:realm:AQdmOQIzsGDs6LjeW5Icy92GXh1n9_6SGgVCJJ_2a3FV").unwrap(),
    );
    assert!(wrong.validate_shape().is_err());
    wrong = attestation.clone();
    wrong.expires_at = wrong.claimed_at;
    assert!(wrong.validate_shape().is_err());
    wrong = attestation.clone();
    wrong.claim_request_token = Base64UrlString::new("AQ").unwrap();
    assert!(wrong.validate_shape().is_err());
    wrong = attestation.clone();
    wrong.issuer_station_id =
        project_did_to_core_id(&Did::new("did:web:another-station.example").unwrap()).unwrap();
    assert!(wrong.validate_shape().is_err());
    wrong = attestation;
    wrong.leaf_signature_key_base64url =
        Base64UrlString::new(arkret_canonical::base64url_encode([7; 31])).unwrap();
    assert!(wrong.validate_shape().is_err());
}

#[test]
fn roster_pages_measure_byte_bounded_short_page_and_verify_native_add_signature() {
    let (request, mut pages, resolution) = signed_two_page_roster();
    let signed = pages.clone();
    let mut low: usize = 0;
    let mut high = 1_600_000;
    while low < high {
        let candidate = (low + high).div_ceil(2);
        if let MlsRosterRecord::Add {
            proposal_wire_base64url,
            ..
        } = &mut pages[1].records[0]
        {
            *proposal_wire_base64url =
                Base64UrlString::new(arkret_canonical::base64url_encode(vec![7; candidate]))
                    .unwrap();
        }
        if arkret_canonical::canonical_json_bytes(&pages[1])
            .unwrap()
            .len()
            <= 2_097_152
        {
            low = candidate;
        } else {
            high = candidate - 1;
        }
    }
    if let MlsRosterRecord::Add {
        proposal_wire_base64url,
        ..
    } = &mut pages[1].records[0]
    {
        *proposal_wire_base64url =
            Base64UrlString::new(arkret_canonical::base64url_encode(vec![7; low])).unwrap();
    }
    resign_roster_pages(&mut pages);
    let mut combined_page = pages[0].clone();
    combined_page.records.push(pages[1].records[0].clone());
    // A merged page must carry exactly the certificates used by both records.
    combined_page
        .endpoint_auth_bundles
        .extend_from_slice(&pages[1].endpoint_auth_bundles);
    combined_page
        .endpoint_auth_bundles
        .sort_by(|left, right| left.endpoint_bundle_id.cmp(&right.endpoint_bundle_id));
    combined_page
        .endpoint_auth_bundles
        .dedup_by(|left, right| left.endpoint_bundle_id == right.endpoint_bundle_id);
    combined_page.next_cursor = None;
    assert!(
        arkret_canonical::canonical_json_bytes(&pages[1])
            .unwrap()
            .len()
            <= 2_097_152
    );
    assert!(
        arkret_canonical::canonical_json_bytes(&combined_page)
            .unwrap()
            .len()
            > 2_097_152
    );
    assert_eq!(pages[0].records.len(), 1);
    assert_eq!(pages[0].manifest.page_count, 2);
    let pages = signed;
    verify_mls_roster_authority_pages(
        &pages,
        &request,
        &resolution.service_id,
        &pages[0].manifest.authority_head_commit_event_ref,
        &resolution,
    )
    .unwrap();

    let mut invalid_receipt = pages.clone();
    if let MlsRosterRecord::Add {
        claim_attestation: attestation,
        ..
    } = &mut invalid_receipt[1].records[0]
    {
        attestation.keypackage_ref =
            NonEmptyString::new(arkret_canonical::sha256_digest(b"other package")).unwrap();
    }
    resign_roster_pages(&mut invalid_receipt);
    assert!(
        verify_mls_roster_authority_pages(
            &invalid_receipt,
            &request,
            &resolution.service_id,
            &pages[0].manifest.authority_head_commit_event_ref,
            &resolution,
        )
        .is_err()
    );

    let mut invalid_attestation = pages.clone();
    if let MlsRosterRecord::Add {
        claim_attestation: attestation,
        ..
    } = &mut invalid_attestation[1].records[0]
    {
        attestation.signature.signature = Base64UrlString::new("AQ").unwrap();
    }
    resign_roster_pages(&mut invalid_attestation);
    assert!(
        verify_mls_roster_authority_pages(
            &invalid_attestation,
            &request,
            &resolution.service_id,
            &pages[0].manifest.authority_head_commit_event_ref,
            &resolution,
        )
        .is_err()
    );
}

#[test]
fn roster_pages_reject_wrong_claim_issuer_resolution_and_oversized_page() {
    let (request, pages, resolution) = signed_two_page_roster();
    let mut missing_closure = serde_json::to_value(&pages[1].records[0]).unwrap();
    missing_closure
        .as_object_mut()
        .unwrap()
        .remove("claim_issuer_resolution");
    assert!(serde_json::from_value::<MlsRosterRecord>(missing_closure).is_err());
    let verify = |candidate: &[MlsRosterAuthorityReadResponseBody]| {
        verify_mls_roster_authority_pages(
            candidate,
            &request,
            &resolution.service_id,
            &pages[0].manifest.authority_head_commit_event_ref,
            &resolution,
        )
    };
    let mut wrong_service = pages.clone();
    if let MlsRosterRecord::Add {
        claim_issuer_resolution,
        ..
    } = &mut wrong_service[1].records[0]
    {
        claim_issuer_resolution.service_kind = "media".to_owned();
    }
    resign_roster_pages(&mut wrong_service);
    assert!(verify(&wrong_service).is_err());

    let mut wrong_station = pages.clone();
    if let MlsRosterRecord::Add {
        claim_issuer_resolution,
        ..
    } = &mut wrong_station[1].records[0]
    {
        claim_issuer_resolution.service_id =
            DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
    }
    resign_roster_pages(&mut wrong_station);
    assert!(verify(&wrong_station).is_err());

    let mut wrong_method = pages.clone();
    if let MlsRosterRecord::Add {
        claim_issuer_resolution,
        ..
    } = &mut wrong_method[1].records[0]
    {
        let mut projection =
            serde_json::to_value(&claim_issuer_resolution.normalized_did_document).unwrap();
        projection["assertion_methods"] = serde_json::json!([]);
        claim_issuer_resolution.normalized_did_document =
            serde_json::from_value(projection).unwrap();
    }
    resign_roster_pages(&mut wrong_method);
    assert!(verify(&wrong_method).is_err());

    let mut oversized = pages.clone();
    if let MlsRosterRecord::Add {
        proposal_wire_base64url,
        ..
    } = &mut oversized[1].records[0]
    {
        *proposal_wire_base64url =
            Base64UrlString::new(arkret_canonical::base64url_encode(vec![7; 1_600_000])).unwrap();
    }
    resign_roster_pages(&mut oversized);
    assert!(
        arkret_canonical::canonical_json_bytes(&oversized[1])
            .unwrap()
            .len()
            > 2_097_152
    );
    assert!(verify(&oversized).is_err());
}

#[test]
fn roster_did_key_closure_survives_canonical_wire_round_trip() {
    let (request, pages, resolution) = signed_two_page_roster();
    let wire = arkret_canonical::canonical_json_bytes(&pages).unwrap();
    let restored: Vec<MlsRosterAuthorityReadResponseBody> = serde_json::from_slice(&wire).unwrap();
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&restored).unwrap(),
        wire
    );
    if let MlsRosterRecord::Add {
        claim_attestation: attestation,
        claim_issuer_resolution,
        ..
    } = &restored[1].records[0]
    {
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            attestation,
            &attestation.issuer_station_id,
            claim_issuer_resolution,
        )
        .unwrap();
    }
    verify_mls_roster_authority_pages(
        &restored,
        &request,
        &resolution.service_id,
        &pages[0].manifest.authority_head_commit_event_ref,
        &resolution,
    )
    .unwrap();
    let mut without_assertion = restored;
    if let MlsRosterRecord::Add {
        claim_issuer_resolution,
        ..
    } = &mut without_assertion[1].records[0]
    {
        let mut projection =
            serde_json::to_value(&claim_issuer_resolution.normalized_did_document).unwrap();
        projection["assertion_methods"] = serde_json::json!([]);
        claim_issuer_resolution.normalized_did_document =
            serde_json::from_value(projection).unwrap();
    }
    resign_roster_pages(&mut without_assertion);
    assert!(
        verify_mls_roster_authority_pages(
            &without_assertion,
            &request,
            &resolution.service_id,
            &pages[0].manifest.authority_head_commit_event_ref,
            &resolution,
        )
        .is_err()
    );
}

fn source_signed_by_real_service_history() -> (
    arkret_models_kernel::content_history::ContentBackupSource,
    arkret_models_identity::AuthenticatedServiceResolution,
    serde_json::Value,
) {
    use arkret_models_crypto::{ContentBackupSourceAttestation, ContentBackupSourceDraft};
    use ed25519_dalek::Signer as _;
    let (_, _, resolution) = signed_two_page_roster();
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/content-backup-source-fixture.json",
    )
    .unwrap()["cases"][0]
        .clone();
    let attestation: ContentBackupSourceAttestation =
        serde_json::from_value(fixture["attestation"].clone()).unwrap();
    let mut draft = ContentBackupSourceDraft::from(&attestation);
    let mut account = draft.producer.actor_id.as_account_id().unwrap().clone();
    account.station_id = resolution.service_id.clone();
    draft.producer.actor_id = ActorId::account(account);
    let signer = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
    let key =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(signer.verifying_key().as_bytes());
    let method = format!("did:key:{key}#{key}");
    draft.verification_method = DidUrl::new(method.clone()).unwrap();
    let bytes = draft.signing_payload_bytes().unwrap();
    let signature = KeyOperationSignature {
        kid: NonEmptyString::new(method).unwrap(),
        signature_algorithm: Some(NonEmptyString::new("Ed25519").unwrap()),
        signature: Base64UrlString::new(arkret_canonical::base64url_encode(
            signer.sign(&bytes).to_bytes(),
        ))
        .unwrap(),
    };
    (
        arkret_models_kernel::content_history::ContentBackupSource {
            attestation: draft.into_attestation(signature).unwrap(),
            service_resolution_index: 0,
        },
        resolution,
        fixture,
    )
}

#[test]
fn valid_service_signature_cannot_replace_original_endpoint_binding() {
    let (source, resolution, fixture) = source_signed_by_real_service_history();
    let resolutions = [resolution];
    assert!(
        arkret_identity::content_backup_source::verify_content_backup_source_signature(
            &source,
            &[]
        )
        .is_err()
    );
    arkret_identity::content_backup_source::verify_content_backup_source_signature(
        &source,
        &resolutions,
    )
    .unwrap();
    let event: arkret_wire::Event = serde_json::from_value(fixture["event"].clone()).unwrap();
    let producer = serde_json::from_value(fixture["producer"].clone()).unwrap();
    let original: arkret_models_crypto::ContentBackupSourceAttestation =
        serde_json::from_value(fixture["attestation"].clone()).unwrap();
    // The different Station signs validly, but it cannot claim this original
    // producer merely by attaching its own authenticated Service history.
    assert!(
        source
            .validate_submission_binding(
                &event,
                &producer,
                &original.destination_service_id,
                &original.protections_digest,
                &resolutions,
            )
            .is_err()
    );
    let mut changed = source;
    changed.attestation.protections_digest =
        Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap();
    assert!(
        arkret_identity::content_backup_source::verify_content_backup_source_signature(
            &changed,
            &resolutions
        )
        .is_err()
    );
}

#[test]
fn backup_source_signature_rejects_non_station_issuer_kind() {
    let (source, mut resolution, _) = source_signed_by_real_service_history();
    resolution.service_kind = "account_authority".into();
    let resolutions = [resolution];
    assert!(
        arkret_identity::content_backup_source::verify_content_backup_source_signature(
            &source,
            &resolutions
        )
        .is_err()
    );
}
