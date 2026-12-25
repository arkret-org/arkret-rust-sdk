use arkret_mls::{ArkretMlsIdentity, ArkretMlsSigner};
use arkret_models_crypto::{MlsEndpointIdentity, mls_basic_credential_identity};
use arkret_wire::{AccountId, ActorId, DeviceId, DidCoreId, DidUrl, EventId};

fn actor() -> ActorId {
    ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ))
}

#[test]
fn realm_device_restores_full_identity_and_signs_closed_durable_receipts() {
    use arkret_models_crypto::{RecipientMlsDurableReceipt, RecipientMlsDurableSigner};
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    let case = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "consume_single_claim")
        .unwrap();
    let mut receipt: RecipientMlsDurableReceipt = serde_json::from_value(
        fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["case_id"] == "consume_receipt_single_source_coordinates")
            .unwrap()["signed_receipt"]["recipient_durable_receipt"]
            .clone(),
    )
    .unwrap();
    let bot =
        arkret_wire::BotId::new("ak:bot:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB").unwrap();
    let actor = ActorId::realm(
        arkret_wire::RealmActorId::new(
            receipt.effective_scope.require_realm_id().unwrap().clone(),
            bot.clone(),
        )
        .unwrap(),
    );
    let device = DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000d").unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[101; 32]);
    let identity = ArkretMlsIdentity::new_realm_device(
        actor.clone(),
        device.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(key.clone()),
    )
    .unwrap();
    let saved = identity.export_private_state().unwrap();
    let endpoint = MlsEndpointIdentity::RealmDevice {
        realm_actor_id: actor.as_realm_actor_id().unwrap().clone(),
        device_id: device.clone(),
    };
    let restored =
        ArkretMlsIdentity::restore_from_private_state(actor.clone(), endpoint.clone(), &saved)
            .unwrap();
    let record = restored.key_package_record().unwrap();
    let leaf = arkret_mls::author_leaf_from_key_package_bytes(
        &arkret_canonical::base64url_decode(record.keypackage.as_str()).unwrap(),
        0,
    )
    .unwrap();
    assert!(
        matches!(leaf.credential, arkret_mls::AuthorLeafCredential::Basic { identity } if identity == mls_basic_credential_identity(&actor).unwrap())
    );
    let method = DidUrl::new("did:webvh:zAppletServiceFixture:applet.example#runtime").unwrap();
    receipt.recipient = RecipientMlsDurableSigner::RealmDevice {
        recipient_actor_id: actor.clone(),
        recipient_device_id: device,
        device_verification_method: method.clone(),
    };
    let signed = restored
        .sign_recipient_mls_durable_receipt(receipt)
        .unwrap();
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &key.verifying_key().to_bytes(),
        method.as_str(),
        &signed.canonical_signing_bytes().unwrap(),
        &signed.signature,
    )
    .unwrap();
    let wire = serde_json::to_value(&signed).unwrap();
    assert_eq!(wire["recipient_actor_id"], serde_json::json!(actor));
    assert!(wire.get("recipient_account_id").is_none());
    let parsed = serde_json::from_value::<RecipientMlsDurableReceipt>(wire.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(parsed).unwrap(),
        serde_json::to_value(&signed).unwrap()
    );
    let claim_id = serde_json::from_value(case["unsigned_request"]["claim_id"].clone()).unwrap();
    let consume = restored
        .signed_key_packages_consume_request(claim_id, signed.clone())
        .unwrap();
    consume.validate_shape().unwrap();
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &key.verifying_key().to_bytes(),
        method.as_str(),
        &consume.canonical_signing_bytes().unwrap(),
        &consume.signature,
    )
    .unwrap();
    let mut mixed = wire;
    mixed["recipient_account_id"] = serde_json::to_value(super_account()).unwrap();
    assert!(serde_json::from_value::<RecipientMlsDurableReceipt>(mixed).is_err());
    let mut snapshot: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    snapshot["profile"]["kind"] = "human_device".into();
    assert!(
        ArkretMlsIdentity::restore_from_private_state(
            actor.clone(),
            endpoint.clone(),
            &serde_json::to_vec(&snapshot).unwrap()
        )
        .is_err()
    );
    let foreign = ActorId::realm(
        arkret_wire::RealmActorId::new(
            arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [102; 32],
            )),
            bot,
        )
        .unwrap(),
    );
    assert!(
        ArkretMlsIdentity::restore_from_private_state(foreign.clone(), endpoint, &saved).is_err()
    );
    let mut wrong = signed;
    if let RecipientMlsDurableSigner::RealmDevice {
        recipient_actor_id, ..
    } = &mut wrong.recipient
    {
        *recipient_actor_id = foreign;
    }
    assert!(
        restored
            .sign_recipient_mls_durable_receipt(wrong.clone())
            .is_err()
    );
    assert!(
        restored
            .signed_key_packages_consume_request(consume.claim_id, wrong)
            .is_err()
    );
}

fn super_account() -> AccountId {
    actor().as_account_id().unwrap().clone()
}

fn human_fixture(seed: [u8; 32]) -> arkret_test_kit::pcr_genesis::HumanPcrOriginalsFixture {
    use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
    HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
        station_id: &actor().as_account_id().unwrap().station_id,
        endpoint: &"https://station.example/".parse().unwrap(),
        root_seed: [66; 32],
        next_root_seed: [67; 32],
        device_seed: seed,
        device_hpke_private_key: [68; 32],
        device_id: DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000d").unwrap(),
        genesis_salt: arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .unwrap(),
        created_at: "2026-09-10T00:00:00Z".parse().unwrap(),
    })
    .unwrap()
}

#[test]
fn human_and_restored_agent_produce_the_exact_closed_upload_and_full_actor_credential() {
    let seed = [95; 32];
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let method = DidUrl::new("did:web:alice.example#runtime").unwrap();
    let fixture = human_fixture(seed);
    let human = ArkretMlsIdentity::new_human_device(
        ActorId::account(fixture.account.clone()),
        fixture.device_id,
        ArkretMlsSigner::from_ed25519_signing_key(key.clone()),
    )
    .unwrap()
    .with_endpoint_auth_bundle(fixture.endpoint_auth_bundle)
    .unwrap();
    let owner = human_fixture([97; 32]);
    let mut entry = owner.endpoint_auth_bundle;
    let anchor = &entry.bundle.generation_entries[0].certificate;
    let placeholder =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0; 64])).unwrap();
    let mut cert = arkret_wire::EndpointCapabilityCert {
        account_id: owner.account,
        device_generation: 1,
        delegation_depth: 1,
        issuer_device_id: owner.device_id,
        endpoint_subject: arkret_wire::EndpointSubject::OwnedAgentRuntime {
            agent_id: actor().as_account_id().unwrap().principal_id.clone(),
            key_id: arkret_wire::AgentKeyId::new("runtime").unwrap(),
            verification_method: method.clone(),
            signing_key: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                key.verifying_key().as_bytes(),
            ))
            .unwrap(),
            agent_key_scope_digest: arkret_wire::Hash::new(arkret_canonical::sha256_digest(
                b"mls-test-scope",
            ))
            .unwrap(),
        },
        candidate_issued_at: anchor.issued_at,
        not_before: anchor.issued_at,
        expires_at: anchor.issued_at + jiff::SignedDuration::from_hours((30) * 24),
        candidate_pop_signature: placeholder.clone(),
        issuer_signature: placeholder,
    };
    use arkret_signatures::endpoint_auth::{
        capability_candidate_pop_input, countersign_endpoint_capability, sign_endpoint_input,
    };
    cert.candidate_pop_signature =
        sign_endpoint_input(&capability_candidate_pop_input(&cert).unwrap(), &seed).unwrap();
    countersign_endpoint_capability(&mut cert, &[97; 32]).unwrap();
    entry.bundle.capability_certificates.push(cert);
    entry.endpoint_bundle_ref = entry.bundle.content_ref().unwrap();
    let authorization = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [95; 32]);
    let agent = ArkretMlsIdentity::new_agent(
        actor(),
        method.clone(),
        authorization.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(key),
    )
    .unwrap()
    .with_endpoint_auth_bundle(entry)
    .unwrap();
    let restored = ArkretMlsIdentity::restore_from_private_state(
        actor(),
        MlsEndpointIdentity::agent_runtime(
            actor().as_account_id().unwrap().principal_id.clone(),
            method.clone(),
            authorization,
        )
        .unwrap(),
        &agent.export_private_state().unwrap(),
    )
    .unwrap();
    for identity in [human, restored] {
        let records = [
            identity.key_package_record().unwrap(),
            identity.key_package_record().unwrap(),
        ];
        let upload = identity
            .signed_key_packages_upload_request(&records, method.as_str())
            .unwrap();
        upload.validate_shape().unwrap();
        let saved = identity.export_private_state().unwrap();
        drop(identity);
        let reopened = ArkretMlsIdentity::restore_from_private_state(
            records[0].actor_id.clone(),
            records[0].endpoint.clone(),
            &saved,
        )
        .unwrap();
        let before = reopened.export_private_state().unwrap();
        let mut mismatched_hash = records.clone();
        mismatched_hash[1].keypackage_ref = records[0].keypackage_ref.clone();
        let mut wrong_suite = records.clone();
        wrong_suite[1].cipher_suites.clear();
        let mut wrong_capabilities = records.clone();
        wrong_capabilities[1].capabilities = vec!["ak.content.v1".to_owned()];
        assert_ne!(wrong_capabilities[1].capabilities, records[1].capabilities);
        for (reason, mut batch) in [
            ("digest", mismatched_hash),
            ("suite", wrong_suite),
            ("capabilities", wrong_capabilities),
        ] {
            for position in [1, 0] {
                assert!(
                    reopened
                        .signed_key_packages_upload_request(&batch, method.as_str())
                        .is_err(),
                    "accepted mismatched {reason} at upload index {position}"
                );
                assert!(
                    reopened.export_private_state().unwrap().as_slice() == before.as_slice(),
                    "invalid {reason} changed the persisted MLS identity"
                );
                batch.swap(0, 1);
            }
        }
        for record in &records {
            assert!(reopened.holds_private_key_package(record).unwrap());
        }
        let retried = reopened
            .signed_key_packages_upload_request(&records, method.as_str())
            .unwrap();
        assert_eq!(
            arkret_canonical::canonical_json_bytes(&retried).unwrap(),
            arkret_canonical::canonical_json_bytes(&upload).unwrap(),
        );
        let wire = serde_json::to_value(&upload).unwrap();
        assert!(wire.get("principal_id").is_none());
        assert!(
            wire["endpoint_signature"]
                .get("signature_algorithm")
                .is_none()
        );
        let mut invalid = wire.clone();
        invalid["endpoint_signature"]["signature_algorithm"] = "Ed25519".into();
        assert!(
            serde_json::from_value::<arkret_models_crypto::KeyPackagesUploadRequestBody>(invalid)
                .is_err()
        );
        let parsed: arkret_models_crypto::KeyPackagesUploadRequestBody =
            serde_json::from_value(wire).unwrap();
        assert_eq!(parsed.endpoint_auth_bundles.len(), 1);
        let bytes = arkret_canonical::base64url_decode(records[0].keypackage.as_str()).unwrap();
        let id = arkret_mls::endpoint_bundle_ref_from_key_package_bytes(&bytes)
            .unwrap()
            .unwrap();
        assert_eq!(id, parsed.endpoint_auth_bundles[0].endpoint_bundle_ref);
        let mut forged = bytes.clone();
        let start = forged
            .windows(id.as_str().len())
            .position(|w| w == id.as_str().as_bytes())
            .unwrap();
        forged[start + id.as_str().len() - 1] ^= 1;
        assert!(arkret_mls::author_leaf_from_key_package_bytes(&forged, 0).is_err());
        let leaf = arkret_mls::author_leaf_from_key_package_bytes(&bytes, 0).unwrap();
        assert!(
            matches!(leaf.credential, arkret_mls::AuthorLeafCredential::Basic { identity } if identity == mls_basic_credential_identity(&parsed.actor_id).unwrap())
        );
    }
    assert!(
        agent
            .signed_key_packages_upload_request(
                &[agent.key_package_record().unwrap()],
                "did:web:alice.example#other"
            )
            .is_err()
    );
}

#[test]
fn claim_projection_preserves_full_actor_active_suite_and_claimed_state() {
    let fixture = human_fixture([98; 32]);
    let bundle_ref = fixture.endpoint_auth_bundle.endpoint_bundle_ref.clone();
    let identity = ArkretMlsIdentity::new_human_device(
        ActorId::account(fixture.account),
        fixture.device_id,
        ArkretMlsSigner::from_ed25519_signing_key(fixture.device_signing_key),
    )
    .unwrap()
    .with_endpoint_auth_bundle(fixture.endpoint_auth_bundle)
    .unwrap();
    let record = identity.key_package_record().unwrap();
    let MlsEndpointIdentity::HumanDevice {
        principal_id,
        device_id,
    } = record.endpoint.clone()
    else {
        panic!("device endpoint")
    };
    let claim_id = arkret_wire::KeypackageClaimId::new(
        "ak:keypackage_claim:0199cccc-cccc-7ccc-8ccc-cccccccccccc",
    )
    .unwrap();
    let authorization = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [98; 32]);
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/mimi-key-material-claim-fixture.json",
    )
    .unwrap();
    let published = &fixture["outcome"]["claim_outcome"]["claims"][0]["claim_attestation"];
    let mut proof: arkret_wire::KeyPackageClaimAttestation =
        serde_json::from_value(published.clone()).unwrap();
    assert_eq!(&serde_json::to_value(&proof).unwrap(), published);
    let mut renamed = published.clone();
    let id = renamed
        .as_object_mut()
        .unwrap()
        .remove("endpoint_bundle_ref")
        .unwrap();
    renamed["endpoint_auth_bundle_id"] = id;
    assert!(serde_json::from_value::<arkret_wire::KeyPackageClaimAttestation>(renamed).is_err());
    proof.endpoint_bundle_ref = Some(bundle_ref);
    proof.issuer_station_id = record.actor_id.as_account_id().unwrap().station_id.clone();
    proof.actor_id = record.actor_id.clone();
    proof.claim_authority_ref = None;
    proof.claim_id = claim_id.clone();
    proof.authorization_event_ref = authorization.clone();
    proof.endpoint = arkret_wire::EndpointId::Device {
        device_id: device_id.clone(),
    };
    proof.keypackage_ref =
        arkret_wire::NonEmptyString::new(record.keypackage_ref.as_str()).unwrap();
    let public = ed25519_dalek::SigningKey::from_bytes(&[98; 32]).verifying_key();
    proof.leaf_signature_key_base64url =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(public.as_bytes()))
            .unwrap();
    let mut claim = arkret_models_crypto::KeyPackageClaimRecord {
        claim_attestation: proof,
        claim_id: claim_id.to_string(),
        keypackage_ref: record.keypackage_ref.to_string(),
        actor_id: record.actor_id.clone(),
        principal_id: Some(principal_id),
        device_id: Some(device_id),
        agent_id: None,
        agent_verification_method: None,
        keypackage: record.keypackage.clone(),
        capabilities: record.capabilities.clone(),
        device_authorize_event_id: Some(authorization),
        agent_key_authorize_event_id: None,
        expires_at: record.expires_at.unwrap(),
        revocation_status: Some("active".to_owned()),
        last_resort: Some(false),
    };
    let projected = arkret_mls::mls_key_package_record_from_claim(&claim).unwrap();
    assert_eq!(projected.actor_id, record.actor_id);
    assert_eq!(projected.endpoint, record.endpoint);
    assert_eq!(projected.cipher_suites, record.cipher_suites);
    assert_eq!(projected.keypackage, record.keypackage);
    assert_eq!(
        projected.state,
        arkret_models_crypto::MlsKeyPackageState::Claimed
    );
    let original = claim.clone();
    claim.actor_id = ActorId::account(AccountId::new(
        claim.principal_id.clone().unwrap(),
        DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
    ));
    assert!(arkret_mls::mls_key_package_record_from_claim(&claim).is_err());
    claim = original.clone();
    claim.capabilities = vec!["ak.content.v1".to_owned()];
    assert!(arkret_mls::mls_key_package_record_from_claim(&claim).is_err());
    claim = original;
    claim.keypackage_ref = format!("sha256:{}", "0".repeat(64));
    assert!(arkret_mls::mls_key_package_record_from_claim(&claim).is_err());
}

fn durable_fixture() -> arkret_models_crypto::RecipientMlsDurableReceipt {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    serde_json::from_value(
        fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["case_id"] == "consume_receipt_single_source_coordinates")
            .unwrap()["signed_receipt"]["recipient_durable_receipt"]
            .clone(),
    )
    .unwrap()
}

#[test]
fn agent_durable_receipt_binds_the_endpoint_station() {
    let method = DidUrl::new("did:web:alice.example#runtime").unwrap();
    let authorization = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [95; 32]);
    let identity = ArkretMlsIdentity::new_agent(
        actor(),
        method.clone(),
        authorization.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(ed25519_dalek::SigningKey::from_bytes(&[99; 32])),
    )
    .unwrap();
    let mut receipt = durable_fixture();
    receipt.recipient = arkret_models_crypto::RecipientMlsDurableSigner::Agent {
        recipient_agent_id: actor().as_account_id().unwrap().principal_id.clone(),
        recipient_agent_verification_method: method,
        agent_key_authorize_event_id: authorization,
    };
    assert!(
        identity
            .sign_recipient_mls_durable_receipt(receipt.clone())
            .is_err()
    );
    receipt.recipient_id = actor().as_account_id().unwrap().station_id.clone();
    let signed = identity
        .sign_recipient_mls_durable_receipt(receipt)
        .unwrap();
    identity
        .signed_key_packages_consume_request(signed.claim_id.clone(), signed)
        .unwrap();
}

#[test]
fn human_durable_receipt_signing_rejects_another_station_before_signing() {
    use arkret_models_crypto::RecipientMlsDurableSigner;
    let key = ed25519_dalek::SigningKey::from_bytes(&[99; 32]);
    let device = DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000d").unwrap();
    let identity = ArkretMlsIdentity::new_human_device(
        actor(),
        device.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(key.clone()),
    )
    .unwrap();
    let mut receipt = durable_fixture();
    let method = DidUrl::new("did:web:alice.example#runtime").unwrap();
    receipt.recipient_id = actor().as_account_id().unwrap().station_id.clone();
    receipt.recipient = RecipientMlsDurableSigner::Device {
        recipient_account_id: actor().as_account_id().unwrap().clone(),
        recipient_device_id: device,
        device_verification_method: method.clone(),
    };
    let mut foreign = receipt.clone();
    foreign.recipient_id = DidCoreId::new("ak:did_core:web:foreign.example").unwrap();
    assert!(
        identity
            .sign_recipient_mls_durable_receipt(foreign)
            .is_err()
    );
    let signed = identity
        .sign_recipient_mls_durable_receipt(receipt)
        .unwrap();
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &key.verifying_key().to_bytes(),
        method.as_str(),
        &signed.canonical_signing_bytes().unwrap(),
        &signed.signature,
    )
    .unwrap();
    let mut wrong = signed;
    let RecipientMlsDurableSigner::Device {
        recipient_account_id,
        ..
    } = &mut wrong.recipient
    else {
        unreachable!()
    };
    recipient_account_id.station_id =
        DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
    assert!(identity.sign_recipient_mls_durable_receipt(wrong).is_err());
}
