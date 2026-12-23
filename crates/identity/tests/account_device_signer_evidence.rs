use arkret_canonical::{DigestSuite, Timestamp};
use arkret_identity::account_device_signer_evidence::{
    verify_current_account_device_signer_evidence_with_bundle,
    verify_forwarded_account_device_producer, verify_historical_account_device_signer_evidence,
    verify_historical_account_device_signer_evidence_with_bundle,
};
use arkret_identity::build_authenticated_webvh_service_resolution;
use arkret_models_crypto::EndpointLivenessAttestation;
use arkret_models_identity::service_identity::{CanonicalServiceUrl, ServiceRegistrationKey};
use arkret_models_identity::{
    AccountDeviceEventAuthorization, AccountDeviceSignerEvidence,
    ForwardAccountDeviceSignerEvidence,
};
use arkret_signatures::device_projection::sign_endpoint_liveness_attestation;
use arkret_signatures::webvh::{
    ServiceRegistrationInceptionInput, prepare_service_registration_inception,
};
use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
use arkret_wire::{
    AccountId, ActorId, AuthoredEvent, Base64UrlString, DeviceId, Did, DidCoreId, DidUrl,
    EndpointAuthBundle, EndpointAuthBundleEntry, EndpointCapabilityCert, EndpointSubject,
    ErrorCode, Event, EventId, RealmId, ScopeRef, ServiceKind,
};
use ed25519_dalek::{Signer as _, SigningKey};
use jiff::SignedDuration;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::json;

const DEVICE: &str = "ak:device:0196419b-0000-7000-8000-000000000001";
const PRINCIPAL_DID: &str = "did:webvh:z6mkfixture:alice.example";
const DEVICE_SEED: [u8; 32] = [7; 32];
const AUTHORIZE_EVENT: &str = "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e";

/// One registered Station together with the key that signs its attestations.
struct Station {
    service_id: DidCoreId,
    method: DidUrl,
    signing_key: SigningKey,
    service_resolution: arkret_models_identity::AuthenticatedServiceResolution,
    registered_at: Timestamp,
}

fn station(seed: u8, host: &str) -> Station {
    let registered_at = Timestamp::from_utc_calendar(2026, 9, 24, 0, 0, 0).unwrap();
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let registration = ServiceRegistrationKey::new(
        ServiceKind::Station,
        CanonicalServiceUrl::new(format!("https://{host}/")).unwrap(),
    )
    .unwrap();
    let inception = prepare_service_registration_inception(
        &mut rng,
        &ServiceRegistrationInceptionInput {
            provider_endpoint: &"https://identity.example/".parse().unwrap(),
            registration_key: &registration,
            also_known_as: &[],
            version_created_at: registered_at,
            did_key_fragment: None,
        },
    )
    .unwrap();
    let did = Did::new(inception.did.clone()).unwrap();
    let service_id = arkret_wire::project_did_to_core_id(&did).unwrap();
    let service_resolution = build_authenticated_webvh_service_resolution(
        service_id.clone(),
        "station".into(),
        serde_json::from_value(inception.log_entry["state"].clone()).unwrap(),
        vec![inception.log_entry.clone()],
        vec![],
        registered_at + SignedDuration::from_secs(10),
    )
    .unwrap();
    Station {
        service_id,
        method: DidUrl::new(inception.did_key_id.clone()).unwrap(),
        signing_key: SigningKey::from_bytes(&inception.did_key_seed),
        service_resolution,
        registered_at,
    }
}

fn account(station: &Station) -> AccountId {
    AccountId::new(
        arkret_wire::project_did_to_core_id(&Did::new(PRINCIPAL_DID).unwrap()).unwrap(),
        station.service_id.clone(),
    )
}

fn bundle_entry_for(
    account_id: AccountId,
    device_id: DeviceId,
    seed: [u8; 32],
    generation: u64,
    not_before: Timestamp,
    cap_expires_at: Option<Timestamp>,
) -> EndpointAuthBundleEntry {
    let trust_algorithm = arkret_wire::generated::HPKE_SUITES[2].canonical_id;
    let zero_digest = arkret_wire::Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap();
    let sig = Base64UrlString::new("A".repeat(86)).unwrap();
    let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let key32 = Base64UrlString::new(arkret_canonical::base64url_encode(pubkey)).unwrap();
    let hpke32 = Base64UrlString::new(arkret_canonical::base64url_encode([11u8; 32])).unwrap();
    let anchor_device_id = if cap_expires_at.is_some() {
        DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001").unwrap()
    } else {
        device_id.clone()
    };
    let capability_certificates = if let Some(expires_at) = cap_expires_at {
        vec![EndpointCapabilityCert {
            account_id: account_id.clone(),
            device_generation: generation,
            delegation_depth: 1,
            issuer_device_id: anchor_device_id.clone(),
            endpoint_subject: EndpointSubject::HumanDevice {
                device_id: device_id.clone(),
                signing_key: key32.clone(),
                hpke_key: hpke32.clone(),
                algorithms: vec!["Ed25519".to_owned(), trust_algorithm.to_owned()],
            },
            candidate_issued_at: not_before,
            not_before,
            expires_at,
            candidate_pop_signature: sig.clone(),
            issuer_signature: sig.clone(),
        }]
    } else {
        vec![]
    };
    let bundle = EndpointAuthBundle {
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
                document_digest: zero_digest.clone(),
                method_proofs: vec![arkret_wire::DidBindingMethodProof {
                    kind: arkret_wire::DidBindingMethodProofKind::WebvhLog,
                    history_head: "fixture-head".into(),
                    witnesses: vec![],
                    witness_proofs_digest: zero_digest.clone(),
                }],
            },
            log_entries: vec![
                serde_json::from_value(json!({
                    "versionId": "1-fixture",
                    "versionTime": "2026-08-01T00:00:00.000Z",
                    "parameters": {"method": "did:webvh:1.0"},
                    "state": {"id": PRINCIPAL_DID},
                    "proof": [{"type": "DataIntegrityProof"}]
                }))
                .unwrap(),
            ],
            witness_records: vec![],
        },
        generation_entries: vec![arkret_wire::EndpointGenerationEntry {
            certificate: arkret_wire::AccountGenerationCert {
                account_id,
                device_generation: generation,
                anchor_device_id,
                anchor_signing_key: key32,
                anchor_hpke_key: hpke32,
                anchor_algorithms: vec!["Ed25519".to_owned(), trust_algorithm.to_owned()],
                initial_recovery_policy: arkret_wire::EndpointRecoveryPolicyCore {
                    policy_revision: 1,
                    policy_digest: zero_digest,
                    custody_mode: arkret_wire::EndpointCustodyMode::SelfCustodial,
                    methods: vec![],
                    cooldown_ms: 0,
                    not_before,
                    expires_at: None,
                },
                previous_generation_cert_digest: None,
                previous_policy_digest: None,
                issued_at: not_before,
                anchor_device_pop_signature: sig.clone(),
                authority_proof: arkret_wire::EndpointAuthorityProof {
                    method: arkret_wire::EndpointAuthorityMethod::DidRoot,
                    signer_kids: vec![DidUrl::new(format!("{PRINCIPAL_DID}#root-1")).unwrap()],
                    device_witnesses: vec![],
                    recovery_service_audience: None,
                    signatures: vec![sig],
                },
            },
            policy_updates: vec![],
        }],
        capability_certificates,
        service_resolutions: vec![],
    };
    EndpointAuthBundleEntry {
        endpoint_bundle_id: bundle.content_id().unwrap(),
        bundle,
    }
}

fn default_bundle(station: &Station) -> EndpointAuthBundleEntry {
    bundle_entry_for(
        account(station),
        DeviceId::new(DEVICE).unwrap(),
        DEVICE_SEED,
        1,
        station.registered_at,
        None,
    )
}

fn destination() -> DidCoreId {
    DidCoreId::new("ak:did_core:web:governor.example").unwrap()
}

fn body_digest_for_event(event: &Event, bundles: &[EndpointAuthBundleEntry]) -> arkret_wire::Hash {
    use arkret_models_kernel::authority_commit::{
        AuthorityForwardBranch, PeerAuthorityForwardEventRequestBody, authority_forward_body_digest,
    };
    authority_forward_body_digest(&PeerAuthorityForwardEventRequestBody {
        endpoint_auth_bundles: bundles.to_vec(),
        service_resolutions: vec![],
        branch: AuthorityForwardBranch::AuthorityForward,
        session_anchor_at: None,
        event_submission: arkret_wire::EventAdmissionSubmission::new(event.clone()),
        mls_group_state_material: None,
        content_backup_sources: None,
        producer_device_evidence: None,
        producer_agent_evidence: None,
        successor_device_evidence: None,
    })
    .unwrap()
}

fn liveness_for_bundle(
    station: &Station,
    entry: &EndpointAuthBundleEntry,
) -> EndpointLivenessAttestation {
    let attested_at = station.registered_at + SignedDuration::from_secs(10);
    EndpointLivenessAttestation {
        endpoint_bundle_id: entry.endpoint_bundle_id.clone(),
        device_authorize_event_id: EventId::new(AUTHORIZE_EVENT).unwrap(),
        attested_at,
        expires_at: attested_at + SignedDuration::from_secs(30),
        owner_transfer_acceptance_intent_digest: None,
        verification_method: station.method.clone(),
        signature: Base64UrlString::new("A".repeat(86)).unwrap(),
    }
}

fn sign_raw(
    mut attestation: EndpointLivenessAttestation,
    method: &DidUrl,
    key: &SigningKey,
) -> EndpointLivenessAttestation {
    attestation.verification_method = method.clone();
    let sig = key.sign(&attestation.signing_bytes().unwrap());
    attestation.signature =
        Base64UrlString::new(arkret_canonical::base64url_encode(sig.to_bytes())).unwrap();
    attestation
}

fn default_event_authorization(
    station: &Station,
    entry: &EndpointAuthBundleEntry,
    event: &Event,
) -> AccountDeviceEventAuthorization {
    let authorization_ref = arkret_wire::CommittedEventRef {
        event_id: EventId::new(AUTHORIZE_EVENT).unwrap(),
        commit_id: arkret_wire::StreamCommitId::from_digest([91; 32]),
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [92; 32])),
        },
        stream_position: 3,
    };
    AccountDeviceEventAuthorization {
        event_id: event.event_id.clone(),
        verification_method: DidUrl::new(format!("{PRINCIPAL_DID}#{DEVICE}")).unwrap(),
        destination_service_id: destination(),
        forward_body_digest: body_digest_for_event(event, std::slice::from_ref(entry)),
        authorization_ref: authorization_ref.clone(),
        revision: arkret_wire::CurrentRevision {
            commit_id: authorization_ref.commit_id,
            stream_position: 3,
        },
        governance_generation: 0,
        accepted_at: station.registered_at,
    }
}

fn evidence_for_bundle(
    station: &Station,
    entry: &EndpointAuthBundleEntry,
    edit: impl FnOnce(&mut EndpointLivenessAttestation, &mut AccountDeviceEventAuthorization),
) -> ForwardAccountDeviceSignerEvidence {
    let event = human_event(station);
    let mut attestation = liveness_for_bundle(station, entry);
    let mut auth = default_event_authorization(station, entry, &event);
    edit(&mut attestation, &mut auth);
    ForwardAccountDeviceSignerEvidence {
        endpoint_liveness_attestation: sign_raw(attestation, &station.method, &station.signing_key),
        service_resolution_index: 0,
        event_authorization: auth,
    }
}

fn evidence_with(
    station: &Station,
    edit: impl FnOnce(&mut EndpointLivenessAttestation, &mut AccountDeviceEventAuthorization),
) -> (ForwardAccountDeviceSignerEvidence, EndpointAuthBundleEntry) {
    let entry = default_bundle(station);
    let evidence = evidence_for_bundle(station, &entry, edit);
    (evidence, entry)
}

fn signed_root() -> (
    AccountDeviceSignerEvidence,
    EndpointAuthBundleEntry,
    AccountId,
    DeviceId,
) {
    let station = station(74, "station.example");
    let account_id = account(&station);
    let device_id = DeviceId::new(DEVICE).unwrap();
    let entry = default_bundle(&station);
    let attested_at = station.registered_at + SignedDuration::from_secs(10);
    let attestation = sign_endpoint_liveness_attestation(
        entry.endpoint_bundle_id.clone(),
        EventId::new(AUTHORIZE_EVENT).unwrap(),
        attested_at,
        attested_at + SignedDuration::from_secs(30),
        None,
        None,
        station.method.clone(),
        &station.signing_key,
    )
    .unwrap();
    (
        AccountDeviceSignerEvidence {
            endpoint_liveness_attestation: attestation,
            service_resolution: station.service_resolution,
        },
        entry,
        account_id,
        device_id,
    )
}

fn device_event(actor: ActorId, fragment: &str, created_at: Timestamp, seed: [u8; 32]) -> Event {
    device_event_with_method(
        actor,
        &format!("{PRINCIPAL_DID}#{fragment}"),
        created_at,
        seed,
    )
}

fn device_event_with_method(
    actor: ActorId,
    method: &str,
    created_at: Timestamp,
    seed: [u8; 32],
) -> Event {
    let event = arkret_wire::test_support::raw_event_for_actor_at(
        "ak.realm.policy_bundle",
        ScopeRef::Realm {
            realm_id: RealmId::from_event_id(&EventId::from_digest(
                DigestSuite::Sha256,
                [0x41; 32],
            )),
        },
        actor,
        serde_json::to_value(
            arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload::new(1),
        )
        .unwrap(),
        created_at,
    )
    .unwrap();
    let mut authored =
        AuthoredEvent::finalize_with_digest_suite(event, DigestSuite::Sha256).unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::from_seed(seed, method),
        SignEventOptions::new().with_created_at(created_at),
    )
    .unwrap();
    authored.into_event()
}

fn human_event(station: &Station) -> Event {
    device_event(
        ActorId::account(account(station)),
        DEVICE,
        station.registered_at + SignedDuration::from_secs(20),
        DEVICE_SEED,
    )
}

fn now(station: &Station) -> Timestamp {
    station.registered_at + SignedDuration::from_secs(25)
}

#[test]
fn successor_source_uses_real_service_history_and_the_original_commit_window() {
    use arkret_identity::account_device_signer_evidence::verify_owner_transfer_successor_evidence;
    use arkret_models_crypto::realm_owner_transfer::{
        RealmOwnerTransferAcceptanceIntent, RealmOwnerTransferPatch,
        RealmOwnerTransferUnsignedPayload,
    };
    let c = station(144, "successor.example");
    let a = station(145, "author.example");
    let realm = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [146; 32]));
    let intent = RealmOwnerTransferAcceptanceIntent {
        scope_ref: ScopeRef::Realm { realm_id: realm },
        actor_id: ActorId::account(account(&a)),
        payload_without_successor_acceptance: RealmOwnerTransferUnsignedPayload {
            expected_state_digest: arkret_wire::Hash::new(format!("sha256:{}", "17".repeat(32)))
                .unwrap(),
            patch: RealmOwnerTransferPatch {
                controller_actor_id: ActorId::account(account(&c)),
            },
        },
    };
    let signature = arkret_signatures::realm_owner_transfer::sign_realm_owner_transfer_acceptance(
        &intent,
        DidUrl::new(format!("{PRINCIPAL_DID}#{DEVICE}")).unwrap(),
        c.registered_at + SignedDuration::from_secs(1),
        &SigningKey::from_bytes(&DEVICE_SEED),
    )
    .unwrap();
    let entry = default_bundle(&c);
    let attested_at = c.registered_at + SignedDuration::from_secs(70);
    let expires_at = attested_at + SignedDuration::from_secs(30);
    let attestation = sign_endpoint_liveness_attestation(
        entry.endpoint_bundle_id.clone(),
        EventId::new(AUTHORIZE_EVENT).unwrap(),
        attested_at,
        expires_at,
        None,
        Some(intent.digest().unwrap()),
        c.method.clone(),
        &c.signing_key,
    )
    .unwrap();
    let evidence = AccountDeviceSignerEvidence {
        endpoint_liveness_attestation: attestation.clone(),
        service_resolution: c.service_resolution.clone(),
    };
    let commit_at = attested_at + SignedDuration::from_secs(1);
    verify_owner_transfer_successor_evidence(&evidence, &entry, &intent, &signature, commit_at)
        .unwrap();
    for (lead, expected) in [(1, true), (60_000, true), (60_001, false)] {
        assert_eq!(
            verify_owner_transfer_successor_evidence(
                &evidence,
                &entry,
                &intent,
                &signature,
                attested_at - SignedDuration::from_millis(lead)
            )
            .is_ok(),
            expected,
            "attestation lead {lead} ms"
        );
    }
    assert!(
        verify_owner_transfer_successor_evidence(
            &evidence, &entry, &intent, &signature, expires_at
        )
        .is_err()
    );
    // A historical audit at its actual original Commit is valid even when
    // today's new-admission observation would have expired.
    verify_owner_transfer_successor_evidence(&evidence, &entry, &intent, &signature, commit_at)
        .unwrap();
    let mut changed = evidence.clone();
    changed
        .endpoint_liveness_attestation
        .owner_transfer_acceptance_intent_digest = None;
    assert!(
        verify_owner_transfer_successor_evidence(&changed, &entry, &intent, &signature, commit_at)
            .is_err()
    );
    let mut changed = evidence.clone();
    changed.service_resolution = a.service_resolution;
    assert!(
        verify_owner_transfer_successor_evidence(&changed, &entry, &intent, &signature, commit_at)
            .is_err()
    );
    let wrong = arkret_signatures::realm_owner_transfer::sign_realm_owner_transfer_acceptance(
        &intent,
        signature.verification_method.clone(),
        signature.created_at,
        &SigningKey::from_bytes(&[147; 32]),
    )
    .unwrap();
    assert!(
        verify_owner_transfer_successor_evidence(&evidence, &entry, &intent, &wrong, commit_at)
            .is_err()
    );
    let mut over_window = attestation;
    over_window.expires_at += SignedDuration::from_millis(1);
    let mut changed = evidence;
    changed.endpoint_liveness_attestation = sign_raw(over_window, &c.method, &c.signing_key);
    assert!(
        verify_owner_transfer_successor_evidence(&changed, &entry, &intent, &signature, commit_at)
            .is_err()
    );
}

fn rejection(
    resolution: &arkret_models_identity::AuthenticatedServiceResolution,
    entry: &EndpointAuthBundleEntry,
    evidence: &ForwardAccountDeviceSignerEvidence,
    event: &Event,
    source: &DidCoreId,
    now: Timestamp,
) -> Option<ErrorCode> {
    let bundles = std::slice::from_ref(entry);
    verify_forwarded_account_device_producer(
        (evidence, std::slice::from_ref(resolution), bundles),
        event,
        source,
        &destination(),
        &body_digest_for_event(event, bundles),
        DigestSuite::Sha256,
        now,
    )
    .unwrap_err()
    .error_code()
}

#[test]
fn complete_signed_root_verifies_current_and_historical_use() {
    let (root, entry, account_id, device_id) = signed_root();
    let attestation = &root.endpoint_liveness_attestation;
    for (lead_ms, accepted) in [(60_000, true), (60_001, false)] {
        let cut = attestation.attested_at - SignedDuration::from_millis(lead_ms);
        assert_eq!(
            verify_current_account_device_signer_evidence_with_bundle(
                &root,
                &entry,
                &account_id,
                &device_id,
                cut
            )
            .is_ok(),
            accepted
        );
    }
    verify_current_account_device_signer_evidence_with_bundle(
        &root,
        &entry,
        &account_id,
        &device_id,
        attestation.attested_at + SignedDuration::from_secs(1),
    )
    .unwrap();
    assert!(
        verify_current_account_device_signer_evidence_with_bundle(
            &root,
            &entry,
            &account_id,
            &device_id,
            attestation.expires_at,
        )
        .is_err()
    );
    verify_historical_account_device_signer_evidence(&root, &account_id, &device_id).unwrap();
    verify_historical_account_device_signer_evidence_with_bundle(
        &root,
        &entry,
        &account_id,
        &device_id,
    )
    .unwrap();

    let mut wrong_ref_preimage = root.clone();
    wrong_ref_preimage.service_resolution.service_kind = "media".into();
    assert!(
        !wrong_ref_preimage
            .matches_ref(&root.signer_evidence_ref().unwrap())
            .unwrap()
    );
    let wrong_bundle = bundle_entry_for(
        account_id.clone(),
        device_id.clone(),
        DEVICE_SEED,
        2,
        attestation.attested_at - SignedDuration::from_secs(10),
        None,
    );
    assert!(
        verify_historical_account_device_signer_evidence_with_bundle(
            &root,
            &wrong_bundle,
            &account_id,
            &device_id,
        )
        .is_err()
    );
    let mut wrong_service = root;
    wrong_service.service_resolution.service_id =
        DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert!(
        verify_historical_account_device_signer_evidence(&wrong_service, &account_id, &device_id)
            .is_err()
    );
}

#[test]
fn fresh_forwarded_evidence_admits_the_human_device_producer() {
    let station = station(74, "station.example");
    let (evidence, entry) = evidence_with(&station, |_, _| {});
    let event = human_event(&station);
    let bundles = std::slice::from_ref(&entry);
    let (producer, recovered) = verify_forwarded_account_device_producer(
        (
            &evidence,
            std::slice::from_ref(&station.service_resolution),
            bundles,
        ),
        &event,
        &station.service_id,
        &destination(),
        &body_digest_for_event(&event, bundles),
        DigestSuite::Sha256,
        now(&station),
    )
    .unwrap();
    assert_eq!(producer.account_id, account(&station));
    assert_eq!(producer.device_id.as_str(), DEVICE);
    assert_eq!(recovered.projection.authorized_device_generation, 1);
}

#[test]
fn source_station_and_attestation_signature_bind_the_origin() {
    let station = station(74, "station.example");
    let (evidence, entry) = evidence_with(&station, |_, _| {});
    let event = human_event(&station);
    let now = now(&station);

    // Step 1: the authenticated peer is not the Account Station.
    let other = DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &evidence,
            &event,
            &other,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );

    // Step 2: attestation signed by a key the Station never published.
    let rogue = SigningKey::from_bytes(&[9; 32]);
    let mut forged = evidence.clone();
    forged.endpoint_liveness_attestation = sign_raw(
        liveness_for_bundle(&station, &entry),
        &station.method,
        &rogue,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &forged,
            &event,
            &station.service_id,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );

    // Step 2: attestation signed by another Station's registered key.
    let foreign = self::station(75, "foreign.example");
    let mut foreign_signed = evidence.clone();
    foreign_signed.endpoint_liveness_attestation = sign_raw(
        liveness_for_bundle(&station, &entry),
        &foreign.method,
        &foreign.signing_key,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &foreign_signed,
            &event,
            &station.service_id,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );

    // Step 2: the carried Service history belongs to another Station.
    assert_eq!(
        rejection(
            &foreign.service_resolution,
            &entry,
            &evidence,
            &event,
            &station.service_id,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );

    // Step 2: the Service history does not yet contain the method at attested_at.
    let before_entry = bundle_entry_for(
        account(&station),
        DeviceId::new(DEVICE).unwrap(),
        DEVICE_SEED,
        1,
        station.registered_at - SignedDuration::from_secs(5),
        None,
    );
    let before_registration = evidence_for_bundle(&station, &before_entry, |att, auth| {
        att.attested_at = station.registered_at - SignedDuration::from_secs(1);
        att.expires_at = att.attested_at + SignedDuration::from_secs(30);
        auth.accepted_at = before_entry.bundle.generation_entries[0]
            .certificate
            .issued_at;
    });
    assert_eq!(
        rejection(
            &station.service_resolution,
            &before_entry,
            &before_registration,
            &event,
            &station.service_id,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );

    // Step 2: any altered attested member breaks the Station signature.
    let mut tampered = evidence;
    tampered.endpoint_liveness_attestation.expires_at += SignedDuration::from_secs(1);
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &tampered,
            &event,
            &station.service_id,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );
}

#[test]
fn stale_or_out_of_window_evidence_is_unauthorized() {
    let station = station(74, "station.example");
    let (evidence, entry) = evidence_with(&station, |_, _| {});
    let event = human_event(&station);

    // Step 3: the liveness attestation deadline has passed (`G_now >= expires_at`).
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &evidence,
            &event,
            &station.service_id,
            evidence.endpoint_liveness_attestation.expires_at
        ),
        Some(ErrorCode::DeviceUnauthorized)
    );

    // Step 3b: `attested_at > G_now + 60s` clock skew fails closed.
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &evidence,
            &event,
            &station.service_id,
            evidence.endpoint_liveness_attestation.attested_at
                - SignedDuration::from_secs(60)
                - SignedDuration::from_millis(1),
        ),
        Some(ErrorCode::DeviceUnauthorized)
    );

    // Step 4: the original window does not yet cover the Event.
    let early_event = device_event(
        ActorId::account(account(&station)),
        DEVICE,
        station.registered_at - SignedDuration::from_secs(1),
        DEVICE_SEED,
    );
    let (early_evidence, early_entry) = evidence_with(&station, |_, auth| {
        auth.event_id = early_event.event_id.clone();
    });
    let mut early_evidence = early_evidence;
    early_evidence.event_authorization.forward_body_digest =
        body_digest_for_event(&early_event, std::slice::from_ref(&early_entry));
    assert_eq!(
        rejection(
            &station.service_resolution,
            &early_entry,
            &early_evidence,
            &early_event,
            &station.service_id,
            now(&station)
        ),
        Some(ErrorCode::DeviceUnauthorized)
    );

    // Step 4: the capability certificate expires before the Event was created (`expires_at <=
    // min_chain_cert_expires_at`).
    let short_cap_entry = bundle_entry_for(
        account(&station),
        DeviceId::new(DEVICE).unwrap(),
        DEVICE_SEED,
        1,
        station.registered_at,
        Some(station.registered_at + SignedDuration::from_secs(18)),
    );
    let ended = evidence_for_bundle(&station, &short_cap_entry, |att, _| {
        att.expires_at = station.registered_at + SignedDuration::from_secs(18);
    });
    assert_eq!(
        rejection(
            &station.service_resolution,
            &short_cap_entry,
            &ended,
            &event,
            &station.service_id,
            station.registered_at + SignedDuration::from_secs(15),
        ),
        Some(ErrorCode::DeviceUnauthorized)
    );

    // Step 4b: an attestation whose `expires_at` exceeds `min_chain_cert_expires_at` is rejected.
    let exceeds_cap = evidence_for_bundle(&station, &short_cap_entry, |att, _| {
        att.expires_at = station.registered_at + SignedDuration::from_secs(25);
    });
    assert_eq!(
        rejection(
            &station.service_resolution,
            &short_cap_entry,
            &exceeds_cap,
            &event,
            &station.service_id,
            station.registered_at + SignedDuration::from_secs(15),
        ),
        Some(ErrorCode::SignatureInvalid)
    );
}

#[test]
fn attested_device_must_be_the_producer_and_verify_its_proof() {
    let station = station(74, "station.example");
    let (evidence, entry) = evidence_with(&station, |_, _| {});
    let now = now(&station);

    // Step 5: the proof fragment names another device.
    let other_device = device_event(
        ActorId::account(account(&station)),
        "ak:device:0196419b-0000-7000-8000-000000000002",
        station.registered_at + SignedDuration::from_secs(20),
        DEVICE_SEED,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &evidence,
            &other_device,
            &station.service_id,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );

    // Step 5: the producer is another Account of the same Station.
    let other_account = device_event(
        ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mkother").unwrap(),
            station.service_id.clone(),
        )),
        DEVICE,
        station.registered_at + SignedDuration::from_secs(20),
        DEVICE_SEED,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &evidence,
            &other_account,
            &station.service_id,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );

    // Step 5: the producer proof was made by a key other than the attested one.
    let other_key = device_event(
        ActorId::account(account(&station)),
        DEVICE,
        station.registered_at + SignedDuration::from_secs(20),
        [8; 32],
    );
    let mut other_key_evidence = evidence;
    other_key_evidence.event_authorization.event_id = other_key.event_id.clone();
    other_key_evidence.event_authorization.forward_body_digest =
        body_digest_for_event(&other_key, std::slice::from_ref(&entry));
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &other_key_evidence,
            &other_key,
            &station.service_id,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );
}

#[test]
fn non_device_producer_has_no_forwarded_evidence_to_verify() {
    let station = station(74, "station.example");
    let (evidence, entry) = evidence_with(&station, |_, _| {});
    let service_actor = device_event(
        ActorId::service(station.service_id.clone()),
        DEVICE,
        station.registered_at + SignedDuration::from_secs(20),
        DEVICE_SEED,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &evidence,
            &service_actor,
            &station.service_id,
            now(&station)
        ),
        Some(ErrorCode::SchemaViolation)
    );
    let agent_key = device_event(
        ActorId::account(account(&station)),
        "agent-runtime-1",
        station.registered_at + SignedDuration::from_secs(20),
        DEVICE_SEED,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
            &entry,
            &evidence,
            &agent_key,
            &station.service_id,
            now(&station)
        ),
        Some(ErrorCode::SchemaViolation)
    );
}

#[test]
fn forward_original_source_fact_is_not_the_target_and_binds_destination_and_body() {
    use arkret_identity::account_device_signer_evidence::{
        verify_forwarded_account_device_signer_fact,
        verify_historical_account_device_event_signature,
    };
    let station = station(74, "station.example");
    let event = human_event(&station);
    let (evidence, entry) = evidence_with(&station, |_, _| {});
    let bundles = std::slice::from_ref(&entry);
    let verify = |evidence: &ForwardAccountDeviceSignerEvidence,
                  destination: &DidCoreId,
                  digest: &arkret_wire::Hash| {
        verify_forwarded_account_device_signer_fact(
            (
                evidence,
                std::slice::from_ref(&station.service_resolution),
                bundles,
            ),
            &event,
            &station.service_id,
            destination,
            digest,
            DigestSuite::Sha256,
            now(&station),
        )
    };
    let expected_digest = body_digest_for_event(&event, bundles);
    let fact = verify(&evidence, &destination(), &expected_digest)
        .unwrap()
        .into_fact();
    assert_ne!(fact.event_id, fact.key.authorization_ref.event_id);
    assert_eq!(fact.accepted_at, station.registered_at);
    assert_ne!(fact.accepted_at, event.created_at);
    assert_ne!(
        fact.accepted_at,
        evidence.endpoint_liveness_attestation.attested_at
    );
    verify_historical_account_device_event_signature(&event, &fact, DigestSuite::Sha256).unwrap();
    assert!(verify(&evidence, &station.service_id, &expected_digest).is_err());
    let other_digest = arkret_wire::Hash::new(
        arkret_canonical::canonical_sha256(&json!({"different":true})).unwrap(),
    )
    .unwrap();
    assert!(verify(&evidence, &destination(), &other_digest).is_err());
    let mut wrong_key = fact.clone();
    wrong_key.key.public_key_base64url = Base64UrlString::new(arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes(),
    ))
    .unwrap();
    assert!(
        verify_historical_account_device_event_signature(&event, &wrong_key, DigestSuite::Sha256)
            .is_err()
    );

    let alternate = evidence_for_bundle(&station, &entry, |_, auth| {
        auth.revision.stream_position += 1;
        auth.revision.commit_id = arkret_wire::StreamCommitId::from_digest([93; 32]);
    });
    let alternate_fact = verify(&alternate, &destination(), &expected_digest)
        .unwrap()
        .into_fact();
    assert_eq!(
        fact.key.public_key_base64url,
        alternate_fact.key.public_key_base64url
    );
    assert_ne!(fact.digest().unwrap(), alternate_fact.digest().unwrap());

    // EndpointLivenessAttestation itself stays closed and forbids `event_authorization`.
    let mut directory = serde_json::to_value(&evidence.endpoint_liveness_attestation).unwrap();
    directory["event_authorization"] = serde_json::to_value(&evidence.event_authorization).unwrap();
    assert!(serde_json::from_value::<EndpointLivenessAttestation>(directory).is_err());

    // The signed body digest covers the actual typed peer wrapper, excluding only its evidence.
    use arkret_models_kernel::authority_commit::{
        AuthorityForwardBranch, PeerAuthorityForwardEventRequestBody, authority_forward_body_digest,
    };
    let mut body = PeerAuthorityForwardEventRequestBody {
        endpoint_auth_bundles: vec![entry.clone()],
        service_resolutions: vec![station.service_resolution.clone()],
        branch: AuthorityForwardBranch::AuthorityForward,
        session_anchor_at: None,
        event_submission: arkret_wire::EventAdmissionSubmission::new(event.clone()),
        mls_group_state_material: None,
        content_backup_sources: None,
        producer_device_evidence: Some(evidence),
        producer_agent_evidence: None,
        successor_device_evidence: None,
    };
    let actual_body_digest = authority_forward_body_digest(&body).unwrap();
    let actual_evidence = evidence_for_bundle(&station, &entry, |_, auth| {
        auth.forward_body_digest = actual_body_digest.clone();
    });
    body.producer_device_evidence = Some(actual_evidence.clone());
    assert_eq!(
        authority_forward_body_digest(&body).unwrap(),
        actual_body_digest
    );
    body.validate().unwrap();
    verify(&actual_evidence, &destination(), &actual_body_digest).unwrap();
    let reopened: PeerAuthorityForwardEventRequestBody =
        serde_json::from_value(serde_json::to_value(&body).unwrap()).unwrap();
    assert_eq!(
        authority_forward_body_digest(&reopened).unwrap(),
        actual_body_digest
    );
    let mut replaced = serde_json::to_value(&body).unwrap();
    replaced["event_submission"]["event"]["payload"]["different"] = json!(true);
    let replaced_digest = authority_forward_body_digest(&replaced).unwrap();
    assert_ne!(replaced_digest, actual_body_digest);
    assert!(verify(&actual_evidence, &destination(), &replaced_digest).is_err());
}

#[test]
fn compensated_membership_uses_the_executor_key_frozen_by_governance() {
    use arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature;
    use arkret_models_kernel::authority_commit::MembershipCompensationFederationSubmission;
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let original = fixture["compensation_replica"]["replica"].clone();
    let verify = |value| {
        let replica: MembershipCompensationFederationSubmission =
            serde_json::from_value(value).unwrap();
        let item = replica.committed_event;
        let event = &item.event_submission.event;
        verify_historical_producer_event_signature(
            event,
            item.producer_signer_fact.as_ref().unwrap(),
            event.event_id.digest_suite_code().digest_suite(),
        )
    };
    verify(original.clone()).unwrap();
    let mut wrong = original;
    wrong["committed_event"]["producer_signer_fact"]["executor_signer_fact"]["public_key_base64url"] =
        serde_json::json!(arkret_canonical::base64url_encode(
            ed25519_dalek::SigningKey::from_bytes(&[95; 32])
                .verifying_key()
                .to_bytes()
        ));
    assert!(verify(wrong).is_err());
}

// Exercise the cryptographic layer separately from the founding event reducer:
// all 4 events reuse ONE signed 30s EndpointLivenessAttestation while each
// carries its own per-event `event_authorization` bound to the frozen request digest.
#[test]
fn four_originals_reuse_one_liveness_signature_and_forbid_permuted_event_authorizations() {
    use arkret_models_kernel::authority_commit::authority_forward_body_digest;
    let station = station(74, "station.example");
    let entry = default_bundle(&station);
    let bundles = std::slice::from_ref(&entry);
    let originals = [20, 21, 22, 23].map(|seconds| {
        device_event(
            ActorId::account(account(&station)),
            DEVICE,
            station.registered_at + SignedDuration::from_secs(seconds),
            DEVICE_SEED,
        )
    });
    let submissions = originals
        .clone()
        .map(arkret_wire::EventAdmissionSubmission::new);
    let rows = std::slice::from_ref(&station.service_resolution);
    let body = serde_json::json!({
        "submission_kind":"authority_forward",
        "service_resolutions":rows,
        "endpoint_auth_bundles":bundles,
        "direct_conversation_founding_forward":{"unit":{"unit_kind":"direct_conversation_founding","events":submissions}}
    });
    let digest = authority_forward_body_digest(&body).unwrap();
    let shared_liveness = sign_raw(
        liveness_for_bundle(&station, &entry),
        &station.method,
        &station.signing_key,
    );
    let evidences = originals.each_ref().map(|event| {
        let mut auth = default_event_authorization(&station, &entry, event);
        auth.forward_body_digest = digest.clone();
        ForwardAccountDeviceSignerEvidence {
            endpoint_liveness_attestation: shared_liveness.clone(),
            service_resolution_index: 0,
            event_authorization: auth,
        }
    });
    assert_eq!(
        evidences[0].endpoint_liveness_attestation,
        evidences[3].endpoint_liveness_attestation
    );
    let verify = |proofs: &[ForwardAccountDeviceSignerEvidence; 4], digest: &arkret_wire::Hash| {
        originals.iter().zip(proofs).try_for_each(|(event, proof)| {
            verify_forwarded_account_device_producer(
                (proof, rows, bundles),
                event,
                &station.service_id,
                &destination(),
                digest,
                DigestSuite::Sha256,
                now(&station),
            )
            .map(|_| ())
        })
    };
    verify(&evidences, &digest).unwrap();
    let mut replay = evidences.clone();
    replay[2] = evidences[0].clone();
    assert!(verify(&replay, &digest).is_err());
    let mut swapped = evidences.clone();
    swapped.swap(1, 2);
    assert!(verify(&swapped, &digest).is_err());
    let mut wrong_index = evidences.clone();
    wrong_index[3].service_resolution_index = 1;
    assert!(verify(&wrong_index, &digest).is_err());
    let mut missing = body;
    missing
        .as_object_mut()
        .unwrap()
        .remove("service_resolutions");
    assert!(
        verify(
            &evidences,
            &authority_forward_body_digest(&missing).unwrap()
        )
        .is_err()
    );
}
