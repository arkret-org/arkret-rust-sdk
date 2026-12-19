use arkret_canonical::{DigestSuite, Timestamp};
use arkret_identity::account_device_signer_evidence::{
    verify_current_account_device_signer_evidence, verify_forwarded_account_device_producer,
    verify_historical_account_device_signer_evidence,
};
use arkret_identity::build_authenticated_webvh_service_resolution;
use arkret_models_crypto::{
    AccountDeviceEventAuthorization, DeviceAuthorizationWindow, DeviceProjectionAttestationCore,
    DeviceStatus, ForwardDeviceProjectionAttestation, ForwardDeviceProjectionAttestationCore,
};
use arkret_models_identity::service_identity::{CanonicalServiceUrl, ServiceRegistrationKey};
use arkret_models_identity::{AccountDeviceSignerEvidence, ForwardAccountDeviceSignerEvidence};
use arkret_signatures::device_projection::sign_device_projection_attestation;
use arkret_signatures::webvh::{
    ServiceRegistrationInceptionInput, prepare_service_registration_inception,
};
use arkret_signatures::{
    Ed25519DetachedJwsSigner, SignEventOptions, sign_ed25519_detached_jws, sign_event,
};
use arkret_wire::{
    AccountId, ActorId, AuthoredEvent, DeviceId, Did, DidCoreId, DidKey, DidUrl, ErrorCode, Event,
    EventId, NonEmptyString, ProtocolSignature, RealmId, ScopeRef, ServiceKind,
};
use ed25519_dalek::SigningKey;
use jiff::SignedDuration;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::json;

const DEVICE: &str = "ak:device:0196419b-0000-7000-8000-000000000001";
const PRINCIPAL_DID: &str = "did:webvh:z6mkfixture:alice.example";
const DEVICE_SEED: [u8; 32] = [7; 32];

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

fn device_key_did() -> DidKey {
    let public = SigningKey::from_bytes(&DEVICE_SEED)
        .verifying_key()
        .to_bytes();
    DidKey::new(format!(
        "did:key:{}",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(&public)
    ))
    .unwrap()
}

fn account(station: &Station) -> AccountId {
    AccountId::new(
        arkret_wire::project_did_to_core_id(&Did::new(PRINCIPAL_DID).unwrap()).unwrap(),
        station.service_id.clone(),
    )
}

fn core(station: &Station) -> DeviceProjectionAttestationCore {
    let attested_at = station.registered_at + SignedDuration::from_secs(10);
    DeviceProjectionAttestationCore {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId::new(format!(
            "ak:endpoint_bundle:sha256:{}",
            "c".repeat(64)
        ))
        .unwrap(),
        account_id: account(station),
        device_id: DeviceId::new(DEVICE).unwrap(),
        device_signing_key_did: device_key_did(),
        hpke_key: NonEmptyString::new("hpke-1").unwrap(),
        device_authorize_event_id: EventId::new(
            "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e",
        )
        .unwrap(),
        authorized_device_generation: 1,
        device_status: DeviceStatus::Active,
        authorization_window: DeviceAuthorizationWindow {
            not_before: station.registered_at,
            expires_at: None,
        },
        attested_at,
        expires_at: attested_at + SignedDuration::from_mins(5),

        owner_transfer_acceptance_intent_digest: None,
    }
}

/// Sign any attestation core with the Station key, bypassing the producer-side
/// guards so a verifier can be fed what a compromised or buggy origin emits.
fn destination() -> DidCoreId {
    DidCoreId::new("ak:did_core:web:governor.example").unwrap()
}
fn body_digest_for_event(event: &Event) -> arkret_wire::Hash {
    use arkret_models_kernel::authority_commit::{
        AuthorityForwardBranch, PeerAuthorityForwardEventRequestBody, authority_forward_body_digest,
    };
    // Evidence is inserted after signing; the sole body preimage excludes exactly that field.
    authority_forward_body_digest(&PeerAuthorityForwardEventRequestBody {
        endpoint_auth_bundles: Vec::new(),
        service_resolutions: vec![],
        branch: AuthorityForwardBranch::AuthorityForward,
        event_submission: arkret_wire::EventAdmissionSubmission::new(event.clone()),
        mls_group_state_material: None,
        content_backup_sources: None,
        producer_device_evidence: None,
        producer_agent_evidence: None,

        successor_device_evidence: None,
    })
    .unwrap()
}

fn forward_core(station: &Station) -> ForwardDeviceProjectionAttestationCore {
    let directory = core(station);
    let mut value = serde_json::to_value(&directory).unwrap();
    let authorization_ref = arkret_wire::CommittedEventRef {
        event_id: directory.device_authorize_event_id,
        commit_id: arkret_wire::StreamCommitId::from_digest([91; 32]),
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [92; 32])),
        },
        stream_position: 3,
    };
    value["event_authorization"] = serde_json::to_value(AccountDeviceEventAuthorization {
        event_id: human_event(station).event_id,
        verification_method: DidUrl::new(format!("{PRINCIPAL_DID}#{DEVICE}")).unwrap(),
        destination_service_id: destination(),
        forward_body_digest: body_digest_for_event(&human_event(station)),
        revision: arkret_wire::CurrentRevision {
            commit_id: authorization_ref.commit_id.clone(),
            stream_position: 3,
        },
        authorization_ref,
        governance_generation: 0,
        accepted_at: station.registered_at,
    })
    .unwrap();
    serde_json::from_value(value).unwrap()
}

fn sign_raw(
    core: ForwardDeviceProjectionAttestationCore,
    method: &DidUrl,
    key: &SigningKey,
) -> ForwardDeviceProjectionAttestation {
    let mut attestation = ForwardDeviceProjectionAttestation {
        proof: ProtocolSignature {
            verification_method: method.clone(),
            created_at: core.attested_at,
            jws: "eyJhbGciOiJFZDI1NTE5In0..AA".to_owned(),
        },
        attestation: core,
    };
    attestation.proof.jws =
        sign_ed25519_detached_jws(key, &attestation.proof_signing_bytes().unwrap()).unwrap();
    attestation
}

fn evidence_with(
    station: &Station,
    edit: impl FnOnce(&mut ForwardDeviceProjectionAttestationCore),
) -> ForwardAccountDeviceSignerEvidence {
    let mut core = forward_core(station);
    edit(&mut core);
    ForwardAccountDeviceSignerEvidence {
        device_projection_attestation: sign_raw(core, &station.method, &station.signing_key),
        service_resolution_index: 0,
    }
}

fn signed_root() -> AccountDeviceSignerEvidence {
    let station = station(74, "station.example");
    let attestation = sign_device_projection_attestation(
        core(&station),
        station.method.clone(),
        &station.signing_key,
    )
    .unwrap();
    AccountDeviceSignerEvidence {
        device_projection_attestation: attestation,
        service_resolution: station.service_resolution,
    }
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
        station.registered_at + SignedDuration::from_secs(30),
        DEVICE_SEED,
    )
}

fn now(station: &Station) -> Timestamp {
    station.registered_at + SignedDuration::from_mins(1)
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
    let mut core = core(&c);
    core.expires_at = core.attested_at + SignedDuration::from_secs(30);
    core.owner_transfer_acceptance_intent_digest = Some(intent.digest().unwrap());
    let evidence = AccountDeviceSignerEvidence {
        device_projection_attestation: sign_device_projection_attestation(
            core.clone(),
            c.method.clone(),
            &c.signing_key,
        )
        .unwrap(),
        service_resolution: c.service_resolution.clone(),
    };
    let commit_at = core.attested_at + SignedDuration::from_secs(1);
    verify_owner_transfer_successor_evidence(&evidence, &intent, &signature, commit_at).unwrap();
    assert!(
        verify_owner_transfer_successor_evidence(
            &evidence,
            &intent,
            &signature,
            core.attested_at - SignedDuration::from_millis(1)
        )
        .is_err()
    );
    assert!(
        verify_owner_transfer_successor_evidence(&evidence, &intent, &signature, core.expires_at)
            .is_err()
    );
    // A historical audit at its actual original Commit is valid even when
    // today's new-admission observation would have expired.
    verify_owner_transfer_successor_evidence(&evidence, &intent, &signature, commit_at).unwrap();
    let mut changed = evidence.clone();
    changed
        .device_projection_attestation
        .attestation
        .owner_transfer_acceptance_intent_digest = None;
    assert!(
        verify_owner_transfer_successor_evidence(&changed, &intent, &signature, commit_at).is_err()
    );
    let mut changed = evidence.clone();
    changed.service_resolution = a.service_resolution;
    assert!(
        verify_owner_transfer_successor_evidence(&changed, &intent, &signature, commit_at).is_err()
    );
    let wrong = arkret_signatures::realm_owner_transfer::sign_realm_owner_transfer_acceptance(
        &intent,
        signature.verification_method.clone(),
        signature.created_at,
        &SigningKey::from_bytes(&[147; 32]),
    )
    .unwrap();
    assert!(
        verify_owner_transfer_successor_evidence(&evidence, &intent, &wrong, commit_at).is_err()
    );
    let mut changed = evidence;
    let mut other = core;
    other.expires_at += SignedDuration::from_millis(1);
    // Shape permits raw decoded candidates, but C and G both enforce 30s.
    let mut raw = serde_json::to_value(&changed.device_projection_attestation).unwrap();
    raw["attestation"] = serde_json::to_value(other).unwrap();
    changed.device_projection_attestation = serde_json::from_value(raw).unwrap();
    assert!(
        verify_owner_transfer_successor_evidence(&changed, &intent, &signature, commit_at).is_err()
    );
}

fn rejection(
    resolution: &arkret_models_identity::AuthenticatedServiceResolution,
    evidence: &ForwardAccountDeviceSignerEvidence,
    event: &Event,
    source: &DidCoreId,
    now: Timestamp,
) -> Option<ErrorCode> {
    verify_forwarded_account_device_producer(
        (evidence, std::slice::from_ref(resolution)),
        event,
        source,
        &destination(),
        &body_digest_for_event(event),
        DigestSuite::Sha256,
        now,
    )
    .unwrap_err()
    .error_code()
}

#[test]
fn complete_signed_root_verifies_current_and_historical_use() {
    let root = signed_root();
    let core = &root.device_projection_attestation.attestation;
    verify_current_account_device_signer_evidence(
        &root,
        &core.account_id,
        &core.device_id,
        core.attested_at + SignedDuration::from_secs(1),
    )
    .unwrap();
    assert!(
        verify_current_account_device_signer_evidence(
            &root,
            &core.account_id,
            &core.device_id,
            core.expires_at,
        )
        .is_err()
    );
    verify_historical_account_device_signer_evidence(&root, &core.account_id, &core.device_id)
        .unwrap();

    let mut wrong_ref_preimage = root.clone();
    wrong_ref_preimage.service_resolution.service_kind = "media".into();
    assert!(
        !wrong_ref_preimage
            .matches_ref(&root.signer_evidence_ref().unwrap())
            .unwrap()
    );
    let mut wrong_generation = root.clone();
    wrong_generation
        .device_projection_attestation
        .attestation
        .authorized_device_generation = 2;
    assert!(
        verify_historical_account_device_signer_evidence(
            &wrong_generation,
            &core.account_id,
            &core.device_id,
        )
        .is_err()
    );
    let mut wrong_service = root.clone();
    wrong_service.service_resolution.service_id =
        DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert!(
        verify_historical_account_device_signer_evidence(
            &wrong_service,
            &core.account_id,
            &core.device_id,
        )
        .is_err()
    );
}

#[test]
fn fresh_forwarded_evidence_admits_the_human_device_producer() {
    let station = station(74, "station.example");
    let evidence = evidence_with(&station, |_| {});
    let event = human_event(&station);
    let producer = verify_forwarded_account_device_producer(
        (&evidence, std::slice::from_ref(&station.service_resolution)),
        &event,
        &station.service_id,
        &destination(),
        &body_digest_for_event(&event),
        DigestSuite::Sha256,
        now(&station),
    )
    .unwrap();
    assert_eq!(producer.account_id, account(&station));
    assert_eq!(producer.device_id.as_str(), DEVICE);
}

#[test]
fn source_station_and_attestation_signature_bind_the_origin() {
    let station = station(74, "station.example");
    let evidence = evidence_with(&station, |_| {});
    let event = human_event(&station);
    let now = now(&station);

    // Step 1: the authenticated peer is not the Account Station.
    let other = DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert_eq!(
        rejection(&station.service_resolution, &evidence, &event, &other, now),
        Some(ErrorCode::SignatureInvalid)
    );

    // Step 2: attestation signed by a key the Station never published.
    let rogue = SigningKey::from_bytes(&[9; 32]);
    let mut forged = evidence.clone();
    forged.device_projection_attestation =
        sign_raw(forward_core(&station), &station.method, &rogue);
    assert_eq!(
        rejection(
            &station.service_resolution,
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
    foreign_signed.device_projection_attestation = sign_raw(
        forward_core(&station),
        &foreign.method,
        &foreign.signing_key,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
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
            &evidence,
            &event,
            &station.service_id,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );

    // Step 2: the Service history does not yet contain the method at attested_at.
    let before_registration = evidence_with(&station, |core| {
        core.attested_at = station.registered_at - SignedDuration::from_secs(1);
        core.authorization_window.not_before = core.attested_at;
    });
    assert_eq!(
        rejection(
            &station.service_resolution,
            &before_registration,
            &event,
            &station.service_id,
            now
        ),
        Some(ErrorCode::SignatureInvalid)
    );

    // Step 2: any altered attested member breaks the Station signature.
    let mut tampered = evidence;
    tampered
        .device_projection_attestation
        .attestation
        .expires_at += SignedDuration::from_hours(1);
    assert_eq!(
        rejection(
            &station.service_resolution,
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
    let evidence = evidence_with(&station, |_| {});
    let event = human_event(&station);
    let core = core(&station);

    // Step 3: the attestation cache deadline has passed.
    assert_eq!(
        rejection(
            &station.service_resolution,
            &evidence,
            &event,
            &station.service_id,
            core.expires_at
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
    let early_evidence = evidence_with(&station, |core| {
        core.event_authorization.event_id = early_event.event_id.clone();
        core.event_authorization.forward_body_digest = body_digest_for_event(&early_event);
    });
    assert_eq!(
        rejection(
            &station.service_resolution,
            &early_evidence,
            &early_event,
            &station.service_id,
            now(&station)
        ),
        Some(ErrorCode::DeviceUnauthorized)
    );

    // Step 4: the original window ended before the Event was created.
    let ended = evidence_with(&station, |core| {
        core.expires_at = core.attested_at + SignedDuration::from_secs(15);
        core.authorization_window.expires_at = Some(core.expires_at);
    });
    assert_eq!(
        rejection(
            &station.service_resolution,
            &ended,
            &event,
            &station.service_id,
            station.registered_at + SignedDuration::from_secs(20),
        ),
        Some(ErrorCode::DeviceUnauthorized)
    );

    // Step 4: an origin-signed cache deadline beyond the original window
    // never extends the window past now.
    let overlong = evidence_with(&station, |core| {
        core.authorization_window.expires_at =
            Some(core.attested_at + SignedDuration::from_secs(40));
    });
    verify_forwarded_account_device_producer(
        (&overlong, std::slice::from_ref(&station.service_resolution)),
        &event,
        &station.service_id,
        &destination(),
        &body_digest_for_event(&event),
        DigestSuite::Sha256,
        station.registered_at + SignedDuration::from_secs(45),
    )
    .unwrap();
    assert_eq!(
        rejection(
            &station.service_resolution,
            &overlong,
            &event,
            &station.service_id,
            station.registered_at + SignedDuration::from_secs(50),
        ),
        Some(ErrorCode::DeviceUnauthorized)
    );

    // Revoked devices cannot be signed on the active-device wire surface.
    let mut revoked = evidence.clone();
    revoked
        .device_projection_attestation
        .attestation
        .device_status = DeviceStatus::Revoked;
    assert!(
        revoked
            .device_projection_attestation
            .proof_signing_bytes()
            .is_err()
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
            &revoked,
            &event,
            &station.service_id,
            now(&station)
        ),
        Some(ErrorCode::DeviceRevoked)
    );
}

#[test]
fn attested_device_must_be_the_producer_and_verify_its_proof() {
    let station = station(74, "station.example");
    let evidence = evidence_with(&station, |_| {});
    let now = now(&station);

    // Step 5: the proof fragment names another device.
    let other_device = device_event(
        ActorId::account(account(&station)),
        "ak:device:0196419b-0000-7000-8000-000000000002",
        station.registered_at + SignedDuration::from_secs(30),
        DEVICE_SEED,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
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
        station.registered_at + SignedDuration::from_secs(30),
        DEVICE_SEED,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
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
        station.registered_at + SignedDuration::from_secs(30),
        [8; 32],
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
            &evidence,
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
    let evidence = evidence_with(&station, |_| {});
    let service_actor = device_event(
        ActorId::service(station.service_id.clone()),
        DEVICE,
        station.registered_at + SignedDuration::from_secs(30),
        DEVICE_SEED,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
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
        station.registered_at + SignedDuration::from_secs(30),
        DEVICE_SEED,
    );
    assert_eq!(
        rejection(
            &station.service_resolution,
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
    let evidence = evidence_with(&station, |_| {});
    let verify = |evidence: &ForwardAccountDeviceSignerEvidence,
                  destination: &DidCoreId,
                  digest: &arkret_wire::Hash| {
        verify_forwarded_account_device_signer_fact(
            (evidence, std::slice::from_ref(&station.service_resolution)),
            &event,
            &station.service_id,
            destination,
            digest,
            DigestSuite::Sha256,
            now(&station),
        )
    };
    let fact = verify(&evidence, &destination(), &body_digest_for_event(&event))
        .unwrap()
        .into_fact();
    assert_ne!(fact.event_id, fact.key.authorization_ref.event_id);
    assert_eq!(fact.accepted_at, station.registered_at);
    assert_ne!(fact.accepted_at, event.created_at);
    assert_ne!(
        fact.accepted_at,
        evidence
            .device_projection_attestation
            .attestation
            .attested_at
    );
    verify_historical_account_device_event_signature(&event, &fact, DigestSuite::Sha256).unwrap();
    assert!(
        verify(
            &evidence,
            &station.service_id,
            &body_digest_for_event(&event)
        )
        .is_err()
    );
    let other_digest = arkret_wire::Hash::new(
        arkret_canonical::canonical_sha256(&json!({"different":true})).unwrap(),
    )
    .unwrap();
    assert!(verify(&evidence, &destination(), &other_digest).is_err());
    let mut wrong_key = fact.clone();
    wrong_key.key.public_key_base64url =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes(),
        ))
        .unwrap();
    assert!(
        verify_historical_account_device_event_signature(&event, &wrong_key, DigestSuite::Sha256)
            .is_err()
    );
    let mut substituted = evidence.clone();
    substituted
        .device_projection_attestation
        .attestation
        .event_authorization
        .revision
        .stream_position += 1;
    assert!(verify(&substituted, &destination(), &body_digest_for_event(&event)).is_err());
    let alternate = evidence_with(&station, |core| {
        core.event_authorization.revision.stream_position += 1;
        core.event_authorization.revision.commit_id =
            arkret_wire::StreamCommitId::from_digest([93; 32]);
    });
    let alternate_fact = verify(&alternate, &destination(), &body_digest_for_event(&event))
        .unwrap()
        .into_fact();
    assert_eq!(
        fact.key.public_key_base64url,
        alternate_fact.key.public_key_base64url
    );
    assert_ne!(fact.digest().unwrap(), alternate_fact.digest().unwrap());
    let mut core_only = evidence.clone();
    let mut transcript: serde_json::Value = serde_json::from_slice(
        &core_only
            .device_projection_attestation
            .proof_signing_bytes()
            .unwrap(),
    )
    .unwrap();
    transcript["payload_digest"] = json!(
        arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(
                &core_only.device_projection_attestation.attestation
            )
            .unwrap()
        )
        .unwrap()
    );
    core_only.device_projection_attestation.proof.jws = sign_ed25519_detached_jws(
        &station.signing_key,
        &arkret_canonical::canonical_json_bytes(&transcript).unwrap(),
    )
    .unwrap();
    assert!(verify(&core_only, &destination(), &body_digest_for_event(&event)).is_err());
    let mut directory = serde_json::to_value(core(&station)).unwrap();
    directory["event_authorization"] = serde_json::to_value(
        &evidence
            .device_projection_attestation
            .attestation
            .event_authorization,
    )
    .unwrap();
    assert!(serde_json::from_value::<DeviceProjectionAttestationCore>(directory).is_err());

    // The signed body digest covers the actual typed peer wrapper, excluding only its evidence.
    use arkret_models_kernel::authority_commit::{
        AuthorityForwardBranch, PeerAuthorityForwardEventRequestBody, authority_forward_body_digest,
    };
    let mut body = PeerAuthorityForwardEventRequestBody {
        endpoint_auth_bundles: Vec::new(),
        service_resolutions: vec![station.service_resolution.clone()],
        branch: AuthorityForwardBranch::AuthorityForward,
        event_submission: arkret_wire::EventAdmissionSubmission::new(event.clone()),
        mls_group_state_material: None,
        content_backup_sources: None,
        producer_device_evidence: Some(evidence),
        producer_agent_evidence: None,

        successor_device_evidence: None,
    };
    let actual_body_digest = authority_forward_body_digest(&body).unwrap();
    let actual_evidence = evidence_with(&station, |core| {
        core.event_authorization.forward_body_digest = actual_body_digest.clone();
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
        fixture["compensation_replica"]["source_governor_public_key"].clone();
    assert!(verify(wrong).is_err());
}

// Exercise the cryptographic layer separately from the founding event reducer:
// every proof must bind one real signature and the same frozen request digest.
#[test]
fn four_originals_cannot_share_or_permute_origin_authorizations() {
    use arkret_models_kernel::authority_commit::authority_forward_body_digest;
    let station = station(74, "station.example");
    let originals = [30, 31, 32, 33].map(|seconds| {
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
        "submission_kind":"authority_forward","service_resolutions":rows,
        "direct_conversation_founding_forward":{"unit":{"unit_kind":"direct_conversation_founding","events":submissions}}
    });
    let digest = authority_forward_body_digest(&body).unwrap();
    let evidences = originals.each_ref().map(|event| {
        evidence_with(&station, |core| {
            core.event_authorization.event_id = event.event_id.clone();
            core.event_authorization.forward_body_digest = digest.clone();
        })
    });
    let verify = |proofs: &[ForwardAccountDeviceSignerEvidence; 4], digest: &arkret_wire::Hash| {
        originals.iter().zip(proofs).try_for_each(|(event, proof)| {
            verify_forwarded_account_device_producer(
                (proof, rows),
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
    let mut changed = evidences.clone();
    changed[2]
        .device_projection_attestation
        .attestation
        .event_authorization
        .accepted_at += SignedDuration::from_secs(1);
    assert!(verify(&changed, &digest).is_err());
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
