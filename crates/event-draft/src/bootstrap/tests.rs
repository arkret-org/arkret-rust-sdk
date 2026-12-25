use arkret_models_identity::ResolutionCommitment;
use arkret_models_identity::handle::HandleVisibility;
use arkret_models_kernel::events_payloads::realm::{
    FoundingDeviceDescriptor, FoundingDeviceHpkeKeyAlgorithm, FoundingDeviceKeyAlgorithm,
    FoundingDeviceKeyPurpose, RealmCreatePayload, RealmPurpose,
};
use arkret_wire::{
    AccountId, ActorId, AuthorizationRef, DeviceId, Did, DidCoreId, DidUrl, Discoverability,
    EventKind, GenesisSalt, Hash, HistoryAccess, JoinRule, NonEmptyString, ProducerEventProof,
    RealmId, ScopeRef, TrustDomainId, project_did_to_core_id,
};

use super::{
    AgentPcrCreateEventInput, AgentPcrCreatePayloadInput, AgentProvisionIntentOptions,
    SelfPrincipalPcrCreateInput, build_agent_provision_intent, build_owned_agent_genesis,
    build_pcr_genesis_unit, build_self_principal_pcr_create,
};

fn realm(seed: u8) -> RealmId {
    RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [seed; 32],
    ))
}

fn principal_fixture() -> (Did, DidCoreId, DidCoreId) {
    let did = Did::new("did:webvh:z6mkfixture:users.example:alice").unwrap();
    let principal_id = project_did_to_core_id(&did).unwrap();
    let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
    (did, principal_id, station_id)
}

fn resolution(did: Did) -> ResolutionCommitment {
    ResolutionCommitment {
        did,
        method_history_head: format!("sha256:{}", "a".repeat(64)),
        version_id: "1-fixture".to_owned(),
    }
}

fn founding_device_descriptor() -> FoundingDeviceDescriptor {
    FoundingDeviceDescriptor {
        descriptor_version: 1,
        device_id: DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").unwrap(),
        device_public_key_did: arkret_wire::DidKey::new(
            "did:key:z6MkvMW3tjuvW6PqYiX8dLRNwZWyGhxe3biRDjA4ZPiBaFaJ",
        )
        .unwrap(),
        device_key_algorithm: FoundingDeviceKeyAlgorithm::Ed25519,
        device_key_purpose: FoundingDeviceKeyPurpose::EventSigningAndMlsIdentity,
        hpke_key: NonEmptyString::new("z6LSqJx82hap7xzqc4dRzHR7HFy2WCH8Nh7MtyLHwxcxwcTm").unwrap(),
        hpke_key_algorithm: FoundingDeviceHpkeKeyAlgorithm::X25519,
        algorithms: vec![NonEmptyString::new("ak.hpke_x25519_aead_chacha20poly1305.v1").unwrap()],
        founding_authorize_payload_digest: Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
    }
}

fn self_principal_input() -> SelfPrincipalPcrCreateInput {
    let (principal_did, principal_id, governance_station_id) = principal_fixture();
    SelfPrincipalPcrCreateInput {
        principal_id,
        governance_station_id,
        principal_did: principal_did.clone(),
        genesis_salt: GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        trust_domain: TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        initial_resolution: resolution(principal_did),
        founding_device_descriptor: founding_device_descriptor(),
        initial_join_rule: JoinRule::Invite,
        initial_history_access: HistoryAccess::SinceJoin,
        initial_discoverability: Discoverability::InviteOnly,
        created_at: "2026-09-16T00:00:00Z".parse().unwrap(),
    }
}

fn attach_test_proof(event: &mut arkret_wire::AuthoredEvent, verification_method: &str) {
    event.attach_proof(ProducerEventProof {
        verification_method: DidUrl::new(verification_method).unwrap(),
        created_at: event.created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some("A".repeat(86)),
    });
}

#[test]
fn self_principal_builder_emits_only_producer_content() {
    let authored = build_self_principal_pcr_create(self_principal_input()).unwrap();
    assert_eq!(authored.kind, EventKind::RealmCreate);
    assert_eq!(authored.scope_ref, ScopeRef::RealmGenesis);
    assert_eq!(
        authored.require_realm_id().unwrap(),
        RealmId::from_event_id(&authored.event_id)
    );
    assert!(authored.producer_proof.is_none());
    assert!(authored.semantic_refs.is_empty());

    let wire = serde_json::to_value(authored.event()).unwrap();
    let object = wire["payload"]["object"].as_object().unwrap();
    assert_eq!(object["purpose"], "principal_control");
    assert_eq!(
        object["governance_station_id"],
        "ak:did_core:web:station.example"
    );
}

#[test]
fn self_principal_genesis_rejects_non_event_anchors_and_raw_hpke_bytes() {
    let mut event = build_self_principal_pcr_create(self_principal_input())
        .unwrap()
        .into_event();
    event.semantic_refs.push(arkret_wire::SemanticRef::new(
        "1-method-version",
        "did_inception",
    ));
    assert!(super::validate_self_principal_pcr_create(&event, false).is_err());
    let mut input = self_principal_input();
    input.founding_device_descriptor.hpke_key =
        NonEmptyString::new("ERERERERERERERERERERERERERERERERERERERERERE").unwrap();
    assert!(build_self_principal_pcr_create(input).is_err());
}

#[test]
fn identity_creation_packaging_requires_producer_proofs() {
    let create = build_self_principal_pcr_create(self_principal_input())
        .unwrap()
        .into_event();
    let authorize = create.clone();
    assert!(build_pcr_genesis_unit(create, authorize.clone(), authorize).is_err());
}

#[test]
fn identity_creation_packages_three_signed_events_without_event_predecessors() {
    let mut create = build_self_principal_pcr_create(self_principal_input()).unwrap();
    attach_test_proof(
        &mut create,
        "did:webvh:z6mkfixture:users.example:alice#inception",
    );
    let realm_id = create.require_realm_id().unwrap();
    let actor_id = create.actor_id.clone();
    let created_at = create.created_at;
    let mut authorize = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        arkret_wire::Event {
            event_id: arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0; 32],
            ),
            kind: EventKind::DeviceAuthorize,
            scope_ref: ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            actor_id,
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            created_at,
            semantic_refs: Vec::new(),
            payload: Default::default(),
            producer_proof: None,
        },
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    attach_test_proof(
        &mut authorize,
        "did:webvh:z6mkfixture:users.example:alice#device-1",
    );

    let mut policy = authorize.event().clone();
    policy.kind = EventKind::PolicySet;
    policy.producer_proof = None;
    let mut policy = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        policy,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    attach_test_proof(
        &mut policy,
        "did:webvh:z6mkfixture:users.example:alice#device-1",
    );
    let unit = build_pcr_genesis_unit(
        create.into_event(),
        authorize.into_event(),
        policy.into_event(),
    )
    .expect("three independently signed events form the PCR genesis unit");
    assert_eq!(unit.create().require_realm_id().unwrap(), realm_id);
    for event in unit.events.iter() {
        let wire = serde_json::to_value(event).unwrap();
        assert!(wire.get("previous_commit_id").is_none());
        assert!(wire.get("previous_commit_ref").is_none());
        assert!(wire.get("stream_position").is_none());
    }
}

// Exact signed origin from the independently generated portable Agent KAT.
fn birth_proof() -> arkret_models_kernel::events_payloads::realm::BirthAnchorAssertion {
    serde_json::from_str(r#"{"signature_algorithm":"Ed25519","requested_scope_digest":"sha256:232f96e352df7180afc47378493d372edfaa4d69b6443ec61db36fbcbe9556af","signature":"Z7jh451m3uFx9SY-zz4A0AVg1NtBncs8b8_WbalCTsZK6MoxeEO79Z4U2YqvSiQ1FVZB5aO8GYXb3IPI1_N8Ag"}"#).unwrap()
}
fn agent_create_input(executed_by: ActorId) -> AgentPcrCreateEventInput {
    let agent_did = Did::new("did:key:z6MkropbstVHAtC86sssM5eC5spGBwHdYK7R98TktHjsbLSN").unwrap();
    AgentPcrCreateEventInput {
        payload: AgentPcrCreatePayloadInput {
            agent_id: project_did_to_core_id(&agent_did).unwrap(),
            governance_station_id: DidCoreId::new("ak:did_core:webvh:QmPM6m7U5jmyDZFyhKjBiaaxWYWuoG9Lxs8KkDeBzRSfVR").unwrap(),
            initial_resolution: ResolutionCommitment{did:agent_did,method_history_head:"sha256:a107217b009c0cd8c63e72378115ad43ac4eaabff4a04b9964328dfcba7dca47".into(),version_id:"synthetic-did-sha256:a107217b009c0cd8c63e72378115ad43ac4eaabff4a04b9964328dfcba7dca47".into()},
            genesis_salt: GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            trust_domain: TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
            initial_join_rule: JoinRule::Closed,
            initial_history_access: HistoryAccess::SinceJoin,
            initial_discoverability: Discoverability::Secret,
        },
        executed_by,
        created_at: "2026-09-16T00:01:00Z".parse().unwrap(),
    }
}

#[test]
fn agent_create_has_no_authority_ordering_fields() {
    let station =
        DidCoreId::new("ak:did_core:webvh:QmPM6m7U5jmyDZFyhKjBiaaxWYWuoG9Lxs8KkDeBzRSfVR").unwrap();
    let controller = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
        station.clone(),
    ));
    let input = agent_create_input(controller.clone());
    let agent_id = input.payload.agent_id.clone();
    let authored = build_owned_agent_genesis(input, birth_proof()).unwrap();
    assert_eq!(authored.scope_ref, ScopeRef::RealmGenesis);
    assert_eq!(
        authored.actor_id,
        ActorId::account(AccountId::new(agent_id, station)),
        "the control facts belong to the Agent's complete account ActorId"
    );
    assert_eq!(authored.executed_by, Some(controller));
    assert_eq!(
        authored.authorization_ref,
        Some(AuthorizationRef::new(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF).unwrap())
    );
    assert!(authored.producer_proof.is_none());
    let payload: RealmCreatePayload = serde_json::from_value(serde_json::Value::Object(
        authored.payload.clone().into_iter().collect(),
    ))
    .unwrap();
    assert_eq!(payload.object.purpose, RealmPurpose::AgentControl);
    let mut unanchored = serde_json::to_value(&payload).unwrap();
    unanchored
        .as_object_mut()
        .unwrap()
        .remove("birth_anchor_assertion");
    assert!(serde_json::from_value::<RealmCreatePayload>(unanchored).is_err());
    let mut other = payload.clone();
    other.object.purpose = RealmPurpose::PrincipalControl;
    assert!(serde_json::to_value(&other).is_err());
    let mut no_digest = serde_json::to_value(payload).unwrap();
    no_digest["birth_anchor_assertion"]
        .as_object_mut()
        .unwrap()
        .remove("requested_scope_digest");
    assert!(serde_json::from_value::<RealmCreatePayload>(no_digest).is_err());
}

#[test]
fn agent_create_refuses_a_service_executor() {
    let controller = ActorId::service(DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap());
    assert!(build_owned_agent_genesis(agent_create_input(controller), birth_proof()).is_err());
}

#[test]
fn agent_provision_intent_is_an_unordered_realm_event() {
    let controller = DidCoreId::new("ak:did_core:web:controller.example").unwrap();
    let agent = DidCoreId::new("ak:did_core:web:agent.example").unwrap();
    let intent = build_agent_provision_intent(
        &controller,
        &realm(1),
        &agent,
        &realm(2),
        "assistant",
        &Hash::new(format!("sha256:{}", "d".repeat(64))).unwrap(),
        HandleVisibility::Private,
        None,
        AgentProvisionIntentOptions {
            controller_station_id: DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            created_at: "2026-09-16T00:02:00Z".parse().unwrap(),
        },
    )
    .unwrap();
    assert_eq!(intent.kind, EventKind::AgentProvision);
    assert!(intent.semantic_refs.is_empty());
    let wire = serde_json::to_value(&intent).unwrap();
    assert!(wire.get("previous_commit_id").is_none());
    assert!(wire.get("previous_commit_ref").is_none());
    assert!(wire.get("stream_position").is_none());
}
