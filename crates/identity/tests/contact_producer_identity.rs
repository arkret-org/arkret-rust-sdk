#![cfg(feature = "extension-contact")]

use arkret_canonical::Timestamp;
use arkret_identity::contact_producer_identity::{
    agent_contact_identity_did, validate_agent_contact_birth_identity,
};
use arkret_models_collaboration::contact_operations::{ContactPeer, ContactProducerSigner};
use arkret_wire::{
    AccountId, ActorId, AuthorizationRef, Base64UrlString, Did, DidCoreId, DidUrl, Event, EventId,
    EventKind, RealmId, ScopeRef,
};
use ed25519_dalek::SigningKey;
use serde_json::json;

fn at(value: &str) -> Timestamp {
    value.parse().unwrap()
}

fn birth_did(seed: u8) -> Did {
    let mb = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        &SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    );
    Did::new(format!("did:key:{mb}")).unwrap()
}

fn fixture() -> (Event, ContactPeer, ContactProducerSigner, Did) {
    let controller = AccountId::new(
        DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let did = birth_did(11);
    let realm = RealmId::new("ak:realm:AZbOMvW-csKhom4LhjgFr2cuYB-cQ9oR21-cRX94cL9M").unwrap();
    let holder = ContactPeer::Agent {
        actor_id: ActorId::account(AccountId::new(
            arkret_wire::project_did_to_core_id(&did).unwrap(),
            controller.station_id.clone(),
        )),
        controller_account_id: controller,
    };
    let signer = ContactProducerSigner::direct(
        DidUrl::new(format!("{did}#runtime-1")).unwrap(),
        Base64UrlString::new(arkret_canonical::base64url_encode(
            SigningKey::from_bytes(&[70; 32]).verifying_key().to_bytes(),
        ))
        .unwrap(),
    )
    .unwrap();
    let event = Event {
        event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0; 32]),
        kind: EventKind::ContactRequested,
        scope_ref: ScopeRef::Realm { realm_id: realm },
        actor_id: holder.contact_actor_id(),
        executed_by: None,
        authorization_ref: None,
        applet_id: None,
        external_ref: None,
        created_at: at("2026-10-16T00:00:02Z"),
        semantic_refs: Vec::new(),
        payload: serde_json::from_value(json!({
            "peer": {
                "kind": "human",
                "account_id": {
                    "principal_id": "ak:did_core:web:peer.example",
                    "station_id": "ak:did_core:web:peer-station.example"
                }
            },
            "granted_to_peer_scopes": ["direct_message"],
            "introduction_evidence_digest": format!("sha256:{}", "a".repeat(64))
        }))
        .unwrap(),
        producer_proof: None,
    };
    (event, holder, signer, did)
}

#[test]
fn birth_did_key_authenticates_runtime_and_exact_controller_projection() {
    let (mut event, holder, signer, did) = fixture();
    assert_eq!(
        validate_agent_contact_birth_identity(&event, &holder, &signer).unwrap(),
        did
    );
    assert_eq!(
        agent_contact_identity_did(&event, &holder, &signer).unwrap(),
        did
    );
    let ContactPeer::Agent {
        controller_account_id,
        ..
    } = &holder
    else {
        panic!()
    };
    event.executed_by = Some(ActorId::account(controller_account_id.clone()));
    let auth_event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [91; 32]);
    event.authorization_ref = Some(AuthorizationRef::new(auth_event.to_string()).unwrap());
    let delegated = ContactProducerSigner::delegated(
        DidUrl::new("did:web:controller.example#device-1").unwrap(),
        signer.public_key_base64url().clone(),
        did.clone(),
    )
    .unwrap();
    assert_eq!(
        validate_agent_contact_birth_identity(&event, &holder, &delegated).unwrap(),
        did
    );
    assert!(validate_agent_contact_birth_identity(&event, &holder, &signer).is_err());

    // Retired DidUrl authorization_ref (#managed-controller) is rejected.
    event.authorization_ref =
        Some(AuthorizationRef::new("did:web:agent.example#managed-controller").unwrap());
    assert!(validate_agent_contact_birth_identity(&event, &holder, &delegated).is_err());
}

#[test]
fn birth_pubkey_substitution_and_birth_fragment_are_rejected() {
    let (event, holder, _, did) = fixture();
    let birth_pub = Base64UrlString::new(arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&[11; 32]).verifying_key().to_bytes(),
    ))
    .unwrap();
    let birth_substituted =
        ContactProducerSigner::direct(DidUrl::new(format!("{did}#runtime-1")).unwrap(), birth_pub)
            .unwrap();
    assert!(validate_agent_contact_birth_identity(&event, &holder, &birth_substituted).is_err());

    let birth_fragment = ContactProducerSigner::direct(
        DidUrl::new(format!(
            "{did}#{}",
            did.as_str().strip_prefix("did:key:").unwrap()
        ))
        .unwrap(),
        Base64UrlString::new(arkret_canonical::base64url_encode(
            SigningKey::from_bytes(&[71; 32]).verifying_key().to_bytes(),
        ))
        .unwrap(),
    )
    .unwrap();
    assert!(validate_agent_contact_birth_identity(&event, &holder, &birth_fragment).is_err());
}

#[test]
fn birth_identity_rejects_another_controller_station_or_non_realm_scope() {
    let (event, mut holder, signer, _) = fixture();
    if let ContactPeer::Agent {
        controller_account_id,
        ..
    } = &mut holder
    {
        controller_account_id.station_id =
            DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
    }
    assert!(validate_agent_contact_birth_identity(&event, &holder, &signer).is_err());

    let (mut event, holder, signer, _) = fixture();
    event.scope_ref = ScopeRef::RealmGenesis;
    assert!(validate_agent_contact_birth_identity(&event, &holder, &signer).is_err());
}

struct NoPublicHistory;

impl arkret_identity::AuthorityDidHistoryResolver for NoPublicHistory {
    fn resolve_complete_history(
        &self,
        did: &Did,
    ) -> Result<
        arkret_models_identity::IdentityLogListResponseBody,
        arkret_identity::AuthorityHistoryUnavailable,
    > {
        panic!("Contact Agent must never resolve public history for {did}")
    }
}

#[test]
fn agent_identity_never_resolves_public_history_and_rejects_even_matching_webvh_accounts() {
    use arkret_identity::contact_authorization::verify_contact_agent_identity;

    let (mut event, mut holder, signer, did) = fixture();
    let accepted = verify_contact_agent_identity(&event, &holder, &did, &NoPublicHistory).unwrap();
    assert_eq!(accepted.did(), &did);
    assert_eq!(accepted.event_id(), &event.event_id);

    let retired =
        Did::new("did:webvh:QmNeYrZsfRc7rMmasMWDoLP2hSbzSK2pf867qHFc8mmcNC:alice.example").unwrap();
    let ContactPeer::Agent {
        actor_id,
        controller_account_id,
    } = &mut holder
    else {
        unreachable!()
    };
    *actor_id = ActorId::account(AccountId::new(
        arkret_wire::project_did_to_core_id(&retired).unwrap(),
        controller_account_id.station_id.clone(),
    ));
    event.actor_id = actor_id.clone();
    let issuer = controller_account_id.clone();
    let direct = ContactProducerSigner::direct(
        DidUrl::new(format!("{retired}#runtime-1")).unwrap(),
        signer.public_key_base64url().clone(),
    )
    .unwrap();
    assert!(verify_contact_agent_identity(&event, &holder, &retired, &NoPublicHistory).is_err());
    assert!(validate_agent_contact_birth_identity(&event, &holder, &direct).is_err());
    event.executed_by = Some(ActorId::account(issuer));
    event.authorization_ref = Some(
        AuthorizationRef::new(
            EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [91; 32]).to_string(),
        )
        .unwrap(),
    );
    let delegated = ContactProducerSigner::delegated(
        DidUrl::new("did:web:controller.example#device-1").unwrap(),
        signer.public_key_base64url().clone(),
        retired.clone(),
    )
    .unwrap();
    assert!(verify_contact_agent_identity(&event, &holder, &retired, &NoPublicHistory).is_err());
    assert!(validate_agent_contact_birth_identity(&event, &holder, &delegated).is_err());
}

#[test]
fn original_signatures_require_the_frozen_runtime_or_controller_device_key() {
    use arkret_canonical::DigestSuite;
    use arkret_identity::contact_authorization::verify_contact_event_producer;
    use arkret_test_kit::keys::seeded_signer_for_seed;
    use arkret_test_kit::sign_verifiable_event;
    let suite = DigestSuite::Sha256;
    for delegated in [false, true] {
        let (mut event, holder, runtime, did) = fixture();
        let ContactPeer::Agent {
            controller_account_id,
            ..
        } = &holder
        else {
            unreachable!()
        };
        let (principal, method, seed) = if delegated {
            event.executed_by = Some(ActorId::account(controller_account_id.clone()));
            event.authorization_ref = Some(
                AuthorizationRef::new(EventId::from_digest(suite, [91; 32]).to_string()).unwrap(),
            );
            (
                Did::new("did:web:controller.example").unwrap(),
                DidUrl::new("did:web:controller.example#device-1").unwrap(),
                71,
            )
        } else {
            (did.clone(), runtime.verification_method().clone(), 70)
        };
        let descriptor = |seed| {
            let public = Base64UrlString::new(arkret_canonical::base64url_encode(
                SigningKey::from_bytes(&[seed; 32])
                    .verifying_key()
                    .to_bytes(),
            ))
            .unwrap();
            if delegated {
                ContactProducerSigner::delegated(method.clone(), public, did.clone()).unwrap()
            } else {
                ContactProducerSigner::direct(method.clone(), public).unwrap()
            }
        };
        if !delegated {
            // Even a valid signature made by the birth key cannot stand in for
            // the runtime key at a runtime-looking verification method.
            let birth = seeded_signer_for_seed([11; 32], did.clone(), method.clone());
            let signed = sign_verifiable_event(event.clone(), &birth, suite)
                .unwrap()
                .expect_verifiable();
            let error = verify_contact_event_producer(&signed, &holder, &descriptor(11), suite)
                .unwrap_err();
            assert!(error.to_string().contains("birth public key"), "{error}");
        }
        let key = seeded_signer_for_seed([seed; 32], principal, method.clone());
        let original = sign_verifiable_event(event, &key, suite)
            .unwrap()
            .expect_verifiable();
        verify_contact_event_producer(&original, &holder, &descriptor(seed), suite).unwrap();
        assert!(verify_contact_event_producer(&original, &holder, &descriptor(72), suite).is_err());
        let mut changed = original.clone();
        changed.created_at = at("2026-10-16T00:00:03Z");
        assert!(
            verify_contact_event_producer(&changed, &holder, &descriptor(seed), suite).is_err()
        );
    }
}
