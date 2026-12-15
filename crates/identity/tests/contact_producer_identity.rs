#![cfg(feature = "extension-contact")]

use arkret_identity::contact_producer_identity::{
    agent_contact_identity_did, validate_agent_contact_birth_identity,
};
use arkret_models_collaboration::contact_operations::{ContactPeer, ContactProducerSigner};
use arkret_wire::{
    AccountId, ActorId, AuthorizationRef, Base64UrlString, Did, DidCoreId, DidUrl, Event, EventId,
    EventKind, RealmId, ScopeRef,
};
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde_json::json;

fn at(value: &str) -> DateTime<Utc> {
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
fn birth_pubkey_substitution_and_retired_webvh_agent_are_rejected() {
    let (event, holder, _, did) = fixture();
    let birth_pub = Base64UrlString::new(arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&[11; 32]).verifying_key().to_bytes(),
    ))
    .unwrap();
    let birth_substituted = ContactProducerSigner::direct(
        DidUrl::new(format!("{did}#runtime-1")).unwrap(),
        birth_pub.clone(),
    )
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
