use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use arkret_canonical::Timestamp;
use arkret_keystore::{KeyBytes, KeyStore, KeyStoreError};
use arkret_models_identity::service_identity::{
    CanonicalServiceUrl, ServiceDidEndpoint, ServiceRegistrationKey, ServiceWebvhInceptionOperation,
};
use arkret_wire::{Did, DidCoreId, DidUrl, ServiceKind, project_did_to_core_id};
use rand_core::SeedableRng;

use super::{
    DidCoreIdentityBundle, DidCoreIdentityKeyRef, DidCoreIdentityState, IdentityBundleBackend,
    KeyStoreIdentityBundleBackend, LocalDidCoreIdentity, StoredDidCoreIdentity,
};

#[derive(Default)]
struct TestKeyStore {
    keys: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl KeyStore for TestKeyStore {
    fn load(&self, id: &str) -> Result<KeyBytes, KeyStoreError> {
        self.keys
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .map(KeyBytes::new)
            .ok_or_else(|| KeyStoreError::not_found(id))
    }

    fn store(&self, id: &str, key: &[u8]) -> Result<(), KeyStoreError> {
        arkret_keystore::validate_id(id)?;
        self.keys
            .lock()
            .unwrap()
            .insert(id.to_owned(), key.to_vec());
        Ok(())
    }

    fn list(&self) -> Result<Vec<String>, KeyStoreError> {
        Ok(self.keys.lock().unwrap().keys().cloned().collect())
    }

    fn delete(&self, id: &str) -> Result<(), KeyStoreError> {
        arkret_keystore::validate_id(id)?;
        self.keys.lock().unwrap().remove(id);
        Ok(())
    }
}

fn registration_key() -> ServiceRegistrationKey {
    ServiceRegistrationKey::new(
        ServiceKind::Station,
        CanonicalServiceUrl::new("https://station.example/").unwrap(),
    )
    .unwrap()
}

fn prepared_inception() -> arkret_signatures::webvh::PreparedInception {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([31; 32]);
    let endpoint = "https://station.example/".parse().unwrap();

    arkret_signatures::webvh::prepare_service_registration_inception(
        &mut rng,
        &arkret_signatures::webvh::ServiceRegistrationInceptionInput {
            provider_endpoint: &endpoint,
            registration_key: &registration_key(),
            also_known_as: &[],
            version_created_at: "2026-07-15T00:00:00Z".parse().unwrap(),
            did_key_fragment: None,
        },
    )
    .unwrap()
}

#[test]
fn native_version_time_preserves_signed_lexical_form() {
    let mut entry = prepared_inception().log_entry.clone();
    for time in [
        "2026-07-15T00:00:00Z",
        "2026-07-15T00:00:00.000Z",
        "2026-07-15T08:00:00.000000+08:00",
    ] {
        entry["versionTime"] = serde_json::json!(time);
        let operation: ServiceWebvhInceptionOperation =
            serde_json::from_value(entry.clone()).unwrap();
        assert_eq!(serde_json::to_value(operation).unwrap(), entry);
    }
    for invalid in [
        "2026-07-15T00:00:00",
        "2026-02-31T00:00:00Z",
        "2026-07-15T00:00:00+08",
        "2026-07-15T00:00:00Z[UTC]",
    ] {
        entry["versionTime"] = serde_json::json!(invalid);
        assert!(serde_json::from_value::<ServiceWebvhInceptionOperation>(entry.clone()).is_err());
    }
    assert!(
        serde_json::from_value::<arkret_canonical::Timestamp>(serde_json::json!(
            "2026-07-15T00:00:00Z"
        ))
        .is_err()
    );
}

fn inception() -> ServiceWebvhInceptionOperation {
    serde_json::from_value(prepared_inception().log_entry.clone()).unwrap()
}

fn stored_identity() -> StoredDidCoreIdentity {
    let operation = inception();
    StoredDidCoreIdentity {
        identity: LocalDidCoreIdentity {
            service_id: project_did_to_core_id(&operation.state.id).unwrap(),
            did: operation.state.id.clone(),
            registration_key: registration_key(),
            log_head_digest: operation.log_head_digest().unwrap(),
            signing_key_refs: vec![DidCoreIdentityKeyRef::new("signing-key").unwrap()],
            active_signing_key_ref: DidCoreIdentityKeyRef::new("signing-key").unwrap(),
            control_key_ref: DidCoreIdentityKeyRef::new("control-key").unwrap(),
            version_id: operation.version_id.clone(),
            last_verified_at: "2026-07-15T00:00:01.000Z".parse().unwrap(),
        },
        did_document: operation.state,
        stored_at: "2026-07-15T00:00:01.000Z".parse().unwrap(),
    }
}

#[test]
fn canonical_service_url_rejects_noncanonical_input() {
    assert!(CanonicalServiceUrl::new("HTTPS://AUTH.EXAMPLE").is_err());
    assert_eq!(
        CanonicalServiceUrl::canonicalize("HTTPS://AUTH.EXAMPLE")
            .unwrap()
            .as_str(),
        "https://auth.example/"
    );
    assert!(CanonicalServiceUrl::new("https://auth.example/?x=1").is_err());
}

#[test]
fn canonical_service_url_preserves_non_default_port() {
    assert_eq!(
        CanonicalServiceUrl::canonicalize("http://localhost:18080")
            .unwrap()
            .as_str(),
        "http://localhost:18080/"
    );
    assert!(CanonicalServiceUrl::new("http://localhost:18080/").is_ok());
}

#[test]
fn registration_key_rejects_non_identity_service_kind() {
    assert!(
        ServiceRegistrationKey::new(
            ServiceKind::MediaService,
            CanonicalServiceUrl::new("https://media.example/").unwrap()
        )
        .is_err()
    );
    let json = serde_json::json!({
        "service_kind": "media_service",
        "public_base_url": "https://media.example/"
    });
    assert!(serde_json::from_value::<ServiceRegistrationKey>(json).is_err());
}

#[test]
fn service_document_rejects_endpoints_outside_registration_context() {
    let mut operation = inception();
    operation.state.service.push(ServiceDidEndpoint {
        id: DidUrl::new(format!("{}#directory", operation.state.id)).unwrap(),
        endpoint_type: "ArkretService".to_owned(),
        service_kind: ServiceKind::DirectoryService,
        service_endpoint: CanonicalServiceUrl::new("https://directory.example/").unwrap(),
    });
    assert!(operation.validate_for(&registration_key()).is_err());
}

#[test]
fn bundle_retains_historical_did_locations_across_native_portability() {
    let prepared = prepared_inception();
    let mut stored = stored_identity();
    let scid = prepared.did.split(':').nth(2).unwrap();
    let target = format!("did:webvh:{scid}:moved.example:webvh:service");
    let mut state: serde_json::Value = serde_json::from_str(
        &serde_json::to_string(&prepared.log_entry["state"])
            .unwrap()
            .replace(&prepared.did, &target),
    )
    .unwrap();
    state["alsoKnownAs"] = serde_json::json!([prepared.did]);
    let next_key = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        ed25519_dalek::SigningKey::from_bytes(&[33; 32])
            .verifying_key()
            .as_bytes(),
    );
    let moved = arkret_signatures::webvh::prepare_webvh_relocation(
        &arkret_signatures::webvh::WebvhRelocationInput {
            current_did: &prepared.did,
            target_did: &target,
            previous_entries: std::slice::from_ref(&prepared.log_entry),
            version_created_at: "2026-07-15T00:00:02Z".parse().unwrap(),
            current_update_seed: &prepared.next_update_key_seed,
            next_update_public_key_multibase: &next_key,
            state: &state,
        },
    )
    .unwrap();
    stored.identity.log_head_digest = arkret_canonical::canonical_sha256(&moved.log_entry).unwrap();
    stored.identity.did = Did::new(target).unwrap();
    stored.identity.version_id = moved.version_id;
    stored.did_document = serde_json::from_value(state).unwrap();
    let mut bundle = DidCoreIdentityBundle {
        schema: DidCoreIdentityBundle::SCHEMA.to_owned(),
        identity: stored,
        webvh_history_entries: vec![prepared.log_entry.clone(), moved.log_entry],
        exported_at: "2026-07-15T00:00:03Z".parse().unwrap(),
    };
    bundle.validate().unwrap();
    bundle.webvh_history_entries[1]["state"]["alsoKnownAs"] = serde_json::json!([]);
    assert!(bundle.validate().is_err());
}

#[test]
fn bundle_backends_round_trip_and_reject_invalid_input() {
    let operation = inception();
    let stored = stored_identity();
    let bundle = DidCoreIdentityBundle {
        schema: DidCoreIdentityBundle::SCHEMA.to_owned(),
        identity: stored,
        webvh_history_entries: vec![serde_json::to_value(&operation).unwrap()],
        exported_at: "2026-07-15T00:00:02.000Z".parse().unwrap(),
    };
    let key = registration_key();
    let store = Arc::new(TestKeyStore::default());
    let backend =
        KeyStoreIdentityBundleBackend::new(store.clone(), "arkret:identity-bundle").unwrap();
    let directory = std::env::temp_dir().join(format!("identity-bundle-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let file = super::FileIdentityBundleBackend::new(&directory);
    let sources: [&dyn IdentityBundleBackend; 2] = [&backend, &file];
    for source in sources {
        assert!(source.load(&key).unwrap().is_none());
        source.store(&bundle).unwrap();
        assert_eq!(source.load(&key).unwrap(), Some(bundle.clone()));
    }
    let mut legacy = serde_json::to_value(&bundle).unwrap();
    assert_eq!(legacy["identity"]["identity"]["service_kind"], "station");
    assert_eq!(
        legacy["identity"]["identity"]["public_base_url"],
        "https://station.example/"
    );
    let mut wrong_head = bundle.clone();
    wrong_head.identity.identity.log_head_digest = format!("sha256:{}", "0".repeat(64));
    assert!(wrong_head.validate().is_err());
    legacy["identity"]["identity"]["provider"] = serde_json::json!({});
    assert!(serde_json::from_value::<DidCoreIdentityBundle>(legacy.clone()).is_err());
    let duplicate = serde_json::to_string(&bundle).unwrap().replacen(
        '{',
        &format!(r#"{{"schema":"{}","#, bundle.schema),
        1,
    );
    let path = file.path_for(&key).unwrap();
    let id = backend.storage_id(&key).unwrap();
    let mut invalid = bundle.clone();
    invalid.schema.clear();
    for bytes in [
        serde_json::to_vec(&legacy).unwrap(),
        duplicate.into_bytes(),
        serde_json::to_vec(&invalid).unwrap(),
    ] {
        store.store(&id, &bytes).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert!(backend.load(&key).is_err());
        assert!(file.load(&key).is_err());
        assert_eq!(store.load(&id).unwrap().as_slice(), bytes);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
    for source in sources {
        source.delete(&key).unwrap();
        assert!(source.load(&key).unwrap().is_none());
    }
    std::fs::remove_dir(directory).unwrap();
}

#[test]
fn degraded_stored_runs_but_cannot_mutate_identity() {
    let identity = stored_identity().identity;
    let retry_at: Timestamp = "2026-07-15T00:05:00.000Z".parse().unwrap();
    let state = DidCoreIdentityState::DegradedStored {
        identity,
        retry_at,
        last_error: "storage unavailable".to_owned(),
    };
    assert!(state.is_ready());
    state.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&state).unwrap()["retry_at"],
        "2026-07-15T00:05:00.000Z"
    );
}

#[test]
fn registration_key_drift_serves_without_identity_mutation() {
    let identity = stored_identity().identity;
    let state = DidCoreIdentityState::RegistrationKeyDrift {
        stored_key: identity.registration_key.clone(),
        computed_key: ServiceRegistrationKey::new(
            ServiceKind::Station,
            CanonicalServiceUrl::new("https://new-station.example/").unwrap(),
        )
        .unwrap(),
        identity,
    };
    assert!(state.identity().is_some());
    assert!(state.is_ready());
    state.validate().unwrap();
}

#[test]
fn resolved_service_omitted_expires_at_round_trip() {
    let service = super::ResolvedService {
        service_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture:auth.example").unwrap(),
        service_kind: ServiceKind::Station,
        endpoint: CanonicalServiceUrl::new("https://station.example/").unwrap(),
        resolved_at: "2026-08-18T00:00:00.000Z".parse().unwrap(),
        expires_at: None,
    };

    let serialized = serde_json::to_value(&service).unwrap();
    assert!(!serialized.as_object().unwrap().contains_key("expires_at"));

    let restored: super::ResolvedService = serde_json::from_value(serialized).unwrap();
    assert_eq!(restored, service);
}
