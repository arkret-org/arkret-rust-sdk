use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use arkret_keystore::{KeyBytes, KeyStore, KeyStoreError};
use arkret_models_identity::service_identity::{
    CanonicalServiceUrl, ServiceWebvhInceptionOperation,
};
use arkret_wire::{Did, DidCoreId, Hash, ServiceKind, project_did_to_core_id};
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

fn prepared_inception() -> arkret_signatures::webvh::PreparedInception {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([31; 32]);
    let endpoint = "https://station.example/".parse().unwrap();

    arkret_signatures::webvh::prepare_service_inception(
        &mut rng,
        &arkret_signatures::webvh::ServiceInceptionInput {
            principal_endpoint: &endpoint,
            local_id: "service",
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
            service_kind: ServiceKind::Station,
            public_base_url: CanonicalServiceUrl::new("https://station.example/").unwrap(),
            log_head_digest: Hash::new(arkret_canonical::canonical_sha256(&operation).unwrap())
                .unwrap(),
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
    stored.identity.did = Did::new(target).unwrap();
    stored.identity.version_id = moved.version_id;
    stored.did_document = serde_json::from_value(state).unwrap();
    stored.identity.log_head_digest =
        Hash::new(arkret_canonical::canonical_sha256(&moved.log_entry).unwrap()).unwrap();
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
    let store = Arc::new(TestKeyStore::default());
    let backend =
        KeyStoreIdentityBundleBackend::new(store.clone(), "arkret:identity-bundle").unwrap();
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../artifacts/identity-tests")
        .join(format!(
            "{}-{}",
            std::process::id(),
            getrandom::u64().unwrap()
        ));
    std::fs::create_dir_all(directory.parent().unwrap()).unwrap();
    std::fs::create_dir(&directory).unwrap();
    let file = super::FileIdentityBundleBackend::new(&directory);
    let sources: [&dyn IdentityBundleBackend; 2] = [&backend, &file];
    for source in sources {
        assert!(source.load().unwrap().is_none());
        source.store(&bundle).unwrap();
        let wrong = DidCoreId::new("ak:did_core:webvh:z6mkfixture:auth.example").unwrap();
        assert!(source.load_for_service(&wrong).is_err());
        assert_eq!(
            source
                .load_for_service(&bundle.identity.identity.service_id)
                .unwrap(),
            Some(bundle.clone())
        );
    }
    check_atomic_replacement(&file, &bundle);
    let mut legacy = serde_json::to_value(&bundle).unwrap();
    assert_eq!(legacy["identity"]["identity"]["service_kind"], "station");
    assert_eq!(
        legacy["identity"]["identity"]["public_base_url"],
        "https://station.example/"
    );
    let mut extra = legacy.clone();
    extra["identity"]["identity"]["provider"] = serde_json::json!({});
    assert!(serde_json::from_value::<DidCoreIdentityBundle>(extra).is_err());
    legacy["receipt_chains"] = serde_json::json!([]);
    let mut mismatched = bundle.clone();
    mismatched.identity.identity.log_head_digest =
        Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap();
    assert!(mismatched.validate().is_err());
    let mut altered = bundle.clone();
    altered.identity.identity.public_base_url =
        CanonicalServiceUrl::new("https://different.example/").unwrap();
    assert!(altered.validate().is_err());
    assert!(serde_json::from_value::<DidCoreIdentityBundle>(legacy.clone()).is_err());
    let duplicate = serde_json::to_string(&bundle).unwrap().replacen(
        '{',
        &format!(r#"{{"schema":"{}","#, bundle.schema),
        1,
    );
    let path = file.path_for();
    let id = backend.storage_id();
    let mut invalid = bundle.clone();
    invalid.schema.clear();
    for bytes in [
        serde_json::to_vec(&legacy).unwrap(),
        duplicate.into_bytes(),
        serde_json::to_vec(&invalid).unwrap(),
    ] {
        store.store(&id, &bytes).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert!(backend.load().is_err());
        assert!(file.load().is_err());
        assert_eq!(store.load(&id).unwrap().as_slice(), bytes);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
    for source in sources {
        source.delete().unwrap();
        assert!(source.load().unwrap().is_none());
    }
    std::fs::remove_dir(directory).unwrap();
}

#[test]
fn self_hosted_state_validates_drift_and_lost_rotation_material() {
    let identity = stored_identity().identity;
    let drift = |url| DidCoreIdentityState::RegistrationKeyDrift {
        identity: identity.clone(),
        configured_public_base_url: url,
    };
    assert!(drift(identity.public_base_url.clone()).validate().is_err());
    let state = drift(CanonicalServiceUrl::new("https://different.example/").unwrap());
    state.validate().unwrap();
    assert!(state.is_ready());
    let lost = DidCoreIdentityState::RotationMaterialLost { identity };
    lost.validate().unwrap();
    assert!(lost.is_ready());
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

#[test]
fn self_hosted_station_rejects_foreign_service_roles() {
    let mut identity = stored_identity().identity;
    let mut raw = serde_json::to_value(&identity).unwrap();
    raw["service_kind"] = serde_json::json!("media_service");
    assert!(serde_json::from_value::<LocalDidCoreIdentity>(raw).is_err());
    identity.service_kind = ServiceKind::MediaService;
    assert!(identity.validate().is_err());
    let mut operation = inception();
    operation.state.service.push(
        arkret_models_identity::service_identity::ServiceDidEndpoint {
            id: arkret_wire::DidUrl::new(format!("{}#directory", operation.state.id)).unwrap(),
            endpoint_type: "ArkretService".to_owned(),
            service_kind: ServiceKind::DirectoryService,
            service_endpoint: CanonicalServiceUrl::new("https://directory.example/").unwrap(),
        },
    );
    assert!(operation.validate_for(&identity.public_base_url).is_err());
}

fn check_atomic_replacement(
    file: &super::FileIdentityBundleBackend,
    bundle: &DidCoreIdentityBundle,
) {
    use std::io::Write;
    let path = file.path_for();
    let result = super::replace_bundle(&path, |out| {
        out.write_all(b"partial")?;
        Err(std::io::Error::other("interrupted"))
    });
    assert!(result.is_err());
    assert_eq!(file.load().unwrap().as_ref(), Some(bundle));
    let mut other = bundle.clone();
    other.exported_at = "2026-07-15T00:00:03.000Z".parse().unwrap();
    // Keep one file open across a complete second write.
    super::replace_bundle(&path, |out| {
        let bytes = serde_json::to_vec(bundle).unwrap();
        out.write_all(&bytes[..1])?;
        std::thread::scope(|s| s.spawn(|| file.store(&other)).join().unwrap().unwrap());
        assert_eq!(file.load().unwrap(), Some(other));
        out.write_all(&bytes[1..])
    })
    .unwrap();
    assert_eq!(file.load().unwrap().as_ref(), Some(bundle));
    assert_eq!(
        std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
        1
    );
}
