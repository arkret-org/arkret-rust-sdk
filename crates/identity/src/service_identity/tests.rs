use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use arkret_canonical::Timestamp;
use arkret_keystore::{KeyBytes, KeyStore, KeyStoreError};
use arkret_models_identity::service_identity::{
    CanonicalServiceUrl, ServiceDidEndpoint, ServiceRegistrationEnsureRequestBody,
    ServiceRegistrationKey, ServiceRegistrationReceipt, ServiceRegistrationResponseBody,
    ServiceWebvhInceptionOperation,
};
use arkret_wire::{
    Did, DidCoreId, DidUrl, Hash, PayloadProof, ServiceKind, project_did_to_core_id,
};
use rand_core::SeedableRng;

use super::{
    DidCoreIdentityBundle, DidCoreIdentityKeyRef, DidCoreIdentityProviderRef, DidCoreIdentityState,
    IdentityBundleBackend, KeyStoreIdentityBundleBackend, LocalDidCoreIdentity,
    StoredDidCoreIdentity,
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
    let endpoint = "https://identity.example/".parse().unwrap();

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

fn receipt(operation: &ServiceWebvhInceptionOperation) -> ServiceRegistrationReceipt {
    let provider_did = Did::new("did:webvh:QmProvider:identity.example:webvh:service").unwrap();
    let provider_id = project_did_to_core_id(&provider_did).unwrap();
    let service_id = project_did_to_core_id(&operation.state.id).unwrap();
    let mut receipt = ServiceRegistrationReceipt {
        registration_receipt_id: arkret_wire::ServiceRegistrationReceiptId::from_digest([0xaa; 32]),
        registration_key: registration_key(),
        service_id,
        did: operation.state.id.clone(),
        version_id: operation.version_id.clone(),
        log_head_digest: operation.log_head_digest().unwrap(),
        control_key_digest: operation.control_key_digest().unwrap(),
        issued_at: "2026-07-15T00:00:01.000Z".parse().unwrap(),
        provider_id,
        proof: PayloadProof {
            verification_method: DidUrl::new(format!("{provider_did}#service-key")).unwrap(),
            payload_digest: Some(Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap()),
            created_at: "2026-07-15T00:00:01.000Z".parse().unwrap(),
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: Some("A".repeat(86)),
        },
    };
    receipt.registration_receipt_id = receipt.expected_registration_receipt_id().unwrap();
    receipt.proof.payload_digest = Some(receipt.expected_payload_digest().unwrap());
    receipt.proof = arkret_signatures::service_identity::sign_registration_receipt_proof(
        &receipt,
        &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
    )
    .unwrap();
    receipt
}

fn stored_identity() -> StoredDidCoreIdentity {
    let operation = inception();
    let receipt = receipt(&operation);
    StoredDidCoreIdentity {
        identity: LocalDidCoreIdentity {
            service_id: project_did_to_core_id(&operation.state.id).unwrap(),
            did: operation.state.id.clone(),
            registration_key: registration_key(),
            provider: Some(DidCoreIdentityProviderRef {
                name: "provider".to_owned(),
                endpoint: CanonicalServiceUrl::new("https://identity.example/").unwrap(),
            }),
            signing_key_refs: vec![DidCoreIdentityKeyRef::new("signing-key").unwrap()],
            active_signing_key_ref: DidCoreIdentityKeyRef::new("signing-key").unwrap(),
            control_key_ref: DidCoreIdentityKeyRef::new("control-key").unwrap(),
            version_id: operation.version_id.clone(),
            last_verified_at: "2026-07-15T00:00:01.000Z".parse().unwrap(),
        },
        did_document: operation.state,
        registration_receipt: receipt,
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
fn ensure_request_and_outcome_validate_endpoint_binding() {
    let operation = inception();
    let request = ServiceRegistrationEnsureRequestBody::new(
        registration_key(),
        operation.clone(),
        "ensure-attempt-1",
        None,
    )
    .unwrap();
    request.validate().unwrap();
    let outcome = ServiceRegistrationResponseBody {
        did_document: operation.state.clone(),
        registration_receipt: receipt(&operation),
        created: true,
    };
    outcome.validate_ensure_response(&request).unwrap();

    let mut wrong = request;
    wrong.public_base_url = CanonicalServiceUrl::new("https://other.example/").unwrap();
    assert!(wrong.validate().is_err());
}

#[test]
fn service_registration_receipt_binds_claims_and_provider_controller() {
    let operation = inception();
    let receipt = receipt(&operation);
    let service_id = project_did_to_core_id(&operation.state.id).unwrap();
    receipt
        .validate_for(&registration_key(), &service_id, &operation.state.id)
        .unwrap();
    let provider_did = Did::new("did:webvh:QmProvider:identity.example:webvh:service").unwrap();
    receipt.validate_provider_did(&provider_did).unwrap();

    let mut tampered = receipt.clone();
    tampered.control_key_digest = format!("sha256:{}", "b".repeat(64));
    assert!(tampered.validate_proof_binding().is_err());

    let mut wrong_controller = receipt;
    wrong_controller.proof.verification_method =
        DidUrl::new("did:webvh:QmOther:identity.example:webvh:service#service-key").unwrap();
    assert!(
        wrong_controller
            .validate_provider_did(&provider_did)
            .is_err()
    );
}

#[test]
fn bundle_retains_historical_did_locations_across_native_portability() {
    let prepared = prepared_inception();
    let operation = inception();
    let old_receipt = receipt(&operation);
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
    let mut current_receipt = old_receipt.clone();
    current_receipt.did = Did::new(&target).unwrap();
    current_receipt.version_id = moved.version_id.clone();
    current_receipt.issued_at = "2026-07-15T00:00:03Z".parse().unwrap();
    current_receipt.proof.created_at = current_receipt.issued_at;
    current_receipt.log_head_digest = arkret_canonical::canonical_sha256(&moved.log_entry).unwrap();
    current_receipt.control_key_digest = arkret_canonical::sha256_digest(
        moved.log_entry["parameters"]["updateKeys"][0]
            .as_str()
            .unwrap()
            .as_bytes(),
    );
    current_receipt.registration_receipt_id =
        current_receipt.expected_registration_receipt_id().unwrap();
    current_receipt.proof.payload_digest = Some(current_receipt.expected_payload_digest().unwrap());
    current_receipt.proof = arkret_signatures::service_identity::sign_registration_receipt_proof(
        &current_receipt,
        &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
    )
    .unwrap();
    stored.identity.did = Did::new(target).unwrap();
    stored.identity.version_id = moved.version_id;
    stored.did_document = serde_json::from_value(state).unwrap();
    stored.registration_receipt = current_receipt.clone();
    let mut bundle = DidCoreIdentityBundle {
        schema: DidCoreIdentityBundle::SCHEMA.to_owned(),
        identity: stored,
        receipt_chains: vec![old_receipt, current_receipt],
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
        receipt_chains: vec![stored.registration_receipt.clone()],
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
    let provider = legacy
        .pointer_mut("/identity/identity/provider")
        .unwrap()
        .as_object_mut()
        .unwrap();
    let endpoint = provider.remove("public_base_url").unwrap();
    provider.insert("endpoint".into(), endpoint);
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
        last_error: "provider unavailable".to_owned(),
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
fn conflicting_provider_mapping_fails_closed() {
    let state = DidCoreIdentityState::Conflict {
        stored_service_id: DidCoreId::new("ak:did_core:webvh:QmStored").unwrap(),
        provider_id: DidCoreId::new("ak:did_core:webvh:QmProvider").unwrap(),
    };
    assert!(state.identity().is_none());
    assert!(!state.is_ready());
    state.validate().unwrap();
    let serialized = serde_json::to_value(&state).unwrap();
    assert_eq!(
        serde_json::from_value::<DidCoreIdentityState>(serialized).unwrap(),
        state
    );

    let same_id = DidCoreId::new("ak:did_core:webvh:QmStored").unwrap();
    assert!(
        DidCoreIdentityState::Conflict {
            stored_service_id: same_id.clone(),
            provider_id: same_id,
        }
        .validate()
        .is_err()
    );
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

const PROVIDER_ASSERTION_FRAGMENT: &str = "service-key";

/// A real, self-certifying Provider `did:webvh` inception whose DID
/// assertion key is `assertion_seed`.
fn provider_history(
    assertion_seed: &[u8; 32],
    update_entropy: [u8; 32],
) -> arkret_signatures::webvh::PreparedInception {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed(update_entropy);
    arkret_signatures::webvh::prepare_service_registration_inception_with_did_key_seed(
        &mut rng,
        &arkret_signatures::webvh::ServiceRegistrationInceptionInput {
            provider_endpoint: &url::Url::parse("https://identity.example/").unwrap(),
            registration_key: &ServiceRegistrationKey::new(
                ServiceKind::Station,
                CanonicalServiceUrl::new("https://identity.example/").unwrap(),
            )
            .unwrap(),
            also_known_as: &[],
            version_created_at: "2026-07-15T00:00:00Z".parse().unwrap(),
            did_key_fragment: Some(PROVIDER_ASSERTION_FRAGMENT),
        },
        assertion_seed,
    )
    .unwrap()
}

fn did_jsonl(prepared: &arkret_signatures::webvh::PreparedInception) -> Vec<u8> {
    format!("{}\n", serde_json::to_string(&prepared.log_entry).unwrap()).into_bytes()
}

/// A receipt for the registered Station, issued and signed by the
/// Provider whose history is `provider`.
fn provider_signed_receipt(
    provider: &arkret_signatures::webvh::PreparedInception,
    provider_assertion_seed: &[u8; 32],
    issued_at: Timestamp,
) -> ServiceRegistrationReceipt {
    let provider_did = Did::new(provider.did.clone()).unwrap();
    let operation = inception();
    let mut receipt = ServiceRegistrationReceipt {
        registration_receipt_id: arkret_wire::ServiceRegistrationReceiptId::from_digest([0xaa; 32]),
        registration_key: registration_key(),
        service_id: project_did_to_core_id(&operation.state.id).unwrap(),
        did: operation.state.id.clone(),
        version_id: operation.version_id.clone(),
        log_head_digest: operation.log_head_digest().unwrap(),
        control_key_digest: operation.control_key_digest().unwrap(),
        issued_at,
        provider_id: project_did_to_core_id(&provider_did).unwrap(),
        proof: PayloadProof {
            verification_method: DidUrl::new(format!(
                "{provider_did}#{PROVIDER_ASSERTION_FRAGMENT}"
            ))
            .unwrap(),
            payload_digest: Some(Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap()),
            created_at: issued_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: Some("A".repeat(86)),
        },
    };
    receipt.registration_receipt_id = receipt.expected_registration_receipt_id().unwrap();
    receipt.proof.payload_digest = Some(receipt.expected_payload_digest().unwrap());
    receipt.proof = arkret_signatures::service_identity::sign_registration_receipt_proof(
        &receipt,
        &ed25519_dalek::SigningKey::from_bytes(provider_assertion_seed),
    )
    .unwrap();
    receipt
}

/// `identity-did.md` §3.7 transcript step 4: the Provider proof is only
/// accepted after its method-native history has been verified and the
/// receipt's `provider_id` projects from the resolved DID.
#[test]
fn provider_proof_verifies_against_the_resolved_method_native_history() {
    let seed = [11_u8; 32];
    let provider = provider_history(&seed, [21_u8; 32]);
    let provider_did = Did::new(provider.did.clone()).unwrap();
    let receipt =
        provider_signed_receipt(&provider, &seed, "2026-07-15T00:00:01Z".parse().unwrap());

    let verified = super::verify_registration_receipt_provider_proof(
        &receipt,
        &provider_did,
        &did_jsonl(&provider),
    )
    .expect("a receipt signed by the resolved provider assertion key must verify");
    assert_eq!(verified.head_version_id, provider.version_id);
}

/// A forged signature is rejected even though every structural binding in
/// the receipt still recomputes.
#[test]
fn forged_provider_signature_is_rejected() {
    let seed = [11_u8; 32];
    let provider = provider_history(&seed, [21_u8; 32]);
    let provider_did = Did::new(provider.did.clone()).unwrap();
    let mut receipt =
        provider_signed_receipt(&provider, &seed, "2026-07-15T00:00:01Z".parse().unwrap());
    let forged = provider_signed_receipt(
        &provider,
        &[12_u8; 32],
        "2026-07-15T00:00:01Z".parse().unwrap(),
    );
    receipt.proof.signature = forged.proof.signature;

    assert!(
        super::verify_registration_receipt_provider_proof(
            &receipt,
            &provider_did,
            &did_jsonl(&provider),
        )
        .is_err()
    );
}

/// Swapping the Provider's controlling key material mints a different DID,
/// so the receipt no longer projects onto the resolved provider.
#[test]
fn receipt_from_a_different_provider_controller_is_rejected() {
    let seed = [11_u8; 32];
    let provider = provider_history(&seed, [21_u8; 32]);
    let other_seed = [12_u8; 32];
    let other = provider_history(&other_seed, [22_u8; 32]);
    let receipt =
        provider_signed_receipt(&other, &other_seed, "2026-07-15T00:00:01Z".parse().unwrap());

    assert!(
        super::verify_registration_receipt_provider_proof(
            &receipt,
            &Did::new(provider.did.clone()).unwrap(),
            &did_jsonl(&provider),
        )
        .is_err()
    );
}

/// The history that mattered is the one effective when the receipt was
/// issued; a receipt predating the Provider's inception has none.
#[test]
fn receipt_issued_before_the_provider_history_begins_is_rejected() {
    let seed = [11_u8; 32];
    let provider = provider_history(&seed, [21_u8; 32]);
    let receipt =
        provider_signed_receipt(&provider, &seed, "2026-07-14T23:59:59Z".parse().unwrap());

    assert!(
        super::verify_registration_receipt_provider_proof(
            &receipt,
            &Did::new(provider.did.clone()).unwrap(),
            &did_jsonl(&provider),
        )
        .is_err()
    );
}

/// A history served for a different DID than the one the consumer
/// independently resolved never verifies.
#[test]
fn provider_history_for_a_different_did_is_rejected() {
    let seed = [11_u8; 32];
    let provider = provider_history(&seed, [21_u8; 32]);
    let other = provider_history(&[12_u8; 32], [22_u8; 32]);
    let receipt =
        provider_signed_receipt(&provider, &seed, "2026-07-15T00:00:01Z".parse().unwrap());

    assert!(
        super::verify_registration_receipt_provider_proof(
            &receipt,
            &Did::new(provider.did.clone()).unwrap(),
            &did_jsonl(&other),
        )
        .is_err()
    );
}
