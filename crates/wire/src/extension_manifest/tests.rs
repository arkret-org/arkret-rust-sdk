use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::DidUrl;
use crate::test_support::structural_only_signature;

struct TestProofVerifier {
    calls: AtomicUsize,
    reject: bool,
}

impl ExtensionManifestProofVerifier for TestProofVerifier {
    fn verify(
        &self,
        publisher_id: &DidCoreId,
        verification_method: &str,
        signing_bytes: &[u8],
        signature: &str,
    ) -> Result<()> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        assert_eq!(publisher_id.as_str(), "ak:did_core:web:publisher.example");
        assert_eq!(
            verification_method,
            "did:web:publisher.example#manifest-signing"
        );
        let value: Value = crate::canonical::from_canonical_json_slice(signing_bytes.strip_prefix(format!("{}\n", ProofContextId::EXTENSION_MANIFEST_PROOF_V1).as_bytes()).unwrap())?;
        assert_eq!(
            value["context"],
            Value::String(ProofContextId::EXTENSION_MANIFEST_PROOF_V1.to_owned())
        );
        // The manifest carries a placeholder proof: its signature is derived from
        // the very digest these signing bytes commit to, so this equality
        // also proves the loader handed over the proof that belongs to this
        // manifest rather than a neighbour's.
        let payload_digest = Hash::new(
            value["payload_digest"]
                .as_str()
                .expect("signing bytes carry payload_digest")
                .to_owned(),
        )?;
        assert_eq!(signature, structural_only_signature(&payload_digest));
        if self.reject {
            return Err(WireError::Protocol(
                "publisher signature verification failed".to_owned(),
            ));
        }
        Ok(())
    }
}

fn hash(seed: u64) -> Hash {
    Hash::new(format!("sha256:{seed:064x}")).expect("fixture hash")
}

fn content_ref(registry_id: &str, digest: Hash) -> RegistryContentRef {
    RegistryContentRef {
        registry_id: registry_id.to_owned(),
        digest,
        retrieval_url: None,
    }
}

#[test]
fn reducer_contract_reference_is_only_digest_bound_identity() {
    let reference = ReducerContractRef {
        reducer_contract_id: "ak.reducer.calendar.v1".to_owned(),
        digest: hash(2),
    };
    assert_eq!(
        serde_json::to_value(&reference).expect("serialize reducer contract reference"),
        serde_json::json!({
            "reducer_contract_id": "ak.reducer.calendar.v1",
            "digest": hash(2),
        })
    );
    assert!(
        serde_json::from_value::<ReducerContractRef>(serde_json::json!({
            "reducer_contract_id": "ak.reducer.calendar.v1",
            "digest": hash(2),
            "execution": "security",
        }))
        .is_err(),
        "removed manifest-selected execution metadata must fail closed",
    );
}

fn manifest(
    name: &str,
    layer: ProtocolLayerKind,
    dependency_refs: Vec<RegistryContentRef>,
    seed: u64,
) -> ExtensionManifest {
    let published_at = "2026-07-29T00:00:00Z".parse().expect("fixture timestamp");
    let mut manifest = ExtensionManifest {
        manifest_id: format!("ak.manifest.{name}.v1"),
        extension_id: format!("ak.extension.{name}.v1"),
        namespace: format!("ak.{name}"),
        protocol_layer_kind: layer,
        manifest_digest: hash(0),
        publisher_id: DidCoreId::new("ak:did_core:web:publisher.example".to_owned())
            .expect("fixture DID"),
        published_at,
        dependency_refs,
        payload_schema_refs: vec![content_ref(&format!("ak.schema.{name}.v1"), hash(seed + 1))],
        reducer_contract_refs: vec![ReducerContractRef {
            reducer_contract_id: format!("ak.reducer.{name}.v1"),
            digest: hash(seed + 2),
        }],
        required_actions: vec![format!("ak.{name}.read")],
        confidentiality_class: ConfidentialityClass::E2eeRequired,
        transport_rail_ids: vec!["ak.rail.http_json.v1".to_owned()],
        recovery_profile_ref: Some("ak.profile.recovery.default.v1".to_owned()),
        federation_profile_ref: Some("ak.profile.federation.default.v1".to_owned()),
        conformance_vector_refs: vec![content_ref(&format!("ak.vector.{name}.v1"), hash(seed + 3))],
        resource_limits: ManifestResourceLimits {
            max_canonical_bytes: Some(1_048_576),
            max_item_count: Some(512),
            max_depth: Some(64),
            max_operation_count_per_minute: Some(1_000),
        },
        proofs: vec![ProducerEventProof {
            verification_method: DidUrl::new("did:web:publisher.example#manifest-signing").unwrap(),
            created_at: published_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: None,
        }],
    };
    reseal(&mut manifest);
    manifest
}

/// Recompute the manifest digest and carry it into the placeholder proof.
///
/// The proof's JWS is derived from the digest, so any edit that changes the
/// manifest must go through here or the proof stops matching what it claims
/// to cover.
fn reseal(manifest: &mut ExtensionManifest) {
    manifest.manifest_digest = manifest
        .expected_manifest_digest()
        .expect("manifest digest");
    manifest.proofs[0].signature = Some(structural_only_signature(&manifest.manifest_digest));
}

fn add_manifest_content(catalog: &mut ExtensionManifestCatalog, manifest: &ExtensionManifest) {
    for reference in &manifest.payload_schema_refs {
        catalog.content.insert(
            reference.registry_id.clone(),
            ManifestRegistryContent {
                digest: reference.digest.clone(),
                kind: ManifestRegistryContentKind::PayloadSchema,
            },
        );
    }
    for reference in &manifest.reducer_contract_refs {
        catalog.content.insert(
            reference.reducer_contract_id.clone(),
            ManifestRegistryContent {
                digest: reference.digest.clone(),
                kind: ManifestRegistryContentKind::ReducerContract,
            },
        );
    }
    for reference in &manifest.conformance_vector_refs {
        catalog.content.insert(
            reference.registry_id.clone(),
            ManifestRegistryContent {
                digest: reference.digest.clone(),
                kind: ManifestRegistryContentKind::ConformanceVector,
            },
        );
        catalog
            .passing_vector_ids
            .insert(reference.registry_id.clone());
    }
    catalog
        .action_ids
        .extend(manifest.required_actions.iter().cloned());
    catalog
        .transport_rail_ids
        .extend(manifest.transport_rail_ids.iter().cloned());
    if let Some(profile) = &manifest.recovery_profile_ref {
        catalog.recovery_profile_ids.insert(profile.clone());
    }
    if let Some(profile) = &manifest.federation_profile_ref {
        catalog.federation_profile_ids.insert(profile.clone());
    }
}

fn valid_manifest_set() -> (
    Vec<ExtensionManifest>,
    ExtensionManifestCatalog,
    TestProofVerifier,
) {
    let kernel_digest = hash(10);
    let base = manifest(
        "collaboration_base",
        ProtocolLayerKind::CollaborationBase,
        vec![content_ref("ak.kernel.core.v1", kernel_digest.clone())],
        100,
    );
    let extension = manifest(
        "calendar",
        ProtocolLayerKind::Extension,
        vec![content_ref(&base.manifest_id, base.manifest_digest.clone())],
        200,
    );
    let mut catalog = ExtensionManifestCatalog::default();
    catalog.content.insert(
        "ak.kernel.core.v1".to_owned(),
        ManifestRegistryContent {
            digest: kernel_digest,
            kind: ManifestRegistryContentKind::Dependency(ManifestDependencyLayer::Kernel),
        },
    );
    add_manifest_content(&mut catalog, &base);
    add_manifest_content(&mut catalog, &extension);
    (
        vec![extension, base],
        catalog,
        TestProofVerifier {
            calls: AtomicUsize::new(0),
            reject: false,
        },
    )
}

#[test]
fn loader_admits_digest_pinned_dependency_closure_in_topological_order() {
    let (manifests, catalog, verifier) = valid_manifest_set();

    let loaded = load_extension_manifests(
        &manifests,
        &catalog,
        ManifestKernelLimits::default(),
        &verifier,
    )
    .expect("valid manifest closure");

    assert_eq!(
        loaded.topological_manifest_ids,
        vec![
            "ak.manifest.collaboration_base.v1",
            "ak.manifest.calendar.v1"
        ]
    );
    assert_eq!(loaded.manifests.len(), 2);
    assert_eq!(verifier.calls.load(Ordering::Relaxed), 2);
}

#[test]
fn loader_rejects_unverified_publisher_proof() {
    let (manifests, catalog, _) = valid_manifest_set();
    let verifier = TestProofVerifier {
        calls: AtomicUsize::new(0),
        reject: true,
    };

    let error = load_extension_manifests(
        &manifests,
        &catalog,
        ManifestKernelLimits::default(),
        &verifier,
    )
    .expect_err("invalid proof must fail closed");

    assert!(error.to_string().contains("signature verification failed"));
}

#[test]
fn loader_rejects_namespace_collision_and_unpassed_vector() {
    let (manifests, mut catalog, verifier) = valid_manifest_set();
    catalog.reserved_namespaces.insert("ak.calendar".to_owned());
    let collision = load_extension_manifests(
        &manifests,
        &catalog,
        ManifestKernelLimits::default(),
        &verifier,
    )
    .expect_err("reserved namespace must fail closed");
    assert!(collision.to_string().contains("not unique"));

    catalog.reserved_namespaces.clear();
    catalog.passing_vector_ids.remove("ak.vector.calendar.v1");
    let vector = load_extension_manifests(
        &manifests,
        &catalog,
        ManifestKernelLimits::default(),
        &verifier,
    )
    .expect_err("unpassed vector must prevent advertising");
    assert!(vector.to_string().contains("has not passed"));
}

#[test]
fn loader_rejects_dependency_cycles_and_layer_inversion() {
    let mut first = manifest("first", ProtocolLayerKind::Extension, Vec::new(), 300);
    let mut second = manifest("second", ProtocolLayerKind::Extension, Vec::new(), 400);
    first.dependency_refs = vec![content_ref(
        &second.manifest_id,
        second.manifest_digest.clone(),
    )];
    reseal(&mut first);
    second.dependency_refs = vec![content_ref(
        &first.manifest_id,
        first.manifest_digest.clone(),
    )];
    reseal(&mut second);
    first.dependency_refs[0].digest = second.manifest_digest.clone();
    reseal(&mut first);
    second.dependency_refs[0].digest = first.manifest_digest.clone();
    reseal(&mut second);
    first.dependency_refs[0].digest = second.manifest_digest.clone();
    reseal(&mut first);

    let mut catalog = ExtensionManifestCatalog::default();
    add_manifest_content(&mut catalog, &first);
    add_manifest_content(&mut catalog, &second);
    let verifier = TestProofVerifier {
        calls: AtomicUsize::new(0),
        reject: false,
    };
    let cycle = load_extension_manifests(
        &[first, second],
        &catalog,
        ManifestKernelLimits::default(),
        &verifier,
    )
    .expect_err("dependency cycle must fail closed");
    assert!(cycle.to_string().contains("cycle"));

    let extension_digest = hash(500);
    let base = manifest(
        "base",
        ProtocolLayerKind::CollaborationBase,
        vec![content_ref(
            "ak.extension_dependency.optional.v1",
            extension_digest.clone(),
        )],
        500,
    );
    let mut catalog = ExtensionManifestCatalog::default();
    add_manifest_content(&mut catalog, &base);
    catalog.content.insert(
        "ak.extension_dependency.optional.v1".to_owned(),
        ManifestRegistryContent {
            digest: extension_digest,
            kind: ManifestRegistryContentKind::Dependency(ManifestDependencyLayer::Extension),
        },
    );
    let inversion = load_extension_manifests(
        &[base],
        &catalog,
        ManifestKernelLimits::default(),
        &verifier,
    )
    .expect_err("layer inversion must fail closed");
    assert!(inversion.to_string().contains("cannot depend"));
}

#[test]
fn loader_rejects_registry_kind_mismatch_and_local_limit_overflow() {
    let (manifests, mut catalog, verifier) = valid_manifest_set();
    catalog
        .content
        .get_mut("ak.schema.calendar.v1")
        .expect("calendar schema")
        .kind = ManifestRegistryContentKind::ReducerContract;
    let kind = load_extension_manifests(
        &manifests,
        &catalog,
        ManifestKernelLimits::default(),
        &verifier,
    )
    .expect_err("registry kind mismatch must fail closed");
    assert!(kind.to_string().contains("registry-kind mismatch"));

    catalog
        .content
        .get_mut("ak.schema.calendar.v1")
        .expect("calendar schema")
        .kind = ManifestRegistryContentKind::PayloadSchema;
    let limit = load_extension_manifests(
        &manifests,
        &catalog,
        ManifestKernelLimits {
            max_canonical_bytes: 512,
            ..ManifestKernelLimits::default()
        },
        &verifier,
    )
    .expect_err("deployment hard limit must fail closed");
    assert!(limit.to_string().contains("Kernel hard limit"));
}

#[test]
fn structural_validation_rejects_non_schema_values() {
    let mut manifest = manifest("calendar", ProtocolLayerKind::Extension, Vec::new(), 600);
    manifest
        .required_actions
        .push("ak.calendar.read".to_owned());
    reseal(&mut manifest);
    let duplicate = manifest
        .validate_structural()
        .expect_err("duplicate actions must fail closed");
    assert!(duplicate.to_string().contains("duplicate"));

    manifest.required_actions.pop();
    manifest.payload_schema_refs[0].retrieval_url = Some("not a valid URI".to_owned());
    reseal(&mut manifest);
    let url = manifest
        .validate_structural()
        .expect_err("non-network retrieval hints must fail closed");
    assert!(url.to_string().contains("retrieval_url is invalid"));
}
