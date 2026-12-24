//! Declarative Extension Manifest (`zh/extensions/extension-manifest.md`).
//!
//! A manifest declares what an extension contributes — payload schemas,
//! reducer contracts, required actions, confidentiality, transport rails,
//! recovery and federation profiles, conformance vectors and resource limits —
//! as data.
//!
//! It carries no executable reducer DSL. Everything a loader may act on is a
//! digest-pinned registry symbol; an extension that needed arbitrary behaviour
//! would be a second Control wire, which v1 does not have.

use std::collections::{BTreeMap, BTreeSet};

use arkret_canonical::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{Result, WireError};
use crate::primitives::ProducerEventProof;
use crate::{DidCoreId, Hash, ProofContextId};

pub const MAX_MANIFEST_DEPENDENCY_REFS: usize = 64;
pub const MAX_MANIFEST_PAYLOAD_SCHEMA_REFS: usize = 256;
pub const MAX_MANIFEST_REDUCER_CONTRACT_REFS: usize = 256;
pub const MAX_MANIFEST_REQUIRED_ACTIONS: usize = 256;
pub const MAX_MANIFEST_TRANSPORT_RAIL_IDS: usize = 32;
pub const MAX_MANIFEST_CONFORMANCE_VECTOR_REFS: usize = 512;
pub const MAX_MANIFEST_PROOFS: usize = 16;
pub const MAX_MANIFEST_CANONICAL_BYTES: u32 = 8_388_608;
pub const MAX_MANIFEST_ITEM_COUNT: u32 = 4_096;
pub const MAX_MANIFEST_DEPTH: u32 = 4_096;
pub const MAX_MANIFEST_OPERATIONS_PER_MINUTE: u32 = 100_000;

/// Protocol layer an extension may declare.
///
/// Kernel is not an option: an extension cannot add to the Kernel.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolLayerKind {
    CollaborationBase,
    Extension,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidentialityClass {
    PlaintextAllowed,
    RecipientEncrypted,
    E2eeRequired,
}

/// Digest-pinned reference to registry content.
///
/// `registry_id` plus `digest` identify the content; `retrieval_url` is a hint
/// only, so a moved or hostile mirror cannot change what was referenced.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryContentRef {
    pub registry_id: String,
    pub digest: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub retrieval_url: Option<String>,
}

/// Digest-pinned reducer contract.
///
/// Execution, state model, value shape and conditional-write semantics come
/// exclusively from the referenced contract. A manifest cannot restate or
/// override them.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReducerContractRef {
    pub reducer_contract_id: String,
    pub digest: Hash,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestResourceLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_canonical_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_item_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_operation_count_per_minute: Option<u32>,
}

impl ManifestResourceLimits {
    pub fn is_empty(&self) -> bool {
        self.max_canonical_bytes.is_none()
            && self.max_item_count.is_none()
            && self.max_depth.is_none()
            && self.max_operation_count_per_minute.is_none()
    }
}

/// Declarative description of one Collaboration Base or Extension package.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionManifest {
    pub manifest_id: String,
    pub extension_id: String,
    pub namespace: String,
    pub protocol_layer_kind: ProtocolLayerKind,
    pub manifest_digest: Hash,
    pub publisher_id: DidCoreId,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub published_at: Timestamp,
    pub dependency_refs: Vec<RegistryContentRef>,
    pub payload_schema_refs: Vec<RegistryContentRef>,
    pub reducer_contract_refs: Vec<ReducerContractRef>,
    pub required_actions: Vec<String>,
    pub confidentiality_class: ConfidentialityClass,
    pub transport_rail_ids: Vec<String>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub recovery_profile_ref: Option<String>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub federation_profile_ref: Option<String>,
    pub conformance_vector_refs: Vec<RegistryContentRef>,
    pub resource_limits: ManifestResourceLimits,
    pub proofs: Vec<ProducerEventProof>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestDependencyLayer {
    Kernel,
    CollaborationBase,
    Extension,
}

impl From<ProtocolLayerKind> for ManifestDependencyLayer {
    fn from(value: ProtocolLayerKind) -> Self {
        match value {
            ProtocolLayerKind::CollaborationBase => Self::CollaborationBase,
            ProtocolLayerKind::Extension => Self::Extension,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestRegistryContentKind {
    Dependency(ManifestDependencyLayer),
    PayloadSchema,
    ReducerContract,
    ConformanceVector,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestRegistryContent {
    pub digest: Hash,
    pub kind: ManifestRegistryContentKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtensionManifestCatalog {
    pub content: BTreeMap<String, ManifestRegistryContent>,
    pub action_ids: BTreeSet<String>,
    pub transport_rail_ids: BTreeSet<String>,
    pub recovery_profile_ids: BTreeSet<String>,
    pub federation_profile_ids: BTreeSet<String>,
    pub passing_vector_ids: BTreeSet<String>,
    pub reserved_namespaces: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestKernelLimits {
    pub max_canonical_bytes: u32,
    pub max_item_count: u32,
    pub max_depth: u32,
    pub max_operation_count_per_minute: u32,
}

impl Default for ManifestKernelLimits {
    fn default() -> Self {
        Self {
            max_canonical_bytes: MAX_MANIFEST_CANONICAL_BYTES,
            max_item_count: MAX_MANIFEST_ITEM_COUNT,
            max_depth: MAX_MANIFEST_DEPTH,
            max_operation_count_per_minute: MAX_MANIFEST_OPERATIONS_PER_MINUTE,
        }
    }
}

pub trait ExtensionManifestProofVerifier {
    fn verify(
        &self,
        publisher_id: &DidCoreId,
        verification_method: &str,
        signing_bytes: &[u8],
        signature: &str,
    ) -> Result<()>;
}

#[derive(Clone, Debug, PartialEq)]
pub struct LoadedExtensionManifests {
    pub manifests: BTreeMap<String, ExtensionManifest>,
    pub topological_manifest_ids: Vec<String>,
}

fn validate_bound(name: &str, len: usize, max: usize) -> Result<()> {
    if len > max {
        return Err(WireError::Protocol(format!(
            "extension manifest {name} exceeds {max} entries"
        )));
    }
    Ok(())
}

fn validate_unique<T: Serialize>(name: &str, values: &[T]) -> Result<()> {
    let mut canonical_values = BTreeSet::new();
    for value in values {
        let bytes = crate::canonical::canonical_json_bytes(value)?;
        if !canonical_values.insert(bytes) {
            return Err(WireError::Protocol(format!(
                "extension manifest {name} contains duplicate entries"
            )));
        }
    }
    Ok(())
}

fn validate_unique_ids<'a>(name: &str, values: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut ids = BTreeSet::new();
    for value in values {
        if !ids.insert(value) {
            return Err(WireError::Protocol(format!(
                "extension manifest {name} contains duplicate registry identities"
            )));
        }
    }
    Ok(())
}

fn valid_symbol_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn validate_versioned_symbol(name: &str, value: &str, prefix: &str) -> Result<()> {
    let Some(body) = value
        .strip_prefix(prefix)
        .and_then(|value| value.strip_suffix(".v1"))
    else {
        return Err(WireError::Protocol(format!(
            "extension manifest {name} must use a versioned {prefix}*.v1 symbol"
        )));
    };
    if !body.split('.').all(valid_symbol_segment) {
        return Err(WireError::Protocol(format!(
            "extension manifest {name} contains an invalid registry symbol"
        )));
    }
    Ok(())
}

fn validate_registry_symbol(name: &str, value: &str) -> Result<()> {
    validate_versioned_symbol(name, value, "ak.")
}

fn validate_ak_symbol(name: &str, value: &str) -> Result<()> {
    let Some(body) = value.strip_prefix("ak.") else {
        return Err(WireError::Protocol(format!(
            "extension manifest {name} must start with ak."
        )));
    };
    if !body.split('.').all(valid_symbol_segment) {
        return Err(WireError::Protocol(format!(
            "extension manifest {name} contains an invalid symbol"
        )));
    }
    Ok(())
}

fn validate_namespace(namespace: &str) -> Result<()> {
    let Some(body) = namespace.strip_prefix("ak.") else {
        return Err(WireError::Protocol(
            "extension manifest namespace must start with ak.".to_owned(),
        ));
    };
    if !body.split('.').all(valid_symbol_segment) {
        return Err(WireError::Protocol(
            "extension manifest namespace contains an invalid segment".to_owned(),
        ));
    }
    Ok(())
}

fn validate_content_ref(name: &str, reference: &RegistryContentRef) -> Result<()> {
    validate_registry_symbol(name, &reference.registry_id)?;
    if let Some(url) = &reference.retrieval_url {
        url::Url::parse(url).map_err(|error| {
            WireError::Protocol(format!(
                "extension manifest {name} retrieval_url is invalid: {error}"
            ))
        })?;
    }
    Ok(())
}

fn validate_non_zero_limit(name: &str, value: Option<u32>, maximum: u32) -> Result<()> {
    if let Some(value) = value
        && (value == 0 || value > maximum)
    {
        return Err(WireError::Protocol(format!(
            "extension manifest resource limit {name} must be within 1..={maximum}"
        )));
    }
    Ok(())
}

impl ExtensionManifest {
    /// `sha256(canonical_json(manifest_without_manifest_digest_and_proofs))`
    /// (`extension-manifest.md` §1). The digest never recursively contains
    /// itself or the proofs that cover it.
    pub fn expected_manifest_digest(&self) -> Result<Hash> {
        // Proofs can still be unsigned when computing the manifest commitment.
        let mut unsigned = self.clone();
        unsigned.proofs.clear();
        let json = crate::canonical::unsigned_value(&unsigned, &["manifest_digest", "proofs"])?;
        Ok(Hash::new(crate::canonical::canonical_sha256(&json)?)?)
    }

    pub fn expected_namespace(&self) -> Result<String> {
        validate_versioned_symbol("extension_id", &self.extension_id, "ak.extension.")?;
        let body = self
            .extension_id
            .strip_prefix("ak.extension.")
            .and_then(|value| value.strip_suffix(".v1"))
            .expect("validated extension id shape");
        Ok(format!("ak.{body}"))
    }

    pub fn proof_signing_bytes(&self, proof: &ProducerEventProof) -> Result<Vec<u8>> {
        let mut object = Map::new();
        object.insert(
            "context".to_owned(),
            Value::String(ProofContextId::EXTENSION_MANIFEST_PROOF_V1.to_owned()),
        );
        object.insert(
            "payload_digest".to_owned(),
            Value::String(self.manifest_digest.as_str().to_owned()),
        );
        object.insert(
            "extension_id".to_owned(),
            Value::String(self.extension_id.clone()),
        );
        object.insert(
            "publisher_id".to_owned(),
            Value::String(self.publisher_id.as_str().to_owned()),
        );
        object.insert(
            "verification_method".to_owned(),
            Value::String(proof.verification_method.as_str().to_owned()),
        );
        object.insert(
            "created_at".to_owned(),
            Value::String(crate::canonical::format_timestamp_canonical(
                proof.created_at,
            )),
        );
        if let Some(domain) = &proof.domain {
            object.insert("domain".to_owned(), Value::String(domain.clone()));
        }
        if let Some(audience) = &proof.audience {
            object.insert("audience".to_owned(), serde_json::to_value(audience)?);
        }
        crate::native_signing_bytes(
            ProofContextId::EXTENSION_MANIFEST_PROOF_V1,
            &Value::Object(object),
        )
    }

    pub fn validate_structural(&self) -> Result<()> {
        validate_versioned_symbol("manifest_id", &self.manifest_id, "ak.manifest.")?;
        validate_versioned_symbol("extension_id", &self.extension_id, "ak.extension.")?;
        validate_namespace(&self.namespace)?;
        if self.namespace != self.expected_namespace()? {
            return Err(WireError::Protocol(
                "extension manifest namespace is not bound to extension_id".to_owned(),
            ));
        }
        validate_bound(
            "dependency_refs",
            self.dependency_refs.len(),
            MAX_MANIFEST_DEPENDENCY_REFS,
        )?;
        validate_bound(
            "payload_schema_refs",
            self.payload_schema_refs.len(),
            MAX_MANIFEST_PAYLOAD_SCHEMA_REFS,
        )?;
        validate_bound(
            "reducer_contract_refs",
            self.reducer_contract_refs.len(),
            MAX_MANIFEST_REDUCER_CONTRACT_REFS,
        )?;
        validate_bound(
            "required_actions",
            self.required_actions.len(),
            MAX_MANIFEST_REQUIRED_ACTIONS,
        )?;
        validate_bound(
            "transport_rail_ids",
            self.transport_rail_ids.len(),
            MAX_MANIFEST_TRANSPORT_RAIL_IDS,
        )?;
        validate_bound(
            "conformance_vector_refs",
            self.conformance_vector_refs.len(),
            MAX_MANIFEST_CONFORMANCE_VECTOR_REFS,
        )?;
        validate_unique("dependency_refs", &self.dependency_refs)?;
        validate_unique("payload_schema_refs", &self.payload_schema_refs)?;
        validate_unique("reducer_contract_refs", &self.reducer_contract_refs)?;
        validate_unique("required_actions", &self.required_actions)?;
        validate_unique("transport_rail_ids", &self.transport_rail_ids)?;
        validate_unique("conformance_vector_refs", &self.conformance_vector_refs)?;
        validate_unique("proofs", &self.proofs)?;
        validate_unique_ids(
            "dependency_refs",
            self.dependency_refs
                .iter()
                .map(|reference| reference.registry_id.as_str()),
        )?;
        validate_unique_ids(
            "payload_schema_refs",
            self.payload_schema_refs
                .iter()
                .map(|reference| reference.registry_id.as_str()),
        )?;
        validate_unique_ids(
            "reducer_contract_refs",
            self.reducer_contract_refs
                .iter()
                .map(|reference| reference.reducer_contract_id.as_str()),
        )?;
        validate_unique_ids(
            "conformance_vector_refs",
            self.conformance_vector_refs
                .iter()
                .map(|reference| reference.registry_id.as_str()),
        )?;
        for reference in &self.dependency_refs {
            validate_content_ref("dependency_refs[]", reference)?;
        }
        for reference in &self.payload_schema_refs {
            validate_content_ref("payload_schema_refs[]", reference)?;
        }
        for reference in &self.conformance_vector_refs {
            validate_content_ref("conformance_vector_refs[]", reference)?;
        }
        for reference in &self.reducer_contract_refs {
            validate_registry_symbol(
                "reducer_contract_refs[].reducer_contract_id",
                &reference.reducer_contract_id,
            )?;
        }
        for action in &self.required_actions {
            validate_ak_symbol("required_actions[]", action)?;
        }
        for rail in &self.transport_rail_ids {
            validate_ak_symbol("transport_rail_ids[]", rail)?;
        }
        if let Some(profile) = &self.recovery_profile_ref {
            validate_versioned_symbol("recovery_profile_ref", profile, "ak.profile.")?;
        }
        if let Some(profile) = &self.federation_profile_ref {
            validate_versioned_symbol("federation_profile_ref", profile, "ak.profile.")?;
        }
        if self.conformance_vector_refs.is_empty() {
            return Err(WireError::Protocol(
                "extension manifest must declare at least one conformance vector".to_owned(),
            ));
        }
        if self.proofs.is_empty() || self.proofs.len() > MAX_MANIFEST_PROOFS {
            return Err(WireError::Protocol(format!(
                "extension manifest requires 1..={MAX_MANIFEST_PROOFS} proofs"
            )));
        }
        if self.resource_limits.is_empty() {
            return Err(WireError::Protocol(
                "extension manifest must declare at least one resource limit".to_owned(),
            ));
        }
        validate_non_zero_limit(
            "max_canonical_bytes",
            self.resource_limits.max_canonical_bytes,
            MAX_MANIFEST_CANONICAL_BYTES,
        )?;
        validate_non_zero_limit(
            "max_item_count",
            self.resource_limits.max_item_count,
            MAX_MANIFEST_ITEM_COUNT,
        )?;
        validate_non_zero_limit(
            "max_depth",
            self.resource_limits.max_depth,
            MAX_MANIFEST_DEPTH,
        )?;
        validate_non_zero_limit(
            "max_operation_count_per_minute",
            self.resource_limits.max_operation_count_per_minute,
            MAX_MANIFEST_OPERATIONS_PER_MINUTE,
        )?;
        if self.manifest_digest != self.expected_manifest_digest()? {
            return Err(WireError::Protocol(
                "extension manifest_digest does not match its canonical content".to_owned(),
            ));
        }
        for proof in &self.proofs {
            manifest_signature(proof)?;
            if proof.created_at != self.published_at {
                return Err(WireError::Protocol(
                    "extension manifest proof created_at must equal published_at".to_owned(),
                ));
            }
            if proof.proof_purpose.is_some() {
                return Err(WireError::Protocol(
                    "extension manifest proof must not carry Event payload proof_purpose"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

// Manifest proofs reuse the wire fields but have their own registered
// transcript and domain-prefixed Ed25519 verifier, independent of Event signing.
fn manifest_signature(proof: &ProducerEventProof) -> Result<String> {
    proof.validate_metadata()?;
    crate::primitives::native_signature_carrier(proof.signature.as_deref())
}

fn require_content<'a>(
    catalog: &'a ExtensionManifestCatalog,
    reference: &RegistryContentRef,
    expected_kind: ManifestRegistryContentKind,
) -> Result<&'a ManifestRegistryContent> {
    let content = catalog.content.get(&reference.registry_id).ok_or_else(|| {
        WireError::Protocol(format!(
            "extension manifest reference {} is missing from the active registry catalog",
            reference.registry_id
        ))
    })?;
    if content.digest != reference.digest || content.kind != expected_kind {
        return Err(WireError::Protocol(format!(
            "extension manifest reference {} has a digest or registry-kind mismatch",
            reference.registry_id
        )));
    }
    Ok(content)
}

fn enforce_kernel_limits(
    limits: &ManifestResourceLimits,
    kernel_limits: ManifestKernelLimits,
) -> Result<()> {
    for (name, declared, maximum) in [
        (
            "max_canonical_bytes",
            limits.max_canonical_bytes,
            kernel_limits.max_canonical_bytes,
        ),
        (
            "max_item_count",
            limits.max_item_count,
            kernel_limits.max_item_count,
        ),
        ("max_depth", limits.max_depth, kernel_limits.max_depth),
        (
            "max_operation_count_per_minute",
            limits.max_operation_count_per_minute,
            kernel_limits.max_operation_count_per_minute,
        ),
    ] {
        if declared.is_some_and(|value| value > maximum) {
            return Err(WireError::Protocol(format!(
                "extension manifest resource limit {name} exceeds the configured Kernel hard limit"
            )));
        }
    }
    Ok(())
}

pub fn load_extension_manifests(
    manifests: &[ExtensionManifest],
    catalog: &ExtensionManifestCatalog,
    kernel_limits: ManifestKernelLimits,
    proof_verifier: &impl ExtensionManifestProofVerifier,
) -> Result<LoadedExtensionManifests> {
    let mut by_id = BTreeMap::new();
    let mut extension_ids = BTreeSet::new();
    let mut namespaces = catalog.reserved_namespaces.clone();
    for manifest in manifests {
        manifest.validate_structural()?;
        if !extension_ids.insert(manifest.extension_id.clone()) {
            return Err(WireError::Protocol(format!(
                "extension id {} is declared more than once",
                manifest.extension_id
            )));
        }
        if !namespaces.insert(manifest.namespace.clone()) {
            return Err(WireError::Protocol(format!(
                "extension namespace {} is not unique",
                manifest.namespace
            )));
        }
        if by_id
            .insert(manifest.manifest_id.clone(), manifest.clone())
            .is_some()
        {
            return Err(WireError::Protocol(format!(
                "extension manifest id {} is declared more than once",
                manifest.manifest_id
            )));
        }
    }

    let mut outgoing: BTreeMap<String, BTreeSet<String>> = by_id
        .keys()
        .cloned()
        .map(|manifest_id| (manifest_id, BTreeSet::new()))
        .collect();
    let mut indegree: BTreeMap<String, usize> = by_id
        .keys()
        .cloned()
        .map(|manifest_id| (manifest_id, 0))
        .collect();

    for manifest in by_id.values() {
        for dependency in &manifest.dependency_refs {
            let Some(dependency_manifest) = by_id.get(&dependency.registry_id) else {
                continue;
            };
            if manifest.protocol_layer_kind == ProtocolLayerKind::CollaborationBase
                && dependency_manifest.protocol_layer_kind == ProtocolLayerKind::Extension
            {
                return Err(WireError::Protocol(
                    "Collaboration Base cannot depend on an Extension".to_owned(),
                ));
            }
            outgoing
                .get_mut(&dependency.registry_id)
                .expect("dependency manifest is indexed")
                .insert(manifest.manifest_id.clone());
            *indegree
                .get_mut(&manifest.manifest_id)
                .expect("manifest indegree is indexed") += 1;
        }
    }

    let mut ready: BTreeSet<String> = indegree
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(manifest_id, _)| manifest_id.clone())
        .collect();
    let mut topological_manifest_ids = Vec::with_capacity(by_id.len());
    while let Some(manifest_id) = ready.pop_first() {
        topological_manifest_ids.push(manifest_id.clone());
        for dependent in outgoing
            .get(&manifest_id)
            .expect("manifest dependency edges are indexed")
        {
            let count = indegree
                .get_mut(dependent)
                .expect("dependent manifest indegree is indexed");
            *count -= 1;
            if *count == 0 {
                ready.insert(dependent.clone());
            }
        }
    }
    if topological_manifest_ids.len() != by_id.len() {
        return Err(WireError::Protocol(
            "extension manifest dependency graph contains a cycle".to_owned(),
        ));
    }

    for manifest in by_id.values() {
        enforce_kernel_limits(&manifest.resource_limits, kernel_limits)?;
        for proof in &manifest.proofs {
            let signing_bytes = manifest.proof_signing_bytes(proof)?;
            let effective_signature = manifest_signature(proof)?;
            proof_verifier.verify(
                &manifest.publisher_id,
                &proof.verification_method,
                &signing_bytes,
                &effective_signature,
            )?;
        }
        for reference in &manifest.payload_schema_refs {
            require_content(
                catalog,
                reference,
                ManifestRegistryContentKind::PayloadSchema,
            )?;
        }
        for reference in &manifest.reducer_contract_refs {
            let content_reference = RegistryContentRef {
                registry_id: reference.reducer_contract_id.clone(),
                digest: reference.digest.clone(),
                retrieval_url: None,
            };
            require_content(
                catalog,
                &content_reference,
                ManifestRegistryContentKind::ReducerContract,
            )?;
        }
        for action in &manifest.required_actions {
            if !catalog.action_ids.contains(action) {
                return Err(WireError::Protocol(format!(
                    "extension manifest requires unavailable action {action}"
                )));
            }
        }
        for rail in &manifest.transport_rail_ids {
            if !catalog.transport_rail_ids.contains(rail) {
                return Err(WireError::Protocol(format!(
                    "extension manifest references unavailable transport rail {rail}"
                )));
            }
        }
        if manifest
            .recovery_profile_ref
            .as_ref()
            .is_some_and(|profile| !catalog.recovery_profile_ids.contains(profile))
        {
            return Err(WireError::Protocol(
                "extension manifest references an unavailable recovery profile".to_owned(),
            ));
        }
        if manifest
            .federation_profile_ref
            .as_ref()
            .is_some_and(|profile| !catalog.federation_profile_ids.contains(profile))
        {
            return Err(WireError::Protocol(
                "extension manifest references an unavailable federation profile".to_owned(),
            ));
        }
        for reference in &manifest.conformance_vector_refs {
            require_content(
                catalog,
                reference,
                ManifestRegistryContentKind::ConformanceVector,
            )?;
            if !catalog.passing_vector_ids.contains(&reference.registry_id) {
                return Err(WireError::Protocol(format!(
                    "extension conformance vector {} has not passed",
                    reference.registry_id
                )));
            }
        }

        for dependency in &manifest.dependency_refs {
            if let Some(dependency_manifest) = by_id.get(&dependency.registry_id) {
                if dependency_manifest.manifest_digest != dependency.digest {
                    return Err(WireError::Protocol(format!(
                        "extension manifest dependency {} has a digest mismatch",
                        dependency.registry_id
                    )));
                }
                if manifest.protocol_layer_kind == ProtocolLayerKind::CollaborationBase
                    && dependency_manifest.protocol_layer_kind == ProtocolLayerKind::Extension
                {
                    return Err(WireError::Protocol(
                        "Collaboration Base cannot depend on an Extension".to_owned(),
                    ));
                }
                continue;
            }

            let content = catalog
                .content
                .get(&dependency.registry_id)
                .ok_or_else(|| {
                    WireError::Protocol(format!(
                        "extension manifest dependency {} is missing",
                        dependency.registry_id
                    ))
                })?;
            if content.digest != dependency.digest {
                return Err(WireError::Protocol(format!(
                    "extension manifest dependency {} has a digest mismatch",
                    dependency.registry_id
                )));
            }
            let ManifestRegistryContentKind::Dependency(layer) = content.kind else {
                return Err(WireError::Protocol(format!(
                    "extension manifest dependency {} does not name a dependency package",
                    dependency.registry_id
                )));
            };
            if manifest.protocol_layer_kind == ProtocolLayerKind::CollaborationBase
                && layer == ManifestDependencyLayer::Extension
            {
                return Err(WireError::Protocol(
                    "Collaboration Base cannot depend on an Extension".to_owned(),
                ));
            }
        }
    }

    Ok(LoadedExtensionManifests {
        manifests: by_id,
        topological_manifest_ids,
    })
}

#[cfg(test)]
mod tests;
