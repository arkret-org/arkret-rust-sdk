//! Service identity runtime state and bundle persistence.
//!
//! The registration wire contract (canonical URLs, registration keys, DID
//! documents, WebVH inception operations, receipts, ensure request/outcome
//! DTOs) is owned by `arkret_models_identity::service_identity`; this module
//! keeps the runtime side: local identity state, identity bundles, and their
//! file / KeyStore persistence backends. The `arkret` umbrella re-exports both
//! halves as one public service-identity surface.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arkret_canonical::Timestamp;
use arkret_keystore::KeyStore;
use arkret_models_identity::service_identity::{
    CanonicalServiceUrl, ServiceDidDocument, ServiceRegistrationKey, ServiceRegistrationReceipt,
    ServiceWebvhInceptionOperation, service_registration_key_digest,
};
use arkret_wire::{Did, DidCoreId, ServiceKind, project_did_to_core_id};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{IdentityError, Result};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DidCoreIdentityKeyRef(String);

impl DidCoreIdentityKeyRef {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(IdentityError::Protocol(
                "service identity key reference must not be empty".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DidCoreIdentityProviderRef {
    pub name: String,
    #[serde(rename = "public_base_url")]
    pub endpoint: CanonicalServiceUrl,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDidCoreIdentity {
    pub service_id: DidCoreId,
    pub did: Did,
    pub registration_key: ServiceRegistrationKey,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub provider: Option<DidCoreIdentityProviderRef>,
    pub signing_key_refs: Vec<DidCoreIdentityKeyRef>,
    pub active_signing_key_ref: DidCoreIdentityKeyRef,
    pub control_key_ref: DidCoreIdentityKeyRef,
    pub version_id: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub last_verified_at: Timestamp,
}

impl LocalDidCoreIdentity {
    pub fn validate(&self) -> Result<()> {
        if self.registration_key.service_kind() == &ServiceKind::Station
            && self.did.method() != "webvh"
        {
            return Err(IdentityError::Protocol(
                "Station identity requires did:webvh".to_owned(),
            ));
        }
        if self.signing_key_refs.is_empty()
            || !self.signing_key_refs.contains(&self.active_signing_key_ref)
            || self
                .signing_key_refs
                .iter()
                .enumerate()
                .any(|(index, key)| self.signing_key_refs[..index].contains(key))
            || self.version_id.is_empty()
            || self
                .provider
                .as_ref()
                .is_some_and(|provider| provider.name.trim().is_empty())
        {
            return Err(IdentityError::Protocol(
                "local service identity key references or version are inconsistent".to_owned(),
            ));
        }
        if project_did_to_core_id(&self.did)
            .map_err(|error| IdentityError::Protocol(error.to_string()))?
            != self.service_id
        {
            return Err(IdentityError::Protocol(
                "local service identity did does not project to service_id".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredDidCoreIdentity {
    pub identity: LocalDidCoreIdentity,
    pub did_document: ServiceDidDocument,
    pub registration_receipt: ServiceRegistrationReceipt,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub stored_at: Timestamp,
}

impl StoredDidCoreIdentity {
    pub fn validate(&self) -> Result<()> {
        self.identity.validate()?;
        self.did_document
            .validate_service_kind(self.identity.registration_key.service_kind())?;
        if self.did_document.id != self.identity.did
            || self.registration_receipt.version_id != self.identity.version_id
        {
            return Err(IdentityError::Protocol(
                "stored service identity document or receipt does not match the runtime identity"
                    .to_owned(),
            ));
        }
        Ok(self.registration_receipt.validate_for(
            &self.identity.registration_key,
            &self.identity.service_id,
            &self.identity.did,
        )?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DidCoreIdentityBundle {
    pub schema: String,
    pub identity: StoredDidCoreIdentity,
    /// The complete method-native log, oldest entry first.
    ///
    /// Typed as raw entries because only the first one is an inception: a
    /// service DID advances by successor entries, and
    /// `ServiceWebvhInceptionOperation` rejects anything whose `versionId` is
    /// not `1-`. `service-identity-bundle.schema.json` always described this
    /// field as an array of log entries; carrying only the inception was an
    /// implementation limit, and it left a rotated DID with no representable
    /// bundle at all.
    pub webvh_history_entries: Vec<Value>,
    /// Receipts for this DID, oldest first, ending with the one
    /// [`Self::identity`] carries.
    ///
    /// A restore replays the log from its inception, and the inception commit
    /// is checked against the receipt issued for it, so the chain has to keep
    /// the earlier receipts rather than only the current one.
    pub receipt_chains: Vec<ServiceRegistrationReceipt>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub exported_at: Timestamp,
}

impl DidCoreIdentityBundle {
    pub const SCHEMA: &'static str = arkret_wire::SchemaId::SERVICE_IDENTITY_BUNDLE_V1;

    pub fn validate(&self) -> Result<()> {
        if self.schema != Self::SCHEMA
            || self.webvh_history_entries.is_empty()
            || self.receipt_chains.is_empty()
        {
            return Err(IdentityError::Protocol(
                "identity bundle schema, WebVH history, or receipt chain is incomplete".to_owned(),
            ));
        }
        self.identity.validate()?;
        let did = &self.identity.identity.did;

        let inception: ServiceWebvhInceptionOperation = serde_json::from_value(
            self.webvh_history_entries
                .first()
                .expect("checked non-empty")
                .clone(),
        )
        .map_err(|error| {
            IdentityError::Protocol(format!("identity bundle inception is malformed: {error}"))
        })?;
        inception.validate_for(&self.receipt_chains[0].registration_key)?;
        if project_did_to_core_id(&inception.state.id)? != self.identity.identity.service_id {
            return Err(IdentityError::Protocol(
                "identity bundle history belongs to a different service DID".to_owned(),
            ));
        }

        // Verify native portability as well as key authorization before accepting
        // a bundle whose historical DID locations differ from its current DID.
        let mut log_bytes = Vec::new();
        for entry in &self.webvh_history_entries {
            log_bytes.extend(arkret_canonical::canonical_json_bytes(entry)?);
            log_bytes.push(b'\n');
        }
        crate::verify_did_webvh_v1_chain_and_witness_bytes(did, &log_bytes, None)
            .map_err(|error| IdentityError::Protocol(error.to_string()))?;

        let head = self
            .webvh_history_entries
            .last()
            .expect("checked non-empty");
        let head_version_id = head
            .get("versionId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                IdentityError::Protocol("identity bundle history head has no versionId".to_owned())
            })?;
        if head_version_id != self.identity.identity.version_id {
            return Err(IdentityError::Protocol(
                "identity bundle history head does not match the bundled identity version"
                    .to_owned(),
            ));
        }
        if head.get("state") != Some(&serde_json::to_value(&self.identity.did_document)?) {
            return Err(IdentityError::Protocol(
                "identity bundle history head does not match the bundled DID document".to_owned(),
            ));
        }
        if self.receipt_chains.len() != self.webvh_history_entries.len() {
            return Err(IdentityError::Protocol(
                "identity bundle must carry exactly one receipt for every WebVH entry".to_owned(),
            ));
        }
        if self
            .receipt_chains
            .last()
            .is_none_or(|receipt| receipt != &self.identity.registration_receipt)
        {
            return Err(IdentityError::Protocol(
                "identity bundle receipt chain does not end at the bundled identity version"
                    .to_owned(),
            ));
        }
        for (entry, receipt) in self.webvh_history_entries.iter().zip(&self.receipt_chains) {
            let entry_did: Did =
                serde_json::from_value(entry.pointer("/state/id").cloned().ok_or_else(|| {
                    IdentityError::Protocol("identity bundle entry omits its DID".to_owned())
                })?)?;
            receipt.validate_for(
                &receipt.registration_key,
                &self.identity.identity.service_id,
                &entry_did,
            )?;
            let document: ServiceDidDocument = serde_json::from_value(entry["state"].clone())?;
            document.validate_for(&receipt.registration_key)?;
            let version_id = entry
                .get("versionId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    IdentityError::Protocol(
                        "identity bundle WebVH entry has no versionId".to_owned(),
                    )
                })?;
            let update_key = entry
                .pointer("/parameters/updateKeys/0")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    IdentityError::Protocol(
                        "identity bundle WebVH entry has no active update key".to_owned(),
                    )
                })?;
            let event_digest = arkret_canonical::canonical_sha256(entry)?;
            let control_key_digest = arkret_canonical::sha256_digest(update_key.as_bytes());
            if receipt.version_id != version_id
                || receipt.log_head_digest != event_digest
                || receipt.control_key_digest != control_key_digest
            {
                return Err(IdentityError::Protocol(
                    "identity bundle receipt does not bind its WebVH entry".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DidCoreIdentityDiagnostic {
    ProviderAmbiguous,
    ProviderNotConfigured,
    KeyMismatch,
    RestoreFailed,
    FirstProvisioningRequired,
    RegistrationKeyDrift,
    Conflict,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DidCoreIdentityState {
    Ready {
        identity: LocalDidCoreIdentity,
    },
    DegradedStored {
        identity: LocalDidCoreIdentity,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        retry_at: Timestamp,
        last_error: String,
    },
    WaitingProvider {
        registration_key: ServiceRegistrationKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        retry_at: Timestamp,
    },
    RegistrationKeyDrift {
        identity: LocalDidCoreIdentity,
        stored_key: ServiceRegistrationKey,
        computed_key: ServiceRegistrationKey,
    },
    Conflict {
        stored_service_id: DidCoreId,
        provider_id: DidCoreId,
    },
    Faulted {
        diagnostic: DidCoreIdentityDiagnostic,
        next_action: String,
    },
}

impl DidCoreIdentityState {
    pub fn identity(&self) -> Option<&LocalDidCoreIdentity> {
        match self {
            Self::Ready { identity }
            | Self::DegradedStored { identity, .. }
            | Self::RegistrationKeyDrift { identity, .. } => Some(identity),
            Self::WaitingProvider { .. } | Self::Conflict { .. } | Self::Faulted { .. } => None,
        }
    }

    pub fn is_ready(&self) -> bool {
        matches!(
            self,
            Self::Ready { .. } | Self::DegradedStored { .. } | Self::RegistrationKeyDrift { .. }
        )
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(identity) = self.identity() {
            identity.validate()?;
        }
        match self {
            Self::DegradedStored { last_error, .. } if last_error.trim().is_empty() => {
                return Err(IdentityError::Protocol(
                    "degraded service identity state must include a last_error".to_owned(),
                ));
            }
            Self::RegistrationKeyDrift {
                identity,
                stored_key,
                computed_key,
            } => {
                if stored_key != &identity.registration_key {
                    return Err(IdentityError::Protocol(
                        "stored registration key must match the active service identity".to_owned(),
                    ));
                }
                if computed_key == stored_key {
                    return Err(IdentityError::Protocol(
                        "registration key drift requires distinct stored and computed keys"
                            .to_owned(),
                    ));
                }
            }
            Self::Conflict {
                stored_service_id,
                provider_id,
            } if stored_service_id == provider_id => {
                return Err(IdentityError::Protocol(
                    "service identity conflict requires distinct stored and Provider DIDs"
                        .to_owned(),
                ));
            }
            Self::Faulted { next_action, .. } if next_action.trim().is_empty() => {
                return Err(IdentityError::Protocol(
                    "faulted service identity state must include a next_action".to_owned(),
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedService {
    pub service_id: DidCoreId,
    pub service_kind: ServiceKind,
    pub endpoint: CanonicalServiceUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub resolved_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
}

impl ResolvedService {
    pub fn validate(&self) -> Result<()> {
        // Endpoint resolution identifies only the service and route. Exact
        // callable carriers are obtained from the role-scoped ServiceDescribe
        // after reverse-binding verification; duplicating them here would
        // create a second, stale capability advertisement.
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityBundleBackendAvailability {
    Available,
    Unavailable(String),
}

pub trait IdentityBundleBackend: Send + Sync {
    fn probe(&self) -> IdentityBundleBackendAvailability;
    fn load(&self, key: &ServiceRegistrationKey) -> Result<Option<DidCoreIdentityBundle>>;
    fn store(&self, bundle: &DidCoreIdentityBundle) -> Result<()>;
    fn delete(&self, key: &ServiceRegistrationKey) -> Result<()>;
}

fn decode_stored_identity_bundle(bytes: &[u8]) -> Result<DidCoreIdentityBundle> {
    if let Ok(bundle) = serde_json::from_slice(bytes) {
        return Ok(bundle);
    }
    let mut value =
        arkret_canonical::parse_json_rejecting_duplicate_keys_within(bytes, bytes.len())
            .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    // Existing local stores used `endpoint` before the protocol closed this
    // object. Normalize only at the storage boundary; public decoding is strict.
    if let Some(provider) = value
        .pointer_mut("/identity/identity/provider")
        .and_then(Value::as_object_mut)
        && !provider.contains_key("public_base_url")
        && let Some(endpoint) = provider.remove("endpoint")
    {
        provider.insert("public_base_url".into(), endpoint);
    }
    Ok(serde_json::from_value(value)?)
}

pub struct FileIdentityBundleBackend {
    directory: PathBuf,
}

impl FileIdentityBundleBackend {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    fn path_for(&self, key: &ServiceRegistrationKey) -> Result<PathBuf> {
        Ok(self
            .directory
            .join(format!("{}.json", bundle_key_digest(key)?)))
    }
}

impl IdentityBundleBackend for FileIdentityBundleBackend {
    fn probe(&self) -> IdentityBundleBackendAvailability {
        match fs::create_dir_all(&self.directory) {
            Ok(()) => IdentityBundleBackendAvailability::Available,
            Err(error) => IdentityBundleBackendAvailability::Unavailable(error.to_string()),
        }
    }

    fn load(&self, key: &ServiceRegistrationKey) -> Result<Option<DidCoreIdentityBundle>> {
        let path = self.path_for(key)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_protocol_error("read identity bundle", &path, error)),
        };
        let bundle = decode_stored_identity_bundle(&bytes)?;
        bundle.validate()?;
        Ok(Some(bundle))
    }

    fn store(&self, bundle: &DidCoreIdentityBundle) -> Result<()> {
        bundle.validate()?;
        fs::create_dir_all(&self.directory).map_err(|error| {
            io_protocol_error("create identity bundle directory", &self.directory, error)
        })?;
        let path = self.path_for(&bundle.identity.identity.registration_key)?;
        let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(bundle)?;
        fs::write(&temporary, bytes)
            .map_err(|error| io_protocol_error("write identity bundle", &temporary, error))?;
        fs::rename(&temporary, &path)
            .map_err(|error| io_protocol_error("commit identity bundle", &path, error))
    }

    fn delete(&self, key: &ServiceRegistrationKey) -> Result<()> {
        let path = self.path_for(key)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(io_protocol_error("delete identity bundle", &path, error)),
        }
    }
}

pub struct KeyStoreIdentityBundleBackend {
    key_store: Arc<dyn KeyStore>,
    namespace: String,
}

impl KeyStoreIdentityBundleBackend {
    pub fn new(key_store: Arc<dyn KeyStore>, namespace: impl Into<String>) -> Result<Self> {
        let namespace = namespace.into();
        if namespace.trim().is_empty() {
            return Err(IdentityError::Protocol(
                "identity bundle KeyStore namespace must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            key_store,
            namespace,
        })
    }

    fn storage_id(&self, key: &ServiceRegistrationKey) -> Result<String> {
        Ok(format!("{}:{}", self.namespace, bundle_key_digest(key)?))
    }
}

impl IdentityBundleBackend for KeyStoreIdentityBundleBackend {
    fn probe(&self) -> IdentityBundleBackendAvailability {
        match self.key_store.list() {
            Ok(_) => IdentityBundleBackendAvailability::Available,
            Err(error) => IdentityBundleBackendAvailability::Unavailable(error.to_string()),
        }
    }

    fn load(&self, key: &ServiceRegistrationKey) -> Result<Option<DidCoreIdentityBundle>> {
        let id = self.storage_id(key)?;
        let bytes = match self.key_store.load(&id) {
            Ok(bytes) => bytes,
            Err(error) if error.is_not_found() => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let bundle = decode_stored_identity_bundle(bytes.as_slice())?;
        bundle.validate()?;
        Ok(Some(bundle))
    }

    fn store(&self, bundle: &DidCoreIdentityBundle) -> Result<()> {
        bundle.validate()?;
        let id = self.storage_id(&bundle.identity.identity.registration_key)?;
        Ok(self.key_store.store(&id, &serde_json::to_vec(bundle)?)?)
    }

    fn delete(&self, key: &ServiceRegistrationKey) -> Result<()> {
        Ok(self.key_store.delete(&self.storage_id(key)?)?)
    }
}

fn bundle_key_digest(key: &ServiceRegistrationKey) -> Result<String> {
    Ok(service_registration_key_digest(key)?)
}

fn io_protocol_error(action: &str, path: &Path, error: std::io::Error) -> IdentityError {
    IdentityError::Protocol(format!("failed to {action} {}: {error}", path.display()))
}

/// Verify the Provider proof of a service-registration receipt exactly as
/// `identity/identity-did.md` §3.7 receipt transcript step 4 requires of every
/// consumer, including the offline identity-bundle restore path.
///
/// `provider_did` MUST have been obtained independently of the receipt —
/// from the Provider's own resolution surface or an operator pin — and
/// `provider_log_bytes` MUST be the `did.jsonl` published for it. The complete
/// method-native history is verified here (SCID derivation from entry 0, the
/// entry hash chain, every entry proof and the update-key rotation
/// authorization), so no part of this decision rests on the transport that
/// delivered either input.
///
/// The steps follow the normative order: method-native history verification,
/// `project(provider_did) == provider_id` together with the bare
/// controller DID of `verificationMethod`, `assertionMethod` membership in the
/// DID Document that was effective at `issued_at`, then the Ed25519 detached
/// JWS itself. The verified history is returned so callers can additionally
/// pin the head against a separately obtained resolution commitment.
pub fn verify_registration_receipt_provider_proof(
    receipt: &ServiceRegistrationReceipt,
    provider_did: &Did,
    provider_log_bytes: &[u8],
) -> Result<crate::VerifiedDidWebvhLog> {
    let verified =
        crate::verify_did_webvh_v1_chain_and_witness_bytes(provider_did, provider_log_bytes, None)
            .map_err(|e| IdentityError::Protocol(e.to_string()))?
            .log;
    receipt.validate_provider_did(provider_did)?;
    let mut previous_version_time: Option<Timestamp> = None;
    for entry in &verified.entries {
        if previous_version_time.is_some_and(|previous| entry.version_created_at <= previous) {
            return Err(IdentityError::Protocol(
                "provider did:webvh history versionTime is not strictly increasing".to_owned(),
            ));
        }
        previous_version_time = Some(entry.version_created_at);
    }
    let effective = verified
        .entries
        .iter()
        .rev()
        .find(|entry| entry.version_created_at <= receipt.issued_at)
        .ok_or_else(|| {
            IdentityError::Protocol(
                "provider did:webvh history has no version effective when the receipt was issued"
                    .to_owned(),
            )
        })?;
    let document: ServiceDidDocument = serde_json::from_value(effective.state.clone())?;
    if document.id != *provider_did {
        return Err(IdentityError::Protocol(
            "provider did:webvh state at issuance is not the resolved provider DID".to_owned(),
        ));
    }
    arkret_signatures::service_identity::verify_registration_receipt_proof(receipt, &document)?;
    Ok(verified)
}

#[cfg(test)]
mod tests;
