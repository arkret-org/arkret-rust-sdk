//! Verified, self-hosted Station identity and disaster recovery.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arkret_canonical::Timestamp;
use arkret_keystore::KeyStore;
use arkret_models_identity::service_identity::{
    CanonicalServiceUrl, ServiceDidDocument, ServiceWebvhInceptionOperation,
};
use arkret_wire::{Did, DidCoreId, Hash, ServiceKind, project_did_to_core_id};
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
pub struct LocalDidCoreIdentity {
    pub service_id: DidCoreId,
    pub did: Did,
    #[serde(with = "station_kind")]
    pub service_kind: ServiceKind,
    pub public_base_url: CanonicalServiceUrl,
    pub signing_key_refs: Vec<DidCoreIdentityKeyRef>,
    pub active_signing_key_ref: DidCoreIdentityKeyRef,
    pub control_key_ref: DidCoreIdentityKeyRef,
    pub version_id: String,
    pub log_head_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub last_verified_at: Timestamp,
}

arkret_wire::wire_enum_subset!(station_kind, super::ServiceKind, Station);

impl LocalDidCoreIdentity {
    pub fn validate(&self) -> Result<()> {
        if self.service_kind != ServiceKind::Station || self.did.method() != "webvh" {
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
            || self.version_id.starts_with("ak:")
            || self
                .signing_key_refs
                .iter()
                .any(|key| key.as_str().trim().is_empty())
            || self.control_key_ref.as_str().trim().is_empty()
            || !self.log_head_digest.as_str().starts_with("sha256:")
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
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub stored_at: Timestamp,
}

impl StoredDidCoreIdentity {
    pub fn validate(&self) -> Result<()> {
        self.identity.validate()?;
        self.did_document
            .validate_for(&self.identity.public_base_url)?;
        if self.did_document.id != self.identity.did {
            return Err(IdentityError::Protocol(
                "stored service identity does not match DID document".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DidCoreIdentityBundle {
    pub schema: String,
    pub identity: StoredDidCoreIdentity,
    /// The complete method-native log, oldest entry first.
    pub webvh_history_entries: Vec<Value>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub exported_at: Timestamp,
}

impl DidCoreIdentityBundle {
    pub const SCHEMA: &'static str = arkret_wire::SchemaId::SERVICE_IDENTITY_BUNDLE_V1;

    pub fn validate(&self) -> Result<()> {
        if self.schema != Self::SCHEMA || self.webvh_history_entries.is_empty() {
            return Err(IdentityError::Protocol(
                "identity bundle schema or WebVH history is incomplete".to_owned(),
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
        let initial_url = &inception
            .state
            .service
            .iter()
            .find(|e| e.service_kind == ServiceKind::Station)
            .ok_or_else(|| IdentityError::Protocol("missing Station endpoint".to_owned()))?
            .service_endpoint;
        inception.validate_for(initial_url)?;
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
        if self.identity.identity.log_head_digest.as_str()
            != arkret_canonical::canonical_sha256(head)?
        {
            return Err(IdentityError::Protocol(
                "service identity log head digest mismatch".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DidCoreIdentityDiagnostic {
    KeyMismatch,
    RestoreFailed,
    FirstProvisioningRequired,
    RegistrationKeyDrift,
    Conflict,
    RotationMaterialLost,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DidCoreIdentityState {
    Ready {
        identity: LocalDidCoreIdentity,
    },
    RegistrationKeyDrift {
        identity: LocalDidCoreIdentity,
        configured_public_base_url: CanonicalServiceUrl,
    },
    RotationMaterialLost {
        identity: LocalDidCoreIdentity,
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
            | Self::RotationMaterialLost { identity }
            | Self::RegistrationKeyDrift { identity, .. } => Some(identity),
            Self::Faulted { .. } => None,
        }
    }
    pub fn is_ready(&self) -> bool {
        self.identity().is_some()
    }
    pub fn validate(&self) -> Result<()> {
        if let Some(identity) = self.identity() {
            identity.validate()?;
        }
        match self {
            Self::RegistrationKeyDrift {
                identity,
                configured_public_base_url,
            } if &identity.public_base_url == configured_public_base_url => {
                return Err(IdentityError::Protocol(
                    "registration key drift requires a distinct configured URL".to_owned(),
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
    fn load(&self) -> Result<Option<DidCoreIdentityBundle>>;
    /// Bind an existing deployment to its stable identity across location changes.
    fn load_for_service(&self, expected: &DidCoreId) -> Result<Option<DidCoreIdentityBundle>> {
        let bundle = self.load()?;
        if bundle
            .as_ref()
            .is_some_and(|b| &b.identity.identity.service_id != expected)
        {
            return Err(IdentityError::Protocol(
                "stored bundle belongs to another service".into(),
            ));
        }
        Ok(bundle)
    }
    fn store(&self, bundle: &DidCoreIdentityBundle) -> Result<()>;
    fn delete(&self) -> Result<()>;
}

fn decode_stored_identity_bundle(bytes: &[u8]) -> Result<DidCoreIdentityBundle> {
    Ok(serde_json::from_slice(bytes)?)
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

    fn path_for(&self) -> PathBuf {
        self.directory.join("service-identity.json")
    }
}

fn replace_bundle(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let (temporary, mut file) = loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let temporary = path.with_extension(format!("tmp-{}-{id}", std::process::id()));
        match options.open(&temporary) {
            Ok(file) => break (temporary, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let result = write(&mut file).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

impl IdentityBundleBackend for FileIdentityBundleBackend {
    fn probe(&self) -> IdentityBundleBackendAvailability {
        match fs::create_dir_all(&self.directory) {
            Ok(()) => IdentityBundleBackendAvailability::Available,
            Err(error) => IdentityBundleBackendAvailability::Unavailable(error.to_string()),
        }
    }

    fn load(&self) -> Result<Option<DidCoreIdentityBundle>> {
        let path = self.path_for();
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
        let path = self.path_for();
        let bytes = serde_json::to_vec_pretty(bundle)?;
        replace_bundle(&path, |file| file.write_all(&bytes))
            .map_err(|error| io_protocol_error("commit identity bundle", &path, error))
    }

    fn delete(&self) -> Result<()> {
        let path = self.path_for();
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

    fn storage_id(&self) -> String {
        format!("{}:service-identity", self.namespace)
    }
}

impl IdentityBundleBackend for KeyStoreIdentityBundleBackend {
    fn probe(&self) -> IdentityBundleBackendAvailability {
        match self.key_store.list() {
            Ok(_) => IdentityBundleBackendAvailability::Available,
            Err(error) => IdentityBundleBackendAvailability::Unavailable(error.to_string()),
        }
    }

    fn load(&self) -> Result<Option<DidCoreIdentityBundle>> {
        let id = self.storage_id();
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
        let id = self.storage_id();
        Ok(self.key_store.store(&id, &serde_json::to_vec(bundle)?)?)
    }

    fn delete(&self) -> Result<()> {
        Ok(self.key_store.delete(&self.storage_id())?)
    }
}

fn io_protocol_error(action: &str, path: &Path, error: std::io::Error) -> IdentityError {
    IdentityError::Protocol(format!("failed to {action} {}: {error}", path.display()))
}

#[cfg(test)]
mod tests;
