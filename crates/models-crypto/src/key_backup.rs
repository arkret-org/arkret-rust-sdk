//! End-to-end encrypted `secret_storage` backup models.
//!
//! Backup records are bound to current authority commits and local encryption
//! material; they do not carry producer ordering coordinates.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_wire::{
    ActorId, BackupId, BackupSeriesId, Base64UrlString, DeviceId, DidUrl, EventId,
    HPKE_SUITE_X25519_CHACHA20POLY1305_V1, Hash, ReasonCode, Result, SchemaId, Sha256Digest,
    StreamCommitId, WireError, XExtensionMap,
};
use serde::de::Error as _;
use serde::ser::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::{
    RecoveryBackupHpkeSuite, RecoveryKeyAgreementUse, RecoveryMethod, RecoveryPolicy,
    RecoveryPolicyRef,
};

fn validate_contents(contents: &[SecretStorageContentIndex]) -> Result<()> {
    if !(1..=64).contains(&contents.len()) {
        return protocol("key backup contents must contain 1 to 64 items");
    }
    let mut identities = std::collections::BTreeSet::new();
    let mut core_refs = std::collections::BTreeSet::new();
    for (position, item) in contents.iter().enumerate() {
        item.validate()?;
        if contents.len() > 1
            && (item.is_sidecar_item()
                || ((item.item_kind == SecretStorageItemKind::ContentEpochRoot)
                    != (contents[0].item_kind == SecretStorageItemKind::ContentEpochRoot)))
        {
            return protocol("capture and content roots cannot be mixed with other backup items");
        }
        if !identities.insert((item.item_kind, &item.secret_id)) {
            return protocol("duplicate key backup item identity");
        }
        if item.root_ref.is_some()
            && contents[..position].iter().any(|other| {
                item.root_ref == other.root_ref || item.root_context == other.root_context
            })
        {
            return protocol("duplicate content root commitment or context");
        }
        if let Some(reference) = &item.key_ref {
            if !core_refs.insert(reference) {
                return protocol("duplicate mls_account_secret key_ref");
            }
        }
    }
    Ok(())
}

pub(crate) fn serialize_nonempty_contents<S>(
    contents: &[SecretStorageContentIndex],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    validate_contents(contents).map_err(S::Error::custom)?;
    contents.serialize(serializer)
}

pub(crate) fn deserialize_nonempty_contents<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<SecretStorageContentIndex>, D::Error>
where
    D: Deserializer<'de>,
{
    let contents = Vec::<SecretStorageContentIndex>::deserialize(deserializer)?;
    validate_contents(&contents).map_err(D::Error::custom)?;
    Ok(contents)
}

/// The only backup class in the authority-commit core.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    SecretStorage,
}

impl BackupKind {
    pub const fn as_str(self) -> &'static str {
        "secret_storage"
    }
    pub fn hkdf_info(self, subdomain: &str) -> String {
        format!("arkret-key-backup/secret_storage/{subdomain}/v1")
    }
}

impl TryFrom<&str> for BackupKind {
    type Error = String;
    fn try_from(value: &str) -> std::result::Result<Self, Self::Error> {
        match value {
            "secret_storage" => Ok(Self::SecretStorage),
            other => Err(format!("unsupported backup_kind {other}")),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBackupSourceCommitRef {
    pub stream_commit_id: StreamCommitId,
    #[serde(rename = "device_generation")]
    pub device_generation_ref: u64,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(try_from = "KeyBackupEnvelopeWire")]
pub struct KeyBackup {
    pub backup_id: BackupId,
    pub actor_id: ActorId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub device_id: Option<DeviceId>,
    pub backup_kind: BackupKind,
    /// Absence defaults to false; an explicit false remains a signed member.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub secret_storage_mixed: Option<bool>,
    pub backup_version: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub expires_at: Option<Timestamp>,
    pub encryption: KeyBackupEncryption,
    pub domain_separation: KeyBackupDomainSeparation,
    #[serde(
        serialize_with = "serialize_nonempty_contents",
        deserialize_with = "deserialize_nonempty_contents"
    )]
    pub contents: Vec<SecretStorageContentIndex>,
    pub ciphertext: Base64UrlString,
    pub ciphertext_digest: Hash,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub plaintext_commitment: Option<Hash>,
    pub signature_proof: KeyBackupSignatureProof,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub retention: Option<KeyBackupRetention>,
    pub series_id: BackupSeriesId,
    pub series_sequence: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub supersedes_id: Option<BackupId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub supersedes_digest: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub source_commit_ref: Option<KeyBackupSourceCommitRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub recovery_policy_ref: Option<RecoveryPolicyRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub authorization_binding: Option<crate::RealmActorBackupAuthorizationBinding>,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

/// Exact stored and signed envelope. Derived metadata is reconstructed from
/// the profile and canonical ciphertext. It is never supplied by the peer.
#[derive(Clone, Serialize, Deserialize)]
struct KeyBackupEnvelopeWire {
    backup_id: BackupId,
    actor_id: ActorId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    device_id: Option<DeviceId>,
    /// Absence defaults to false; an explicit false remains a signed member.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    secret_storage_mixed: Option<bool>,
    backup_version: String,
    series_id: BackupSeriesId,
    series_sequence: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    supersedes_id: Option<BackupId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    supersedes_digest: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    source_commit_ref: Option<KeyBackupSourceCommitRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    recovery_policy_ref: Option<RecoveryPolicyRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    expires_at: Option<Timestamp>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    created_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    updated_at: Option<Timestamp>,
    encryption: KeyBackupEncryption,
    #[serde(
        serialize_with = "serialize_nonempty_contents",
        deserialize_with = "deserialize_nonempty_contents"
    )]
    contents: Vec<SecretStorageContentIndex>,
    ciphertext: Base64UrlString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    plaintext_commitment: Option<Hash>,
    signature_proof: KeyBackupSignatureProof,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    authorization_binding: Option<crate::RealmActorBackupAuthorizationBinding>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    retention: Option<KeyBackupRetention>,
    #[serde(default, flatten)]
    extra: XExtensionMap,
}

/// Exact PUT entity. The authenticated route is the only source of backup_id.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct KeyBackupUpload {
    actor_id: ActorId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    device_id: Option<DeviceId>,
    /// Absence defaults to false; an explicit false remains a signed member.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    secret_storage_mixed: Option<bool>,
    backup_version: String,
    series_id: BackupSeriesId,
    series_sequence: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    supersedes_id: Option<BackupId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    supersedes_digest: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    source_commit_ref: Option<KeyBackupSourceCommitRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    recovery_policy_ref: Option<RecoveryPolicyRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    expires_at: Option<Timestamp>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    created_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    updated_at: Option<Timestamp>,
    encryption: KeyBackupEncryption,
    #[serde(
        serialize_with = "serialize_nonempty_contents",
        deserialize_with = "deserialize_nonempty_contents"
    )]
    contents: Vec<SecretStorageContentIndex>,
    ciphertext: Base64UrlString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    plaintext_commitment: Option<Hash>,
    signature_proof: KeyBackupSignatureProof,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    authorization_binding: Option<crate::RealmActorBackupAuthorizationBinding>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    retention: Option<KeyBackupRetention>,
    #[serde(default, flatten)]
    extra: XExtensionMap,
}

impl<'de> Deserialize<'de> for KeyBackupUpload {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let upload = Self::deserialize(d)?;
        upload.validate().map_err(serde::de::Error::custom)?;
        Ok(upload)
    }
}
impl Serialize for KeyBackupUpload {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(S::Error::custom)?;
        Self::serialize(self, s)
    }
}
impl KeyBackupUpload {
    pub fn bind_path(self, backup_id: BackupId) -> Result<KeyBackup> {
        KeyBackup::try_from(KeyBackupEnvelopeWire {
            backup_id,
            actor_id: self.actor_id,
            device_id: self.device_id,
            secret_storage_mixed: self.secret_storage_mixed,
            backup_version: self.backup_version,
            created_at: self.created_at,
            updated_at: self.updated_at,
            expires_at: self.expires_at,
            encryption: self.encryption,
            contents: self.contents,
            ciphertext: self.ciphertext,
            plaintext_commitment: self.plaintext_commitment,
            signature_proof: self.signature_proof,
            retention: self.retention,
            series_id: self.series_id,
            series_sequence: self.series_sequence,
            supersedes_id: self.supersedes_id,
            supersedes_digest: self.supersedes_digest,
            source_commit_ref: self.source_commit_ref,
            recovery_policy_ref: self.recovery_policy_ref,
            authorization_binding: self.authorization_binding,
            extra: self.extra,
        })
    }
}

impl KeyBackup {
    pub fn upload_for_path(&self, backup_id: &BackupId) -> Result<KeyBackupUpload> {
        if &self.backup_id != backup_id {
            return protocol("key backup path differs from the signed envelope");
        }
        self.validate()?;
        Ok(self.upload())
    }
    fn upload(&self) -> KeyBackupUpload {
        KeyBackupUpload {
            actor_id: self.actor_id.clone(),
            device_id: self.device_id.clone(),
            secret_storage_mixed: self.secret_storage_mixed,
            backup_version: self.backup_version.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            expires_at: self.expires_at,
            encryption: self.encryption.clone(),
            contents: self.contents.clone(),
            ciphertext: self.ciphertext.clone(),
            plaintext_commitment: self.plaintext_commitment.clone(),
            signature_proof: self.signature_proof.clone(),
            retention: self.retention.clone(),
            series_id: self.series_id.clone(),
            series_sequence: self.series_sequence,
            supersedes_id: self.supersedes_id.clone(),
            supersedes_digest: self.supersedes_digest.clone(),
            source_commit_ref: self.source_commit_ref.clone(),
            recovery_policy_ref: self.recovery_policy_ref.clone(),
            authorization_binding: self.authorization_binding.clone(),
            extra: self.extra.clone(),
        }
    }
}

impl Serialize for KeyBackup {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(S::Error::custom)?;
        KeyBackupEnvelopeWire {
            backup_id: self.backup_id.clone(),
            actor_id: self.actor_id.clone(),
            device_id: self.device_id.clone(),
            secret_storage_mixed: self.secret_storage_mixed,
            backup_version: self.backup_version.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            expires_at: self.expires_at,
            encryption: self.encryption.clone(),
            contents: self.contents.clone(),
            ciphertext: self.ciphertext.clone(),
            plaintext_commitment: self.plaintext_commitment.clone(),
            signature_proof: self.signature_proof.clone(),
            retention: self.retention.clone(),
            series_id: self.series_id.clone(),
            series_sequence: self.series_sequence,
            supersedes_id: self.supersedes_id.clone(),
            supersedes_digest: self.supersedes_digest.clone(),
            source_commit_ref: self.source_commit_ref.clone(),
            recovery_policy_ref: self.recovery_policy_ref.clone(),
            authorization_binding: self.authorization_binding.clone(),
            extra: self.extra.clone(),
        }
        .serialize(serializer)
    }
}

impl TryFrom<KeyBackupEnvelopeWire> for KeyBackup {
    type Error = WireError;
    fn try_from(wire: KeyBackupEnvelopeWire) -> Result<Self> {
        let ciphertext = arkret_canonical::base64url_decode(wire.ciphertext.as_str())
            .map_err(|error| WireError::Protocol(error.to_string()))?;
        if arkret_canonical::base64url_encode(&ciphertext) != wire.ciphertext.as_str() {
            return protocol("key backup ciphertext must be canonical Base64URL");
        }
        let record = Self {
            backup_kind: BackupKind::SecretStorage,
            domain_separation: KeyBackupDomainSeparation::default(),
            ciphertext_digest: Hash::new(arkret_canonical::sha256_digest(&ciphertext))
                .map_err(|error| WireError::Protocol(error.to_string()))?,
            backup_id: wire.backup_id,
            actor_id: wire.actor_id,
            device_id: wire.device_id,
            secret_storage_mixed: wire.secret_storage_mixed,
            backup_version: wire.backup_version,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
            expires_at: wire.expires_at,
            encryption: wire.encryption,
            contents: wire.contents,
            ciphertext: wire.ciphertext,
            plaintext_commitment: wire.plaintext_commitment,
            signature_proof: wire.signature_proof,
            retention: wire.retention,
            series_id: wire.series_id,
            series_sequence: wire.series_sequence,
            supersedes_id: wire.supersedes_id,
            supersedes_digest: wire.supersedes_digest,
            source_commit_ref: wire.source_commit_ref,
            recovery_policy_ref: wire.recovery_policy_ref,
            authorization_binding: wire.authorization_binding,
            extra: wire.extra,
        };
        record.validate()?;
        Ok(record)
    }
}

impl KeyBackup {
    /// Owner-addressed, original Agent deposit (`sidecar_agent_runtime_deposit`):
    /// a single Sidecar Realm chat root or Agent-produced Call capture segment key.
    pub fn is_sidecar_deposit(&self) -> bool {
        self.signature_proof.agent_authorization_event_ref.is_some()
            && matches!(self.contents.as_slice(), [item] if item.is_sidecar_deposit_item())
    }
    pub fn validate_deposit_author(&self, agent: &arkret_wire::AccountId) -> Result<()> {
        self.validate()?;
        let method = &self.signature_proof.verification_method;
        if !self.is_sidecar_deposit()
            || !self
                .actor_id
                .as_account_id()
                .is_some_and(|owner| owner != agent && owner.station_id == agent.station_id)
            || !method
                .as_str()
                .split_once('#')
                .is_some_and(|(controller, _)| {
                    arkret_wire::Did::new(controller.to_owned())
                        .and_then(|did| arkret_wire::project_did_to_core_id(&did))
                        .is_ok_and(|core| core == agent.principal_id)
                })
        {
            return protocol("Sidecar deposit signer is not bound to this owner and Agent");
        }
        Ok(())
    }

    pub const SCHEMA: &'static str = SchemaId::KEY_BACKUP_V1;

    pub fn validate(&self) -> Result<()> {
        self.domain_separation.validate()?;
        self.validate_ciphertext_digest()?;
        self.upload().validate()
    }
}
impl KeyBackupUpload {
    fn validate(&self) -> Result<()> {
        const MAX_INTEGER: u64 = 9_007_199_254_740_991;
        if self.series_sequence > MAX_INTEGER {
            return protocol("series_sequence must be a safe integer");
        }
        self.signature_proof.validate()?;
        let native = match &self.actor_id {
            ActorId::Realm { realm_actor_id } => {
                realm_actor_id.validate()?;
                let binding = self.authorization_binding.as_ref().ok_or_else(|| {
                    WireError::Protocol(
                        "native backup requires its accepted public auth binding".into(),
                    )
                })?;
                binding.validate()?;
                if self.expires_at.is_some()
                    || self.source_commit_ref.is_some()
                    || self.recovery_policy_ref.is_some()
                    || self.device_id.is_none()
                    || self.signature_proof.device_authorize_event_id.is_none()
                    || self.signature_proof.agent_authorization_event_ref.is_some()
                    || self.signature_proof.signature_algorithm
                        != KeyBackupSignatureAlgorithm::Ed25519
                    || self.encryption.recipient_method
                        != KeyBackupRecipientMethod::RealmActorRecovery
                    || self.encryption.hpke_suite.as_deref()
                        != Some(HPKE_SUITE_X25519_CHACHA20POLY1305_V1)
                    || self.contents.len() != 1
                    || self.contents[0].item_kind != SecretStorageItemKind::ContentEpochRoot
                {
                    return protocol(
                        "native root backup cannot borrow expiry, Account, Agent or PCR authority",
                    );
                }
                true
            }
            _ => {
                if self.authorization_binding.is_some()
                    || self.encryption.recipient_method
                        == KeyBackupRecipientMethod::RealmActorRecovery
                {
                    return protocol("native backup authority is restricted to a Realm actor");
                }
                false
            }
        };
        if self
            .contents
            .iter()
            .any(SecretStorageContentIndex::is_sidecar_item)
            && (self.contents.len() != 1
                || self.actor_id.as_account_id().is_none()
                || self.secret_storage_mixed.unwrap_or(false)
                || native
                || self.encryption.recipient_method != KeyBackupRecipientMethod::RecoveryPublicKey
                || self.encryption.hpke_suite.as_deref()
                    != Some(HPKE_SUITE_X25519_CHACHA20POLY1305_V1)
                || self.encryption.aead.name != KeyBackupAeadName::Chacha20Poly1305)
        {
            return protocol("Sidecar backup requires a single recovery HPKE item for its owner");
        }
        if self.signature_proof.agent_authorization_event_ref.is_some()
            && (!matches!(self.contents.as_slice(),[item] if item.is_sidecar_deposit_item())
                || self.actor_id.as_account_id().is_none()
                || self.secret_storage_mixed.unwrap_or(false)
                || native
                || (self.contents[0].item_kind == SecretStorageItemKind::ContentEpochRoot
                    && self.recovery_policy_ref.is_none())
                || self.encryption.recipient_method != KeyBackupRecipientMethod::RecoveryPublicKey
                || self.encryption.hpke_suite.as_deref()
                    != Some(HPKE_SUITE_X25519_CHACHA20POLY1305_V1)
                || self.encryption.aead.name != KeyBackupAeadName::Chacha20Poly1305
                || self.signature_proof.signature_algorithm != KeyBackupSignatureAlgorithm::Ed25519
                || self.source_commit_ref.is_some()
                || self.device_id.is_some())
        {
            return protocol(
                "Agent backup is restricted to a single owner-addressed Sidecar deposit",
            );
        }
        self.encryption.validate()?;
        if self.secret_storage_mixed.unwrap_or(false)
            && self.encryption.recipient_method == KeyBackupRecipientMethod::PassphraseKdf
            && !self.encryption.kdf.as_ref().is_some_and(|kdf| {
                kdf.name == KeyBackupKdfName::Argon2id
                    && kdf.parameters.memory_kib.is_some_and(|v| v >= 262_144)
                    && kdf.parameters.iterations.is_some_and(|v| v >= 4)
            })
        {
            return protocol(
                "mixed backup requires Argon2id with at least 256 MiB and four iterations",
            );
        }
        let root_count = self
            .contents
            .iter()
            .filter(|item| item.item_kind == SecretStorageItemKind::ContentEpochRoot)
            .count();
        if root_count > 0
            && (root_count != self.contents.len()
                || self.secret_storage_mixed.unwrap_or(false)
                || (!native
                    && self.encryption.recipient_method
                        != KeyBackupRecipientMethod::RecoveryPublicKey)
                || self
                    .encryption
                    .hpke_suite
                    .as_deref()
                    .is_some_and(|suite| suite != HPKE_SUITE_X25519_CHACHA20POLY1305_V1)
                || self.encryption.aead.name != KeyBackupAeadName::Chacha20Poly1305)
        {
            return protocol("content roots require an unmixed default recovery HPKE block");
        }
        validate_contents(&self.contents)?;
        if self.expires_at.is_some()
            && self.contents.iter().any(|item| {
                !matches!(
                    item.item_kind,
                    SecretStorageItemKind::ContentEpochRoot
                        | SecretStorageItemKind::CallCaptureSegmentKey
                )
            })
        {
            return protocol("core key backup must not expire");
        }
        if !self.backup_version.starts_with("kb_") || self.backup_version.len() < 4 {
            return protocol("key backup backup_version must use the kb_ profile");
        }
        match self.series_sequence {
            0 if self.supersedes_id.is_some() || self.supersedes_digest.is_some() => {
                return protocol("key backup genesis must not carry supersession fields");
            }
            1.. if self.supersedes_id.is_none() || self.supersedes_digest.is_none() => {
                return protocol("key backup successor requires prior backup id and digest");
            }
            _ => {}
        }
        if self
            .source_commit_ref
            .as_ref()
            .is_some_and(|source| !(1..=MAX_INTEGER).contains(&source.device_generation_ref))
        {
            return protocol("key backup source_commit_ref generation must be positive");
        }
        if self
            .recovery_policy_ref
            .as_ref()
            .is_some_and(|reference| !(1..=MAX_INTEGER).contains(&reference.policy_revision))
        {
            return protocol("key backup recovery_policy_ref version must be positive");
        }
        if self.encryption.recipient_method == KeyBackupRecipientMethod::RecoveryPublicKey
            && self.recovery_policy_ref.is_none()
        {
            return protocol("recovery_public_key key backup requires recovery_policy_ref");
        }
        if self
            .device_id
            .as_ref()
            .is_some_and(|id| self.signature_proof.device_id.as_ref() != Some(id))
        {
            return protocol("key backup signer device does not match device_id");
        }
        if self
            .expires_at
            .is_some_and(|expires| expires <= self.created_at)
            || self
                .updated_at
                .is_some_and(|updated| updated < self.created_at)
        {
            return protocol("key backup timestamps are inconsistent");
        }
        Ok(())
    }
}
impl KeyBackup {
    /// Verify the locally derived address before using it for a challenge or receipt.
    pub fn validate_ciphertext_digest(&self) -> Result<()> {
        let ciphertext = arkret_canonical::base64url_decode(self.ciphertext.as_str())
            .map_err(|error| WireError::Protocol(error.to_string()))?;
        if arkret_canonical::base64url_encode(&ciphertext) != self.ciphertext.as_str()
            || arkret_canonical::sha256_digest(&ciphertext) != self.ciphertext_digest.as_str()
        {
            return protocol("backup ciphertext does not match its canonical SHA-256 address");
        }
        Ok(())
    }

    pub fn validate_native_recipient(
        &self,
        recipient: &crate::RealmActorContentBackupRecipient,
    ) -> Result<()> {
        self.validate()?;
        recipient.validate()?;
        if self.authorization_binding.is_none()
            || self.encryption.recipient_key_ref.as_deref()
                != Some(recipient.key_agreement_ref.as_str())
            || self.encryption.hpke_suite.as_deref() != Some(HPKE_SUITE_X25519_CHACHA20POLY1305_V1)
        {
            return protocol("native backup differs from its accepted archive recipient");
        }
        Ok(())
    }

    /// Bind a recovery-public-key envelope to an independently authenticated
    /// policy. The caller must establish that this is the accepted current
    /// policy in the same authority transaction as admission; this pure check
    /// neither verifies its signature nor grants cross-subject custody.
    pub fn validate_recovery_recipient(
        &self,
        policy: &RecoveryPolicy,
        evaluated_at: Timestamp,
    ) -> Result<()> {
        self.validate()?;
        let mismatch = |message: &str| WireError::ProtocolCode {
            code: arkret_wire::ErrorCode::RecoveryPolicyMismatch,
            message: message.to_owned(),
        };
        if self.encryption.recipient_method != KeyBackupRecipientMethod::RecoveryPublicKey {
            return Err(mismatch("backup does not select a recovery public key"));
        }
        BackupRecoveryRecipient {
            subject: &self.actor_id,
            policy_ref: self.recovery_policy_ref.as_ref().ok_or_else(|| {
                mismatch("recovery public key backup has no recovery policy reference")
            })?,
            key_agreement_ref: self
                .encryption
                .recipient_key_ref
                .as_deref()
                .unwrap_or_default(),
            hpke_suite: self.encryption.hpke_suite.as_deref(),
        }
        .validate(policy, evaluated_at)
    }

    pub fn signing_payload_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut value = serde_json::to_value(self)?;
        value
            .get_mut("signature_proof")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| WireError::Protocol("missing key backup signature_proof".to_owned()))?
            .remove("signature");
        Ok(arkret_canonical::canonical_json_bytes(&value)?)
    }
}

/// Borrowed SDK-local recipient inputs from an independently authenticated
/// immutable envelope or admission record. This is not a wire carrier or a
/// proof of native storage, policy freshness or cross-subject custody.
pub struct BackupRecoveryRecipient<'a> {
    pub subject: &'a ActorId,
    pub policy_ref: &'a RecoveryPolicyRef,
    pub key_agreement_ref: &'a str,
    pub hpke_suite: Option<&'a str>,
}

impl BackupRecoveryRecipient<'_> {
    pub fn validate(&self, policy: &RecoveryPolicy, evaluated_at: Timestamp) -> Result<()> {
        policy.validate_shape()?;
        let mismatch = |message: &str| WireError::ProtocolCode {
            code: arkret_wire::ErrorCode::RecoveryPolicyMismatch,
            message: message.to_owned(),
        };
        let policy_subject = self.subject;
        let reference = self.policy_ref;
        if policy_subject.as_account_id() != Some(&policy.account_id)
            || reference.policy_id != policy.policy_id
            || reference.policy_revision != policy.policy_revision
        {
            return Err(mismatch(
                "backup does not identify the accepted subject policy",
            ));
        }
        if policy.issued_at > evaluated_at
            || policy.not_before.is_some_and(|at| at > evaluated_at)
            || policy.expires_at.is_some_and(|at| at <= evaluated_at)
        {
            return Err(mismatch(
                "backup recipient policy is outside its validity window",
            ));
        }
        let recipient = self.key_agreement_ref;
        let suite = recovery_backup_hpke_suite(self.hpke_suite)?;
        let mut matches = policy
            .methods
            .iter()
            .filter_map(|method| match method {
                RecoveryMethod::RecoveryUnlock { keys } => Some(keys),
                _ => None,
            })
            .flatten()
            .map(|key| &key.backup_hpke)
            .filter(|entry| entry.key_agreement_ref.as_str() == recipient);
        let agreement = matches
            .next()
            .ok_or_else(|| mismatch("backup recipient is not an inline backup HPKE agreement"))?;
        if matches.next().is_some()
            || agreement.r#use != RecoveryKeyAgreementUse::BackupHpke
            || agreement.revoked_at.is_some()
            || agreement.not_before > evaluated_at
            || agreement.expires_at <= evaluated_at
        {
            return Err(mismatch(
                "backup recipient is ambiguous or not currently usable",
            ));
        }
        if !agreement.hpke_suites.contains(&suite) {
            return Err(WireError::ProtocolCode {
                code: arkret_wire::ErrorCode::UnsupportedHpkeSuite,
                message: "backup HPKE suite is not allowed by its recipient".to_owned(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod key_backup_extension_tests {
    use serde_json::{Value, json};

    use super::KeyBackup;

    #[test]
    fn core_index_requires_the_stable_sha256_commitment_and_distinct_identities() {
        let secret = std::array::from_fn(|index| index as u8);
        let reference = crate::core_item_key_ref_mls_account_secret(&secret);
        assert_eq!(
            reference.as_str(),
            "sha256:c059fc04add881b76d02238abd0352fe0b88fe50ceac2f34b198dfd299357ba2"
        );
        let first =
            json!({"item_kind":"mls_account_secret", "secret_id":"core.1", "key_ref":reference});
        let valid: super::SecretStorageContentIndex =
            serde_json::from_value(first.clone()).unwrap();
        super::validate_contents(std::slice::from_ref(&valid)).unwrap();
        let mut changed = first.clone();
        changed["secret_id"] = json!("core.2");
        let duplicate_ref = serde_json::from_value(changed).unwrap();
        assert!(super::validate_contents(&[valid.clone(), duplicate_ref]).is_err());
        let mut changed = first.clone();
        changed["key_ref"] = json!(crate::core_item_key_ref_mls_account_secret(&[42; 32]));
        let duplicate_id = serde_json::from_value(changed).unwrap();
        assert!(super::validate_contents(&[valid, duplicate_id]).is_err());
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../arkret/spec/v1/artifacts/fixtures/key-backup-hardening-fixture.json"
        ))
        .unwrap();
        let packet: KeyBackup =
            serde_json::from_value(fixture["cases"][1]["envelope"].clone()).unwrap();
        let summary = json!({"backup_id":packet.backup_id, "actor_id":packet.actor_id, "backup_kind":packet.backup_kind,"backup_version":packet.backup_version,"series_id":packet.series_id,"series_sequence":packet.series_sequence,"created_at":fixture["cases"][1]["envelope"]["created_at"],"ciphertext_digest":packet.ciphertext_digest,"encryption":{"recipient_kind":packet.encryption.recipient_method},"contents":[first.clone()]});
        serde_json::from_value::<crate::KeyBackupSummary>(summary.clone())
            .expect("closed backup metadata fixture");
        for contents in [json!([]), json!([first.clone(), first.clone()])] {
            let mut invalid = summary.clone();
            invalid["contents"] = contents;
            assert!(serde_json::from_value::<crate::KeyBackupSummary>(invalid).is_err());
        }
        for invalid in [
            json!({"item_kind":"mls_account_secret", "secret_id":"core.1"}),
            json!({"item_kind":"account_data_namespace_key", "secret_id":"core.1", "key_ref":reference}),
            json!({"item_kind":"mls_account_secret", "secret_id":"core.1", "key_ref":format!("blake3:{}", "01".repeat(32))}),
            json!({"item_kind":"mls_account_secret", "secret_id":"core.1", "key_ref":"01".repeat(32)}),
        ] {
            assert!(serde_json::from_value::<super::SecretStorageContentIndex>(invalid).is_err());
        }
    }

    #[test]
    fn envelope_accepts_only_registered_extension_keys() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../arkret/spec/v1/artifacts/fixtures/key-backup-hardening-fixture.json"
        ))
        .unwrap();
        let mut envelope = fixture["cases"][1]["envelope"].clone();
        envelope["x_vendor_hint"] = json!({"display_only": true});
        let backup: KeyBackup = serde_json::from_value(envelope.clone()).unwrap();
        assert_eq!(serde_json::to_value(backup).unwrap(), envelope);

        for key in ["vendor_hint", "x_Vendor", "x_"] {
            let mut invalid = envelope.clone();
            invalid.as_object_mut().unwrap().remove("x_vendor_hint");
            invalid[key] = json!(true);
            assert!(
                serde_json::from_value::<KeyBackup>(invalid).is_err(),
                "{key}"
            );
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyBackupRecipientMethod {
    PassphraseKdf,
    RecoveryPublicKey,
    SecretStorageKey,
    RealmActorRecovery,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyBackupEncryption {
    #[serde(rename = "recipient_kind")]
    pub recipient_method: KeyBackupRecipientMethod,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub recipient_key_ref: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub hpke_suite: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub kdf: Option<KeyBackupKdf>,
    pub aead: KeyBackupAead,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub key_commitment: Option<Hash>,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

fn recovery_backup_hpke_suite(selector: Option<&str>) -> Result<RecoveryBackupHpkeSuite> {
    let suite = selector.unwrap_or(HPKE_SUITE_X25519_CHACHA20POLY1305_V1);
    serde_json::from_value(Value::String(suite.to_owned())).map_err(|_| WireError::ProtocolCode {
        code: arkret_wire::ErrorCode::UnsupportedHpkeSuite,
        message: "unsupported recovery backup HPKE suite".to_owned(),
    })
}

impl KeyBackupEncryption {
    pub fn validate(&self) -> Result<()> {
        self.aead
            .validate_aead_profile()
            .map_err(|reason| WireError::Protocol(reason.to_owned()))?;
        match self.recipient_method {
            KeyBackupRecipientMethod::PassphraseKdf => {
                let Some(kdf) = &self.kdf else {
                    return protocol("passphrase_kdf requires kdf");
                };
                kdf.validate().map_err(WireError::Protocol)?;
                if self.recipient_key_ref.is_some()
                    || self.hpke_suite.is_some()
                    || self.aead.nonce.is_none()
                    || self.aead.enc.is_some()
                    || self.aead.nonce_salt.is_none()
                    || self.aead.name != KeyBackupAeadName::Xchacha20Poly1305
                    || self.key_commitment.is_none()
                    || self
                        .key_commitment
                        .as_ref()
                        .is_some_and(|hash| !hash.as_str().starts_with("sha256:"))
                {
                    return protocol("passphrase_kdf has inconsistent encryption fields");
                }
                if self.aead.nonce.as_ref().is_none_or(|nonce| {
                    arkret_canonical::base64url_decode(nonce.as_str()).map_or(true, |bytes| {
                        bytes.len() != 24
                            || arkret_canonical::base64url_encode(&bytes) != nonce.as_str()
                    })
                }) || self.aead.nonce_salt.as_ref().is_none_or(|salt| {
                    arkret_canonical::base64url_decode(salt.as_str()).map_or(true, |bytes| {
                        bytes.len() < 16
                            || salt.as_str().len() > 128
                            || arkret_canonical::base64url_encode(&bytes) != salt.as_str()
                    })
                }) {
                    return protocol("passphrase_kdf nonce length is invalid");
                }
            }
            KeyBackupRecipientMethod::SecretStorageKey => {
                if self.kdf.is_some()
                    || self.hpke_suite.is_some()
                    || self.recipient_key_ref.as_deref().is_none_or(str::is_empty)
                    || self.aead.enc.is_some()
                    || self.aead.nonce_salt.is_some()
                    || self.aead.nonce.as_ref().is_none_or(|nonce| {
                        arkret_canonical::base64url_decode(nonce.as_str()).map_or(true, |raw| {
                            raw.len()
                                != if self.aead.name == KeyBackupAeadName::Xchacha20Poly1305 {
                                    24
                                } else {
                                    12
                                }
                        })
                    })
                {
                    return protocol("secret_storage_key has inconsistent encryption fields");
                }
            }
            KeyBackupRecipientMethod::RecoveryPublicKey
            | KeyBackupRecipientMethod::RealmActorRecovery => {
                if self.kdf.is_some()
                    || self.recipient_key_ref.as_deref().is_none_or(str::is_empty)
                    || self.key_commitment.is_some()
                    || self.aead.nonce.is_some()
                    || self.aead.nonce_salt.is_some()
                    || self.aead.enc.as_ref().is_none_or(|enc| {
                        arkret_canonical::base64url_decode(enc.as_str())
                            .map_or(true, |bytes| bytes.len() != 32)
                    })
                {
                    return protocol("recovery_public_key has inconsistent encryption fields");
                }
                let suite = recovery_backup_hpke_suite(self.hpke_suite.as_deref())?;
                let aead = match suite {
                    RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1 => {
                        KeyBackupAeadName::Chacha20Poly1305
                    }
                    RecoveryBackupHpkeSuite::X25519AeadAes256GcmV1 => KeyBackupAeadName::Aes256Gcm,
                };
                if self.aead.name != aead {
                    return protocol("key backup AEAD differs from the selected HPKE suite");
                }
            }
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBackupDomainSeparation {
    pub subdomain: String,
    #[serde(default, skip_serializing_if = "XExtensionMap::is_empty")]
    pub aead_aad_extensions: XExtensionMap,
}

impl Default for KeyBackupDomainSeparation {
    fn default() -> Self {
        Self {
            subdomain: "key_backup".into(),
            aead_aad_extensions: XExtensionMap::default(),
        }
    }
}

impl KeyBackupDomainSeparation {
    pub fn validate(&self) -> Result<()> {
        if self.subdomain != "key_backup" || !self.aead_aad_extensions.is_empty() {
            return protocol(
                "v1 key backup requires the fixed key_backup subdomain and closed AAD",
            );
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyBackupKdfName {
    Argon2id,
    Pbkdf2,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyBackupKdfDigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct KeyBackupKdfParameters {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub memory_kib: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub iterations: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub parallelism: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub digest_algorithm: Option<KeyBackupKdfDigestAlgorithm>,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

#[cfg(test)]
mod kdf_parameter_tests {
    use super::*;

    #[test]
    fn argon2_parameters_preserve_absent_digest_in_the_signed_value() {
        let value = serde_json::json!({"memory_kib": 65536, "iterations": 3, "parallelism": 1});
        let parameters: KeyBackupKdfParameters = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(parameters).unwrap(), value);
    }

    #[test]
    fn pbkdf2_parameters_do_not_emit_argon2_null_members() {
        let value = serde_json::json!({"iterations": 600000, "digest_algorithm": "sha256"});
        let parameters: KeyBackupKdfParameters = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(parameters).unwrap(), value);
    }

    #[test]
    fn explicit_null_parameters_are_rejected_before_signature_verification() {
        for member in [
            "memory_kib",
            "iterations",
            "parallelism",
            "digest_algorithm",
        ] {
            let mut value = serde_json::json!({});
            value[member] = Value::Null;
            assert!(
                serde_json::from_value::<KeyBackupKdfParameters>(value).is_err(),
                "{member}"
            );
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyBackupKdf {
    pub name: KeyBackupKdfName,
    pub salt: Base64UrlString,
    #[serde(default)]
    pub parameters: KeyBackupKdfParameters,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub degraded_profile_reason: Option<String>,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

impl KeyBackupKdf {
    pub fn validate(&self) -> std::result::Result<(), String> {
        if arkret_canonical::base64url_decode(self.salt.as_str()).map_or(true, |bytes| {
            bytes.len() != 16 || arkret_canonical::base64url_encode(&bytes) != self.salt.as_str()
        }) {
            return Err("passphrase KDF salt must be exactly 16 bytes".to_owned());
        }
        match self.name {
            KeyBackupKdfName::Argon2id
                if self
                    .parameters
                    .memory_kib
                    .is_none_or(|v| !(65_536..=u64::from(u32::MAX)).contains(&v))
                    || self
                        .parameters
                        .iterations
                        .is_none_or(|v| !(3..=u64::from(u32::MAX)).contains(&v))
                    || self
                        .parameters
                        .parallelism
                        .is_none_or(|v| !(1..=16_777_215).contains(&v)) =>
            {
                Err("argon2id parameters outside the v1 range".to_owned())
            }
            KeyBackupKdfName::Argon2id
                if self.parameters.digest_algorithm.is_some()
                    || self.degraded_profile_reason.is_some() =>
            {
                Err("argon2id has PBKDF2-only fields".to_owned())
            }
            KeyBackupKdfName::Pbkdf2
                if self
                    .parameters
                    .iterations
                    .is_none_or(|v| !(600_000..=u64::from(u32::MAX)).contains(&v))
                    || self.parameters.digest_algorithm.is_none()
                    || self
                        .degraded_profile_reason
                        .as_deref()
                        .is_none_or(str::is_empty) =>
            {
                Err("invalid pbkdf2 degraded profile parameters or reason".to_owned())
            }
            KeyBackupKdfName::Pbkdf2
                if self.parameters.memory_kib.is_some()
                    || self.parameters.parallelism.is_some() =>
            {
                Err("pbkdf2 has Argon2id-only parameters".to_owned())
            }
            _ => Ok(()),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyBackupAeadName {
    Xchacha20Poly1305,
    #[serde(rename = "aes_256_gcm")]
    Aes256Gcm,
    Chacha20Poly1305,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyBackupAead {
    #[serde(rename = "name")]
    pub name: KeyBackupAeadName,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub aead_profile: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub nonce_salt: Option<Base64UrlString>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub nonce: Option<Base64UrlString>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub enc: Option<Base64UrlString>,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

impl KeyBackupAead {
    pub fn validate_aead_profile(&self) -> std::result::Result<(), &'static str> {
        let Some(profile) = self.aead_profile.as_deref() else {
            return Ok(());
        };
        let expected = match arkret_wire::AeadProfileId::from_wire(profile)
            .ok_or(ReasonCode::UNSUPPORTED_AEAD_PROFILE)?
        {
            arkret_wire::AeadProfileId::Chacha20Poly1305V1 => KeyBackupAeadName::Chacha20Poly1305,
            arkret_wire::AeadProfileId::Xchacha20Poly1305V1 => KeyBackupAeadName::Xchacha20Poly1305,
        };
        (expected == self.name)
            .then_some(())
            .ok_or(ReasonCode::UNSUPPORTED_AEAD_PROFILE)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretStorageItemKind {
    RecoveryKeyShare,
    AccountDataNamespaceKey,
    MlsAccountSecret,
    MlsPrivatePlaintext,
    MlsGroupSecretsBackupKey,
    PrivateAccountState,
    ContentEpochRoot,
    CallCaptureSegmentKey,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StorageIndexWire")]
pub struct SecretStorageContentIndex {
    pub item_kind: SecretStorageItemKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_ref: Option<Sha256Digest>,
    #[serde(flatten)]
    pub capture_segment: Option<crate::CallCaptureSegmentCoordinates>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub root_context: Option<crate::ContentRootContext>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub root_ref: Option<Sha256Digest>,
}

// Decode the two closed public wire forms independently. The flattened
// serializer above never needs to infer which input member was absent.
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum StorageIndexWire {
    Secret {
        item_kind: SecretStorageItemKind,
        #[serde(deserialize_with = "arkret_wire::deserialize_secret_storage_identifier")]
        secret_id: String,
        #[serde(
            default,
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        key_ref: Option<Sha256Digest>,
        #[serde(
            default,
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        root_context: Option<crate::ContentRootContext>,
        #[serde(
            default,
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        root_ref: Option<Sha256Digest>,
    },
    Capture {
        item_kind: crate::CallCaptureSegmentKeyKind,
        realm_id: arkret_wire::RealmId,
        call_id: arkret_wire::CallId,
        recording_id: arkret_wire::CallRecordingId,
        capture_kind: crate::RecordingCaptureKind,
        #[serde(rename = "start_event_id")]
        start_event_ref: EventId,
        call_group_state_ref: crate::EncryptedAttachmentGroupStateRef,
    },
}
impl TryFrom<StorageIndexWire> for SecretStorageContentIndex {
    type Error = WireError;
    fn try_from(value: StorageIndexWire) -> Result<Self> {
        let index = match value {
            StorageIndexWire::Secret {
                item_kind,
                secret_id,
                key_ref,
                root_context,
                root_ref,
            } => Self {
                item_kind,
                secret_id: Some(secret_id),
                key_ref,
                root_context,
                root_ref,
                capture_segment: None,
            },
            StorageIndexWire::Capture {
                item_kind: crate::CallCaptureSegmentKeyKind::CallCaptureSegmentKey,
                realm_id,
                call_id,
                recording_id,
                capture_kind,
                start_event_ref,
                call_group_state_ref,
            } => Self::capture(crate::CallCaptureSegmentCoordinates {
                realm_id,
                call_id,
                recording_id,
                capture_kind,
                start_event_ref,
                call_group_state_ref,
            }),
        };
        index.validate()?;
        Ok(index)
    }
}

impl SecretStorageContentIndex {
    pub fn is_sidecar_item(&self) -> bool {
        self.item_kind == SecretStorageItemKind::CallCaptureSegmentKey
    }

    pub fn is_sidecar_deposit_item(&self) -> bool {
        self.item_kind == SecretStorageItemKind::CallCaptureSegmentKey
            || (self.item_kind == SecretStorageItemKind::ContentEpochRoot
                && self.root_context.as_ref().is_some_and(|ctx| {
                    matches!(ctx.effective_scope, arkret_wire::ScopeRef::Realm { .. })
                }))
    }

    pub fn capture(coords: crate::CallCaptureSegmentCoordinates) -> Self {
        Self {
            item_kind: SecretStorageItemKind::CallCaptureSegmentKey,
            secret_id: None,
            key_ref: None,
            capture_segment: Some(coords),
            root_context: None,
            root_ref: None,
        }
    }
    pub fn validate(&self) -> Result<()> {
        if self.item_kind == SecretStorageItemKind::CallCaptureSegmentKey {
            if self.capture_segment.is_some()
                && self.secret_id.is_none()
                && self.key_ref.is_none()
                && self.root_context.is_none()
                && self.root_ref.is_none()
            {
                return Ok(());
            }
            return protocol("an indexed capture must contain only its original coordinates");
        }
        let Some(secret_id) = self
            .secret_id
            .as_ref()
            .filter(|_| self.capture_segment.is_none())
        else {
            return protocol("a secret index requires its own identifier");
        };
        if self.key_ref.is_some() != (self.item_kind == SecretStorageItemKind::MlsAccountSecret) {
            return protocol("only mls_account_secret requires key_ref");
        }
        match (&self.item_kind, &self.root_context, &self.root_ref) {
            (SecretStorageItemKind::ContentEpochRoot, Some(context), Some(_)) => {
                context.validate()?;
            }
            (SecretStorageItemKind::ContentEpochRoot, ..) => {
                return protocol("root index requires exact context and commitment");
            }
            (_, None, None) => {}
            _ => return protocol("non-root index cannot carry root metadata"),
        }
        if arkret_wire::validate_secret_storage_identifier(secret_id).is_err()
            || !secret_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return protocol("secret storage content secret_id is invalid");
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBackupSignatureProof {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub device_id: Option<DeviceId>,
    pub verification_method: DidUrl,
    pub signature_algorithm: KeyBackupSignatureAlgorithm,
    pub signature: Base64UrlString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub device_authorize_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "agent_authorization_event_id")]
    pub agent_authorization_event_ref: Option<EventId>,
}

impl KeyBackupSignatureProof {
    pub fn validate(&self) -> Result<()> {
        match (
            &self.device_id,
            &self.device_authorize_event_id,
            &self.agent_authorization_event_ref,
        ) {
            (Some(_), Some(_), None) | (None, None, Some(_)) => Ok(()),
            _ => protocol("key backup proof must select exactly one native Device or Agent author"),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyBackupSignatureAlgorithm {
    Ed25519,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyBackupRetention {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub deletion_eligible_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "legal_hold_active")]
    pub legal_hold: Option<bool>,
    #[serde(default, flatten)]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub extra: BTreeMap<String, Value>,
}

fn protocol<T>(message: &str) -> Result<T> {
    Err(WireError::Protocol(message.to_owned()))
}
