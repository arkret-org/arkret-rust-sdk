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

/// Registered envelope classes for an Account backup listing.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    SecretStorage,
    ContentEpochRootDeposit,
}

impl BackupKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecretStorage => "secret_storage",
            Self::ContentEpochRootDeposit => "content_epoch_root_deposit",
        }
    }
    pub fn hkdf_info(self, subdomain: &str) -> String {
        format!("arkret-key-backup/{}/{subdomain}/v1", self.as_str())
    }
}

impl TryFrom<&str> for BackupKind {
    type Error = String;
    fn try_from(value: &str) -> std::result::Result<Self, Self::Error> {
        match value {
            "secret_storage" => Ok(Self::SecretStorage),
            "content_epoch_root_deposit" => Ok(Self::ContentEpochRootDeposit),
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
    pub domain_separation: KeyBackupDomainSeparation,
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
    pub ciphertext_digest: Hash,
    pub encryption: KeyBackupEncryption,
    #[serde(
        serialize_with = "serialize_nonempty_contents",
        deserialize_with = "deserialize_nonempty_contents"
    )]
    pub contents: Vec<SecretStorageContentIndex>,
    pub ciphertext: Base64UrlString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub plaintext_commitment: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub authorization_binding: Option<crate::RealmActorBackupAuthorizationBinding>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub retention: Option<KeyBackupRetention>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub expires_at: Option<Timestamp>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
    pub signature_proof: KeyBackupSignatureProof,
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
    signature_proof: KeyBackupSignatureProof,
    #[serde(default, flatten)]
    extra: XExtensionMap,
}

/// Exact PUT entity. The authenticated route is the only source of backup_id.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct KeyBackupUpload {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type=serde_json::Value)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub initial_active_series_event: Option<arkret_wire::Event>,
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
    signature_proof: KeyBackupSignatureProof,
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
        if self.initial_active_series_event.is_some() {
            return protocol("initial active series must be admitted together with the backup");
        }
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
            initial_active_series_event: None,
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
            backup_kind: if wire.actor_id.as_account_id().is_some()
                && wire.signature_proof.device_id.is_some()
                && wire
                    .contents
                    .iter()
                    .any(|i| i.item_kind == SecretStorageItemKind::ContentEpochRoot)
            {
                BackupKind::ContentEpochRootDeposit
            } else {
                BackupKind::SecretStorage
            },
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
        let deposit = self.actor_id.as_account_id().is_some()
            && self.signature_proof.device_id.is_some()
            && self
                .contents
                .iter()
                .any(|i| i.item_kind == SecretStorageItemKind::ContentEpochRoot);
        if deposit != (self.backup_kind == BackupKind::ContentEpochRootDeposit)
            || (deposit
                && (self.recovery_policy_ref.is_none()
                    || self.contents.len() != 1
                    || self.series_sequence != 0
                    || self.series_id.as_str()
                        != self
                            .backup_id
                            .as_str()
                            .replacen("ak:backup:", "ak:backup_series:", 1)))
        {
            return protocol("invalid independent Account epoch root deposit");
        }
        self.domain_separation.validate()?;
        self.validate_ciphertext_digest()?;
        self.upload().validate()
    }
}
impl KeyBackupUpload {
    fn validate(&self) -> Result<()> {
        if let Some(event) = &self.initial_active_series_event {
            if self.series_sequence != 0
                || self.supersedes_id.is_some()
                || self.supersedes_digest.is_some()
                || self.actor_id.as_account_id().is_none()
                || self.device_id.is_none()
                || self.signature_proof.agent_authorization_event_ref.is_some()
                || event.kind != arkret_wire::EventKind::KeyBackupActiveSeries
                || event.actor_id != self.actor_id
                || event.executed_by.is_some()
                || event.producer_proof.as_ref().is_none_or(|proof| {
                    proof.verification_method != self.signature_proof.verification_method
                })
            {
                return protocol("initial active series must be signed by the first backup writer");
            }
        }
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
        let recipient = BackupRecoveryRecipient {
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
        };
        if self.backup_kind == BackupKind::ContentEpochRootDeposit {
            recipient.validate_deposit(policy, evaluated_at)
        } else {
            recipient.validate(policy, evaluated_at)
        }
    }

    pub fn signing_payload_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut value = serde_json::to_value(self)?;
        value
            .get_mut("signature_proof")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| WireError::Protocol("missing key backup signature_proof".to_owned()))?
            .remove("signature");
        Ok(arkret_canonical::canonical::signature_transcript(
            arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_KEY_BACKUP_SIGNATURE_V1,
            &value,
        )?)
    }
}

#[cfg(test)]
mod key_backup_extension_tests;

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

mod recipients;
pub use recipients::*;
mod secret_storage;
pub use secret_storage::*;
