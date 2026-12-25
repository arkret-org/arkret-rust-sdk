//! Key-operation artifacts and decrypted `secret_storage` keybags.

use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, ActorId, Base64UrlString, DeviceId, DidCoreId, DidUrl, EventId, KeypackageClaimId,
    ReasonCode, Result, Sha256Digest, WireError, XExtensionMap,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{SecretStorageContentIndex, SecretStorageItemKind};

/// Decrypted payload of a `secret_storage` key-backup envelope.
/// The typed extension map rejects unknown names outside the `x_*` namespace.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyBackupPlaintext {
    pub schema: arkret_wire::SchemaId,
    pub backup_id: arkret_wire::BackupId,
    pub backup_kind: crate::BackupKind,
    pub series_id: arkret_wire::BackupSeriesId,
    pub series_sequence: u64,
    #[serde(rename = "secret_entries")]
    pub items: Vec<SecretStorageEntry>,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

impl KeyBackupPlaintext {
    pub fn validate_against(&self, contents: &[SecretStorageContentIndex]) -> Result<()> {
        if self.schema != arkret_wire::SchemaId::KeyBackupPlaintextV1
            || !(1..=64).contains(&self.items.len())
            || self.items.len() != contents.len()
            || (self.items.len() != 1
                && self
                    .items
                    .iter()
                    .any(|item| matches!(item, SecretStorageEntry::CallCaptureSegmentKey(_))))
        {
            return protocol("secret_storage keybag does not match its public content index");
        }
        let mut identities = BTreeSet::new();
        let mut core_refs = BTreeSet::new();
        let mut core_generations = BTreeSet::new();
        for (secret, index) in self.items.iter().zip(contents) {
            index.validate()?;
            if !identities.insert((index.item_kind, &index.secret_key)) {
                return protocol("duplicate keybag secret identity");
            }
            if let SecretStorageEntry::Secret(value) = secret {
                if value.item_kind == SecretStorageItemKind::MlsAccountSecret
                    && (!core_refs.insert(index.key_ref.as_ref())
                        || !core_generations.insert(value.secret_generation))
                {
                    return protocol("duplicate core secret reference or generation");
                }
            }
            secret.validate()?;
            if secret.content_index()? != *index {
                return protocol("secret_storage keybag metadata differs from its public index");
            }
        }
        Ok(())
    }
}

/// The keybag holds ordinary secrets, chat roots, or an isolated capture key.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SecretStorageEntry {
    Secret(SecretStorageSecret),
    ContentRoot(crate::ContentRootBackupEntry),
    CallCaptureSegmentKey(crate::CallCaptureSegmentKey),
}

impl From<SecretStorageSecret> for SecretStorageEntry {
    fn from(value: SecretStorageSecret) -> Self {
        Self::Secret(value)
    }
}

impl From<crate::ContentRootBackupEntry> for SecretStorageEntry {
    fn from(value: crate::ContentRootBackupEntry) -> Self {
        Self::ContentRoot(value)
    }
}

impl SecretStorageEntry {
    pub fn secret_key(&self) -> Option<&str> {
        match self {
            Self::Secret(value) => Some(&value.secret_key),
            Self::ContentRoot(value) => Some(&value.secret_key),
            Self::CallCaptureSegmentKey(_) => None,
        }
    }

    pub fn item_kind(&self) -> SecretStorageItemKind {
        match self {
            Self::Secret(value) => value.item_kind,
            Self::ContentRoot(_) => SecretStorageItemKind::ContentEpochRoot,
            Self::CallCaptureSegmentKey(_) => SecretStorageItemKind::CallCaptureSegmentKey,
        }
    }
    pub fn content_index(&self) -> Result<SecretStorageContentIndex> {
        Ok(match self {
            Self::CallCaptureSegmentKey(segment) => {
                SecretStorageContentIndex::capture(segment.coordinates())
            }
            Self::Secret(value) => SecretStorageContentIndex {
                item_kind: value.item_kind,
                secret_key: Some(value.secret_key.clone()),
                key_ref: value.core_key_ref()?,
                capture_segment: None,
                root_context: None,
                root_ref: None,
            },
            Self::ContentRoot(value) => SecretStorageContentIndex {
                item_kind: SecretStorageItemKind::ContentEpochRoot,
                secret_key: Some(value.secret_key.clone()),
                key_ref: None,
                capture_segment: None,
                root_context: Some(value.root_context.clone()),
                root_ref: Some(value.root_ref.clone().try_into().map_err(
                    |e: arkret_wire::IdentifierError| WireError::Protocol(e.to_string()),
                )?),
            },
        })
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Secret(value) => value.validate(),
            Self::ContentRoot(_) | Self::CallCaptureSegmentKey(_) => {
                self.content_index()?.validate()
            }
        }
    }
}

fn ordinary_secret_kind<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<SecretStorageItemKind, D::Error> {
    let kind = SecretStorageItemKind::deserialize(d)?;
    if matches!(
        kind,
        SecretStorageItemKind::ContentEpochRoot | SecretStorageItemKind::CallCaptureSegmentKey
    ) {
        return Err(serde::de::Error::custom(
            "content roots require their closed root item",
        ));
    }
    Ok(kind)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Serialize, Deserialize)]
pub struct SecretStorageSecret {
    #[serde(deserialize_with = "ordinary_secret_kind")]
    pub item_kind: SecretStorageItemKind,
    #[serde(deserialize_with = "arkret_wire::deserialize_secret_storage_identifier")]
    pub secret_key: String,
    pub secret_base64url: Base64UrlString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_generation: Option<u64>,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

impl std::fmt::Debug for SecretStorageSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretStorageSecret")
            .field("item_kind", &self.item_kind)
            .finish_non_exhaustive()
    }
}
impl zeroize::Zeroize for SecretStorageSecret {
    fn zeroize(&mut self) {
        self.secret_base64url.zeroize();
    }
}
impl Drop for SecretStorageSecret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}
impl zeroize::ZeroizeOnDrop for SecretStorageSecret {}
impl zeroize::Zeroize for SecretStorageEntry {
    fn zeroize(&mut self) {
        match self {
            Self::Secret(value) => value.zeroize(),
            Self::ContentRoot(value) => value.root_base64url.zeroize(),
            Self::CallCaptureSegmentKey(value) => value.sealed_dek_base64url.zeroize(),
        }
    }
}
// Each inner secret wipes itself, including when extracted from the keybag.
impl zeroize::ZeroizeOnDrop for SecretStorageEntry {}
impl zeroize::Zeroize for KeyBackupPlaintext {
    fn zeroize(&mut self) {
        self.items.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for KeyBackupPlaintext {}
/// Stable, domain-separated reference to a 32-byte account core secret.
pub fn core_item_key_ref_mls_account_secret(secret: &[u8; 32]) -> Sha256Digest {
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"arkret-core-secret-commitment-v1"), secret);
    let mut commitment_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(
        b"ak.key_ref.secret_storage.mls_account_secret.v1",
        &mut *commitment_key,
    )
    .expect("fixed 32-byte HKDF expansion is valid");
    Sha256Digest::new(arkret_canonical::canonical::sha256_digest(&*commitment_key))
        .expect("SHA-256 produces a canonical SHA-256 digest")
}

impl SecretStorageSecret {
    pub fn core_key_ref(&self) -> Result<Option<Sha256Digest>> {
        if self.item_kind != SecretStorageItemKind::MlsAccountSecret {
            return Ok(None);
        }
        let bytes = Zeroizing::new(arkret_canonical::base64url_decode(
            self.secret_base64url.as_str(),
        )?);
        let raw: &[u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            WireError::Protocol("mls_account_secret must decode to exactly 32 bytes".into())
        })?;
        if self
            .secret_generation
            .is_none_or(|generation| generation > 9_007_199_254_740_991)
            || arkret_canonical::base64url_encode(raw) != self.secret_base64url.as_str()
        {
            return protocol(
                "mls_account_secret requires a generation and canonical raw key encoding",
            );
        }
        Ok(Some(core_item_key_ref_mls_account_secret(raw)))
    }

    pub fn validate(&self) -> Result<()> {
        if matches!(
            self.item_kind,
            SecretStorageItemKind::ContentEpochRoot | SecretStorageItemKind::CallCaptureSegmentKey
        ) {
            return protocol("content root cannot use ordinary secret fields");
        }
        if arkret_wire::validate_secret_storage_identifier(&self.secret_key).is_err()
            || !self
                .secret_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return protocol("secret_storage secret_key is invalid");
        }
        if self
            .secret_generation
            .is_some_and(|generation| generation > 9_007_199_254_740_991)
        {
            return protocol("secret_generation exceeds the protocol integer bound");
        }
        self.core_key_ref()?;
        if self.secret_base64url.as_str().is_empty() {
            return protocol("secret_storage secret bytes must not be empty");
        }
        Ok(())
    }
}

#[cfg(test)]
mod secret_storage_extension_tests {
    use serde_json::json;

    use super::SecretStorageSecret;

    #[test]
    fn core_secret_generations_follow_the_wire_integer_bound() {
        let raw = arkret_canonical::base64url_encode([7; 32]);
        for generation in [0u64, 9_007_199_254_740_991, 9_007_199_254_740_992] {
            let secret: SecretStorageSecret = serde_json::from_value(json!({"item_kind":"mls_account_secret","secret_key":"core", "secret_base64url":raw, "secret_generation":generation})).unwrap();
            assert_eq!(
                secret.validate().is_ok(),
                generation <= 9_007_199_254_740_991
            );
        }
    }

    #[test]
    fn secret_storage_item_accepts_only_registered_extension_keys() {
        let value = json!({
            "item_kind": "private_account_state",
            "secret_key": "account.state",
            "secret_base64url": "YQ",
            "secret_generation": 3,
            "x_vendor_hint": {"key": true}
        });
        let item: SecretStorageSecret = serde_json::from_value(value.clone()).unwrap();
        item.validate().unwrap();
        assert_eq!(serde_json::to_value(item).unwrap(), value);

        for key in ["vendor_hint", "x_Vendor", "x_"] {
            let mut invalid = value.clone();
            invalid.as_object_mut().unwrap().remove("x_vendor_hint");
            invalid[key] = json!(true);
            assert!(
                serde_json::from_value::<SecretStorageSecret>(invalid).is_err(),
                "{key}"
            );
        }
    }
}

pub use arkret_wire::KeyOperationSignature;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failure {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub keypackage_ref: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub device_id: Option<String>,
    pub reason_code: ReasonCode,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::http_bodies::deserialize_keypackage_positive_millis"
    )]
    pub retry_after_ms: Option<u64>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize)]
#[serde(into = "KeyPackageClaimRecordWire")]
pub struct KeyPackageClaimRecord {
    pub claim_id: String,
    pub keypackage_ref: String,
    pub actor_id: ActorId,
    pub principal_id: Option<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_verification_method: Option<DidUrl>,
    pub keypackage: String,
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorize_event_id: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_key_authorize_event_id: Option<EventId>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "last_resort_only")]
    pub last_resort: Option<bool>,
    pub claim_attestation: crate::KeyPackageClaimAttestation,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct KeyPackageClaimRecordWire {
    claim_id: String,
    keypackage_ref: String,
    actor_id: ActorId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    principal_id: Option<DidCoreId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    device_id: Option<DeviceId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    agent_id: Option<DidCoreId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    agent_verification_method: Option<DidUrl>,
    keypackage: String,
    capabilities: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    device_authorize_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    agent_key_authorize_event_id: Option<EventId>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    expires_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    revocation_status: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "last_resort_only")]
    last_resort: Option<bool>,
    claim_attestation: crate::KeyPackageClaimAttestation,
}

impl From<KeyPackageClaimRecord> for KeyPackageClaimRecordWire {
    fn from(record: KeyPackageClaimRecord) -> Self {
        let principal_id = record.principal_id;
        Self {
            principal_id,
            claim_attestation: record.claim_attestation,
            claim_id: record.claim_id,
            keypackage_ref: record.keypackage_ref,
            actor_id: record.actor_id,
            device_id: record.device_id,
            agent_id: record.agent_id,
            agent_verification_method: record.agent_verification_method,
            keypackage: record.keypackage,
            capabilities: record.capabilities,
            device_authorize_event_id: record.device_authorize_event_id,
            agent_key_authorize_event_id: record.agent_key_authorize_event_id,
            expires_at: record.expires_at,
            revocation_status: record.revocation_status,
            last_resort: record.last_resort,
        }
    }
}

impl<'de> Deserialize<'de> for KeyPackageClaimRecord {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = KeyPackageClaimRecordWire::deserialize(deserializer)?;
        let principal_id = match (&wire.actor_id, wire.principal_id) {
            (ActorId::Account { .. }, Some(id)) => Some(id),
            (ActorId::Realm { .. }, None) => None,
            _ => {
                return Err(serde::de::Error::custom(
                    "claim principal_id is required exclusively for Account actors",
                ));
            }
        };
        let record = Self {
            claim_attestation: wire.claim_attestation,
            claim_id: wire.claim_id,
            keypackage_ref: wire.keypackage_ref,
            actor_id: wire.actor_id,
            principal_id,
            device_id: wire.device_id,
            agent_id: wire.agent_id,
            agent_verification_method: wire.agent_verification_method,
            keypackage: wire.keypackage,
            capabilities: wire.capabilities,
            device_authorize_event_id: wire.device_authorize_event_id,
            agent_key_authorize_event_id: wire.agent_key_authorize_event_id,
            expires_at: wire.expires_at,
            revocation_status: wire.revocation_status,
            last_resort: wire.last_resort,
        };
        record.validate_shape().map_err(serde::de::Error::custom)?;
        Ok(record)
    }
}

impl KeyPackageClaimRecord {
    pub fn validate_shape(&self) -> std::result::Result<(), &'static str> {
        KeypackageClaimId::new(self.claim_id.clone())
            .map_err(|_| "claim_id must be a KeypackageClaimId")?;
        arkret_wire::KeyPackageRef::new(&self.keypackage_ref)?;
        Base64UrlString::new(self.keypackage.clone())?;
        self.actor_id
            .validate()
            .map_err(|_| "KeyPackage claim actor_id is invalid")?;
        if !matches!(
            self.actor_id,
            ActorId::Realm { .. } | ActorId::Account { .. }
        ) {
            return Err("KeyPackage claim actor_id must be an Account or Realm ActorId");
        }
        if self.actor_id.signing_principal_id() != self.principal_id.as_ref() {
            return Err("KeyPackage claim actor_id principal differs from principal_id");
        }
        let capabilities = self.capabilities.iter().collect::<BTreeSet<_>>();
        if capabilities.is_empty()
            || capabilities.len() != self.capabilities.len()
            || self.capabilities.iter().any(String::is_empty)
        {
            return Err("claim capabilities must be non-empty and unique");
        }
        if self.revocation_status.as_deref().is_some_and(|s| {
            !matches!(
                s,
                "active" | "expired" | "revoked" | "principal_deactivated" | "device_revoked"
            )
        }) {
            return Err("claim revocation_status is not registered");
        }
        match (
            &self.device_id,
            &self.device_authorize_event_id,
            &self.agent_id,
            &self.agent_verification_method,
            &self.agent_key_authorize_event_id,
        ) {
            (Some(_), Some(_), None, None, None) => Ok(()),
            (None, None, Some(agent), Some(_), Some(_))
                if self.actor_id.as_account_id().is_some()
                    && self
                        .principal_id
                        .as_ref()
                        .is_some_and(|id| agent.as_core_id() == id.as_core_id()) =>
            {
                Ok(())
            }
            _ => Err("claim must select exactly one endpoint authority branch"),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageUploadEntry {
    #[serde(deserialize_with = "deserialize_mls_keypackage_identity")]
    pub keypackage_id: String,
    #[serde(deserialize_with = "deserialize_keypackage_reference")]
    pub keypackage_ref: String,
    pub keypackage: Base64UrlString,
    #[serde(deserialize_with = "crate::http_bodies::deserialize_keypackage_string_list")]
    pub cipher_suites: Vec<String>,
    #[serde(deserialize_with = "crate::http_bodies::deserialize_keypackage_string_list")]
    pub capabilities: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_upload_last_resort"
    )]
    #[serde(rename = "last_resort_only")]
    pub last_resort: Option<bool>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
}

pub(crate) fn validate_mls_keypackage_identity(
    value: &str,
) -> std::result::Result<(), &'static str> {
    let Some(suffix) = value.strip_prefix("ak:mls:kp:") else {
        return Err("KeyPackage identity must use ak:mls:kp:<canonical UUIDv7>");
    };
    let bytes = suffix.as_bytes();
    if bytes.len() != 36
        || bytes[14] != b'7'
        || !matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
        || !bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit() || matches!(*byte, b'a'..=b'f')
            }
        })
    {
        return Err("KeyPackage identity must use ak:mls:kp:<canonical UUIDv7>");
    }
    Ok(())
}

fn deserialize_keypackage_reference<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(reader)?;
    arkret_wire::KeyPackageRef::new(&value).map_err(serde::de::Error::custom)?;
    Ok(value)
}

fn deserialize_mls_keypackage_identity<'de, D>(
    deserializer: D,
) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    validate_mls_keypackage_identity(&value).map_err(serde::de::Error::custom)?;
    Ok(value)
}

fn deserialize_upload_last_resort<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer).map(Some)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryAccountDeviceSelector {
    pub account_id: AccountId,
    #[serde(deserialize_with = "deserialize_device_ids")]
    pub device_ids: Vec<DeviceId>,
}

pub const MAX_SELECTED_DEVICES_PER_ACCOUNT: usize = 32;

fn validate_selected_device_ids(ids: &[DeviceId]) -> std::result::Result<(), &'static str> {
    let unique = ids.iter().collect::<BTreeSet<_>>();
    if ids.is_empty() || ids.len() > MAX_SELECTED_DEVICES_PER_ACCOUNT || unique.len() != ids.len() {
        return Err("device_ids must contain 1..=32 unique values");
    }
    Ok(())
}

fn deserialize_device_ids<'de, D>(deserializer: D) -> std::result::Result<Vec<DeviceId>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let ids = Vec::<DeviceId>::deserialize(deserializer)?;
    validate_selected_device_ids(&ids).map_err(serde::de::Error::custom)?;
    Ok(ids)
}

impl arkret_wire::CanonicalIdentityEntry for QueryAccountDeviceSelector {
    type Identity = AccountId;
    fn identity(&self) -> &AccountId {
        &self.account_id
    }
    fn validate_entry(&self) -> Result<()> {
        validate_selected_device_ids(&self.device_ids)
            .map_err(|e| WireError::Protocol(e.to_owned()))
    }
}

fn protocol<T>(message: &str) -> Result<T> {
    Err(WireError::Protocol(message.to_owned()))
}

#[cfg(test)]
mod realm_claim_record_tests {
    use super::*;
    #[test]
    fn realm_claim_records_round_trip_and_reject_other_identity_or_endpoint_kinds() {
        let actor = ActorId::realm(
            arkret_wire::RealmActorId::new(
                arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [81; 32],
                )),
                arkret_wire::BotId::new("ak:bot:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB")
                    .unwrap(),
            )
            .unwrap(),
        );
        let realm = actor.as_realm_actor_id().unwrap().realm_id.clone();
        let scope = arkret_wire::ScopeRef::Realm { realm_id: realm };
        let authorization = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [82; 32]);
        let device = DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
        let claim = "ak:keypackage_claim:0196419b-0000-7000-8000-000000000050";
        let proof = serde_json::from_value(serde_json::json!({
            "source_station_id":"ak:did_core:web:station.example",
            "issuer_station_id":"ak:did_core:web:station.example",
            "claim_request_token": arkret_canonical::base64url_encode([1; 16]),
            "request_digest": format!("sha256:{}", "21".repeat(32)),
            "claim_id":claim, "intended_scope":scope,
            "mls_group_id":scope.canonical_mls_group_id().unwrap(),
            "requester_actor_id":actor,"actor_id":actor,
            "endpoint":arkret_wire::EndpointId::Device {device_id:device.clone()},
            "authorization_event_id":authorization, "keypackage_ref":"sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "leaf_signature_key_base64url":arkret_canonical::base64url_encode([19;32]),
            "claim_authority_ref":arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(authorization.clone()),
            "claimed_at":"2026-06-01T00:00:00.000Z","expires_at":"2026-06-01T00:05:00.000Z",
            "signature":{"verification_method":"did:web:station.example#notary-key","signature":arkret_canonical::base64url_encode([0;64])}
        })).unwrap();
        let record = KeyPackageClaimRecord {
            claim_attestation: proof,
            claim_id: claim.into(),
            keypackage_ref:
                "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
            actor_id: actor.clone(),
            principal_id: None,
            device_id: Some(device),
            agent_id: None,
            agent_verification_method: None,
            keypackage: "AQID".into(),
            capabilities: vec!["ak.content.v1".into()],
            device_authorize_event_id: Some(authorization),
            agent_key_authorize_event_id: None,
            expires_at: "2026-10-20T00:00:00Z".parse().unwrap(),
            revocation_status: None,
            last_resort: None,
        };
        let value = serde_json::to_value(&record).unwrap();
        let decoded: KeyPackageClaimRecord = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), value);
        let mut invalid = record.clone();
        invalid.actor_id = ActorId::service(DidCoreId::new("ak:did_core:webvh:zService").unwrap());
        assert!(invalid.validate_shape().is_err());
        invalid = record.clone();
        invalid.principal_id = Some(DidCoreId::new("ak:did_core:webvh:zOther").unwrap());
        assert!(invalid.validate_shape().is_err());
        invalid = record;
        invalid.agent_id = Some(DidCoreId::new("ak:did_core:webvh:zAgent").unwrap());
        invalid.agent_verification_method =
            Some(DidUrl::new("did:webvh:zRealmClaimRecipient:host.example#agent").unwrap());
        invalid.agent_key_authorize_event_id = invalid.device_authorize_event_id.take();
        invalid.device_id = None;
        assert!(invalid.validate_shape().is_err());
    }
}
