use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SearchProfileRef {
    #[serde(rename = "ak.profile.search.client_index.v1")]
    ClientIndex,
    #[serde(rename = "ak.profile.search.authorized_plaintext.v1")]
    AuthorizedPlaintext,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchDataClass {
    EncryptedIndex,
    Plaintext,
    ReversibleSummary,
    SearchSnippet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchRevocationBehavior {
    FailClosed,
    DropStale,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchPolicy {
    pub enabled_profile_refs: Vec<SearchProfileRef>,
    pub allowed_service_ids: Vec<DidCoreId>,
    pub data_classes: Vec<SearchDataClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub index_retention_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub revocation_behavior: Option<SearchRevocationBehavior>,
}

impl SearchPolicy {
    pub fn validate(&self) -> Result<()> {
        require_unique("enabled_profile_refs", &self.enabled_profile_refs)?;
        require_unique("allowed_service_ids", &self.allowed_service_ids)?;
        require_unique("data_classes", &self.data_classes)?;
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedShardRef {
    pub shard_key: String,
    pub blob_ref: BlobRef,
    pub format_name: String,
    pub key_base64url: String,
    pub nonce_base64url: String,
}

impl std::fmt::Debug for EncryptedShardRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedShardRef")
            .field("format_name", &self.format_name)
            .finish_non_exhaustive()
    }
}

impl EncryptedShardRef {
    pub fn validate(&self) -> Result<()> {
        let key_bytes = arkret_canonical::base64url_decode(&self.key_base64url)?;
        let nonce_bytes = arkret_canonical::base64url_decode(&self.nonce_base64url)?;
        if !self
            .format_name
            .starts_with(|c: char| c.is_ascii_lowercase())
            || self.format_name.len() > 64
            || !self
                .format_name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
            || key_bytes.len() != 32
            || arkret_canonical::base64url_encode(&key_bytes) != self.key_base64url
            || nonce_bytes.len() != 24
            || arkret_canonical::base64url_encode(&nonce_bytes) != self.nonce_base64url
        {
            return Err(WireError::Protocol(
                "invalid private shard format or key material".into(),
            ));
        }
        if !looks_derived_key(&self.shard_key) {
            return Err(WireError::Protocol(
                "encrypted shard shard_key must be an opaque derived key".to_owned(),
            ));
        }
        Ok(())
    }
}

pub(super) fn deserialize_canonical_hlc<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    let raw = String::deserialize(deserializer)?;
    Hlc::new(raw.clone()).map_err(serde::de::Error::custom)?;
    Ok(raw)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedIndexManifest {
    #[serde(
        serialize_with = "ScopeRef::serialize_chat",
        deserialize_with = "ScopeRef::deserialize_chat"
    )]
    pub scope_ref: ScopeRef,
    pub index_generation: u64,
    pub shards: Vec<EncryptedShardRef>,
    #[serde(deserialize_with = "deserialize_canonical_hlc")]
    pub updated_hlc: String,
}

impl EncryptedIndexManifest {
    pub fn validate_for_account_data_key(&self, namespace_key: &[u8], key: &str) -> Result<()> {
        self.validate()?;
        if search_index_manifest_account_data_key(namespace_key, &self.scope_ref)? != key {
            return Err(WireError::Protocol(
                "decrypted search manifest differs from its account data scope".into(),
            ));
        }
        Ok(())
    }

    /// Verify Account Data key binding and enforce that the manifest targets
    /// the exact local chat Realm (Collaboration, Direct, or personal Sidecar
    /// own Realm ID — never a Principal Control Realm or parent project Realm
    /// substituted for a Sidecar).
    pub fn validate_for_known_chat_scope(
        &self,
        namespace_key: &[u8],
        key: &str,
        expected_realm_id: &RealmId,
        is_pcr_scope: bool,
    ) -> Result<()> {
        if is_pcr_scope {
            return Err(WireError::Protocol(
                "Principal Control Realm must never carry a search index manifest".into(),
            ));
        }
        self.validate_for_account_data_key(namespace_key, key)?;
        if self.scope_ref != ScopeRef::realm(expected_realm_id.clone()) {
            return Err(WireError::Protocol(
                "encrypted search manifest scope_ref does not match target chat stream".into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.scope_ref.validate_chat()?;
        if self.shards.is_empty() {
            return Err(WireError::Protocol(
                "encrypted index manifest requires at least one shard".to_owned(),
            ));
        }
        let mut shard_keys = BTreeSet::new();
        for shard in &self.shards {
            shard.validate()?;
            if !shard_keys.insert(&shard.shard_key) {
                return Err(WireError::Protocol(
                    "encrypted index manifest shard_key values must be unique".to_owned(),
                ));
            }
        }
        Hlc::new(self.updated_hlc.clone()).map_err(|_| {
            WireError::Protocol(
                "encrypted index manifest updated_hlc must be a canonical 12-4-8 hex HLC"
                    .to_owned(),
            )
        })?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferRecord {
    pub kind: String,
    pub transfer_handle: String,
    pub blob_ref: String,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub blob_size_bytes: u64,
    pub media_type: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub filename: Option<String>,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub plaintext_size_bytes: u64,
    pub access: FileTransferAccess,
    pub encryption: FileTransferEncryption,
    pub origin_device_id: String,
    pub created_at: String,
    pub updated_hlc: String,
    pub retention_expires_at: String,
    pub status: FileTransferStatus,
}

impl FileTransferRecord {
    pub fn validate(&self) -> Result<()> {
        if self.kind != "file_transfer" {
            return Err(WireError::Protocol(
                "file-transfer record kind must be file_transfer".to_owned(),
            ));
        }
        if self.blob_size_bytes > arkret_canonical::serde_helpers::json_safe_u64::MAX_JSON_SAFE_UINT
            || self.plaintext_size_bytes
                > arkret_canonical::serde_helpers::json_safe_u64::MAX_JSON_SAFE_UINT
        {
            return Err(WireError::Protocol(
                "unsafe file-transfer byte count".into(),
            ));
        }
        validate_file_transfer_handle(&self.transfer_handle)?;
        validate_blob_ref(&self.blob_ref)?;
        validate_media_type(&self.media_type)?;
        if let Some(filename) = &self.filename {
            let len = filename.chars().count();
            if filename.trim().is_empty() || len > 255 {
                return Err(WireError::Protocol(
                    "file-transfer filename must be 1-255 non-blank chars".to_owned(),
                ));
            }
        }
        self.access.validate()?;
        match (&self.access.visibility, &self.encryption.key_commitment) {
            (FileTransferAccessVisibility::DeviceBound, Some(digest))
                if digest.as_str().starts_with("sha256:") =>
            {
                ()
            }
            (FileTransferAccessVisibility::ActorPrivate, None) => (),
            _ => {
                return Err(WireError::Protocol(
                    "invalid file-transfer key commitment".into(),
                ));
            }
        }
        self.encryption.validate()?;
        if let Some(segment_bytes) = self.encryption.segment_bytes {
            arkret_models_crypto::stream_segment_count(self.plaintext_size_bytes, segment_bytes)?;
        }
        DeviceId::new(self.origin_device_id.clone()).map_err(|_| {
            WireError::Protocol("file-transfer origin_device_id must be a ak:device id".to_owned())
        })?;
        canonical::validate_timestamp_canonical(&self.created_at)?;
        Hlc::new(self.updated_hlc.clone()).map_err(|_| {
            WireError::Protocol("file-transfer updated_hlc must be a canonical HLC".to_owned())
        })?;
        canonical::validate_timestamp_canonical(&self.retention_expires_at)?;
        self.aad().validate()?;
        self.validate_access_key_delivery_binding()
    }

    /// Rebuild the authenticated projection without accepting a second wire copy.
    pub fn aad(&self) -> FileTransferAad {
        FileTransferAad {
            schema: SchemaId::FILE_TRANSFER_V1.to_owned(),
            purpose: "file_transfer".to_owned(),
            transfer_handle: self.transfer_handle.clone(),
            origin_device_id: self.origin_device_id.clone(),
            created_at: self.created_at.clone(),
        }
    }

    pub(super) fn validate_access_key_delivery_binding(&self) -> Result<()> {
        match self.access.visibility {
            FileTransferAccessVisibility::ActorPrivate => {
                if !self.access.recipient_device_ids.is_empty() {
                    return Err(WireError::Protocol(
                        "actor_private file-transfer access must not list recipient devices"
                            .to_owned(),
                    ));
                }
                if !matches!(
                    &self.encryption.key_delivery,
                    FileTransferKeyDelivery::AccountDataWrappedKey { .. }
                ) {
                    return Err(WireError::Protocol(
                        "actor_private file-transfer requires account_data_wrapped_key".to_owned(),
                    ));
                }
            }
            FileTransferAccessVisibility::DeviceBound => {
                if self.access.recipient_device_ids.is_empty() {
                    return Err(WireError::Protocol(
                        "device_bound file-transfer access requires recipient_device_ids"
                            .to_owned(),
                    ));
                }
                if !matches!(
                    &self.encryption.key_delivery,
                    FileTransferKeyDelivery::ToDeviceWrappedKey { .. }
                ) {
                    return Err(WireError::Protocol(
                        "device_bound file-transfer requires to_device_wrapped_key".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}
