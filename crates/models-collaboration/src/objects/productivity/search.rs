use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SearchProfileRef {
    #[serde(rename = "ak.profile.search.client_index.v1")]
    ClientIndex,
    #[serde(rename = "ak.profile.search.blind_index.v1")]
    BlindIndex,
    #[serde(rename = "ak.profile.search.forward_private.v1")]
    ForwardPrivate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchDataClass {
    EncryptedIndex,
    BlindTokens,
    Plaintext,
    ReversibleSummary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchRevocationBehavior {
    FailClosed,
    DropStale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchLeakageClass {
    DeterministicToken,
    ForwardPrivate,
    AccessHiding,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub leakage_class: Option<SearchLeakageClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub token_rotation_cadence_ms: Option<u64>,
}

impl SearchPolicy {
    pub fn validate(&self) -> Result<()> {
        require_unique("enabled_profile_refs", &self.enabled_profile_refs)?;
        require_unique("allowed_service_ids", &self.allowed_service_ids)?;
        require_unique("data_classes", &self.data_classes)?;
        if self.data_classes.is_empty() {
            return Err(WireError::Protocol(
                "search_policy.data_classes must not be empty".to_owned(),
            ));
        }
        let forward_private_enabled = self
            .enabled_profile_refs
            .contains(&SearchProfileRef::ForwardPrivate);
        if forward_private_enabled
            && !self
                .enabled_profile_refs
                .contains(&SearchProfileRef::BlindIndex)
        {
            return Err(WireError::Protocol(
                "search_policy forward_private profile requires the blind_index profile".to_owned(),
            ));
        }
        let leakage_class = self
            .leakage_class
            .unwrap_or(SearchLeakageClass::DeterministicToken);
        if leakage_class == SearchLeakageClass::AccessHiding {
            return Err(WireError::Protocol(
                "search_policy.leakage_class access_hiding requires an explicit access-hiding profile"
                    .to_owned(),
            ));
        }
        if forward_private_enabled && leakage_class != SearchLeakageClass::ForwardPrivate {
            return Err(WireError::Protocol(
                "search_policy forward_private profile requires leakage_class forward_private"
                    .to_owned(),
            ));
        }
        if leakage_class == SearchLeakageClass::ForwardPrivate && !forward_private_enabled {
            return Err(WireError::Protocol(
                "search_policy leakage_class forward_private requires the forward_private profile"
                    .to_owned(),
            ));
        }
        if forward_private_enabled && self.token_rotation_cadence_ms.is_none() {
            return Err(WireError::Protocol(
                "search_policy forward_private profile requires token_rotation_cadence_ms"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedShardRef {
    pub shard_key: String,
    pub blob_ref: BlobRef,
}

impl EncryptedShardRef {
    pub fn validate(&self) -> Result<()> {
        if !looks_derived_key(&self.shard_key) {
            return Err(WireError::Protocol(
                "encrypted shard shard_key must be an opaque derived key".to_owned(),
            ));
        }
        Ok(())
    }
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
        if self.updated_hlc.trim().is_empty() {
            return Err(WireError::Protocol(
                "encrypted index manifest updated_hlc must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferRecord {
    pub kind: String,
    pub transfer_id: String,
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
        validate_file_transfer_id(&self.transfer_id)?;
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
            transfer_id: self.transfer_id.clone(),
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
