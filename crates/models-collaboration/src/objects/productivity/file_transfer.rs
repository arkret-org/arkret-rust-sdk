use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferAccess {
    pub visibility: FileTransferAccessVisibility,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "read_transfer_recipients"
    )]
    pub recipient_device_ids: Vec<String>,
}

pub(super) fn read_transfer_recipients<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Vec<String>, D::Error> {
    let ids = Vec::<String>::deserialize(input)?;
    if ids.is_empty() {
        return Err(serde::de::Error::custom("empty file-transfer recipients"));
    }
    Ok(ids)
}

impl FileTransferAccess {
    pub fn validate(&self) -> Result<()> {
        let mut seen = BTreeSet::new();
        for device_id in &self.recipient_device_ids {
            DeviceId::new(device_id.clone()).map_err(|_| {
                WireError::Protocol(
                    "file-transfer recipient_device_ids must contain ak:device ids".to_owned(),
                )
            })?;
            if !seen.insert(device_id) {
                return Err(WireError::Protocol(
                    "file-transfer recipient_device_ids must be unique".to_owned(),
                ));
            }
        }
        if self.recipient_device_ids.len() > 1_000 {
            return Err(WireError::Protocol(
                "file-transfer recipient_device_ids must have at most 1000 entries".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileTransferAccessVisibility {
    ActorPrivate,
    DeviceBound,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferEncryption {
    #[serde(rename = "encryption_profile")]
    pub scheme: String,
    pub aead_profile: String,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub nonce: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub nonce_prefix: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub segment_bytes: Option<u32>,
    pub key_delivery: FileTransferKeyDelivery,
}

impl FileTransferEncryption {
    pub fn validate(&self) -> Result<()> {
        if self.aead_profile != arkret_wire::AeadProfileId::XCHACHA20_POLY1305_V1 {
            return Err(WireError::Protocol(
                "file-transfer AEAD profile mismatch".to_owned(),
            ));
        }
        let (nonce, length) = match self.scheme.as_str() {
            arkret_wire::BLOB_SCHEME_WHOLE_FILE_AEAD_V1
                if self.nonce_prefix.is_none() && self.segment_bytes.is_none() =>
            {
                (self.nonce.as_deref(), 24)
            }
            arkret_wire::BLOB_SCHEME_STREAM_AEAD_V1 if self.nonce.is_none() => {
                let segment_bytes = self.segment_bytes.ok_or_else(|| {
                    WireError::Protocol("file-transfer stream requires segment_bytes".into())
                })?;
                arkret_models_crypto::stream_segment_count(0, segment_bytes)?;
                (self.nonce_prefix.as_deref(), 19)
            }
            _ => {
                return Err(WireError::Protocol(
                    "file-transfer encryption scheme/fields mismatch".into(),
                ));
            }
        };
        let nonce = nonce
            .ok_or_else(|| WireError::Protocol("file-transfer nonce material missing".into()))?;
        validate_base64url("file-transfer nonce material", nonce)?;
        if arkret_wire::base64url::base64url_decode(nonce)?.len() != length {
            return Err(WireError::Protocol(
                "file-transfer nonce material has invalid length".into(),
            ));
        }
        self.key_delivery.validate()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferAad {
    pub schema: String,
    pub purpose: String,
    pub transfer_id: String,
    pub origin_device_id: String,
    pub created_at: String,
}

impl FileTransferAad {
    pub fn validate(&self) -> Result<()> {
        if self.schema != SchemaId::FILE_TRANSFER_V1 {
            return Err(WireError::Protocol(
                "file-transfer AAD schema must be ak.schema.file_transfer.v1".to_owned(),
            ));
        }
        if self.purpose != "file_transfer" {
            return Err(WireError::Protocol(
                "file-transfer AAD purpose must be file_transfer".to_owned(),
            ));
        }
        validate_file_transfer_id(&self.transfer_id)?;
        DeviceId::new(self.origin_device_id.clone()).map_err(|_| {
            WireError::Protocol(
                "file-transfer AAD origin_device_id must be a ak:device id".to_owned(),
            )
        })?;
        Ok(canonical::validate_timestamp_canonical(&self.created_at)?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileTransferKeyDelivery {
    AccountDataWrappedKey { content_key: String },
    ToDeviceWrappedKey { key_message_kind: String },
}

impl FileTransferKeyDelivery {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::AccountDataWrappedKey { content_key } => {
                if arkret_wire::base64url::base64url_decode(content_key)?.len() != 32 {
                    return Err(WireError::Protocol(
                        "invalid file-transfer key length".into(),
                    ));
                }
                Ok(())
            }
            Self::ToDeviceWrappedKey { key_message_kind } => {
                if key_message_kind == FILE_TRANSFER_KEY_MESSAGE_KIND {
                    Ok(())
                } else {
                    Err(WireError::Protocol(
                        "to_device_wrapped_key key_message_kind must be ak.file_transfer.key.v1"
                            .to_owned(),
                    ))
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferKeyContent {
    pub transfer_id: String,
    pub key_envelope: FileTransferKeyEnvelope,
}

impl FileTransferKeyContent {
    pub fn validate(&self) -> Result<()> {
        validate_file_transfer_id(&self.transfer_id)?;
        self.key_envelope.validate()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferKeyEnvelope {
    #[serde(rename = "encryption_profile")]
    pub scheme: String,
    pub enc: String,
    pub ciphertext: String,
}

impl FileTransferKeyEnvelope {
    pub fn validate(&self) -> Result<()> {
        if self.scheme != HPKE_SUITE_X25519_CHACHA20POLY1305_V1 {
            return Err(WireError::Protocol(
                "file-transfer key envelope scheme mismatch".to_owned(),
            ));
        }
        validate_base64url("file-transfer key envelope enc", &self.enc)?;
        validate_base64url("file-transfer key envelope ciphertext", &self.ciphertext)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileTransferStatus {
    Available,
    Downloaded,
    Dismissed,
}

/// Only live records can reach attachment operations. Deletion consumes the record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FileTransferValue {
    Live(Box<FileTransferRecord>),
    Deleted(FileTransferTombstone),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTransferTombstone {
    pub(super) kind: FileTransferKind,
    pub(super) transfer_id: String,
    pub(super) updated_hlc: Hlc,
    pub(super) status: DeletedStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum FileTransferKind {
    FileTransfer,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DeletedStatus {
    Deleted,
}

impl FileTransferValue {
    pub fn transfer_id(&self) -> &str {
        match self {
            Self::Live(record) => &record.transfer_id,
            Self::Deleted(marker) => &marker.transfer_id,
        }
    }

    pub fn validate_for_account_data_key(&self, namespace_key: &[u8], key: &str) -> Result<()> {
        if file_transfer_account_data_key(namespace_key, self.transfer_id())? != key {
            return Err(WireError::Protocol("file-transfer key mismatch".into()));
        }
        if let Self::Live(record) = self {
            record.validate()?;
        }
        Ok(())
    }

    pub fn delete(self, updated_hlc: Hlc) -> Self {
        match self {
            Self::Deleted(mut marker) => {
                if updated_hlc.as_str() > marker.updated_hlc.as_str() {
                    marker.updated_hlc = updated_hlc;
                }
                Self::Deleted(marker)
            }
            Self::Live(record) => Self::Deleted(FileTransferTombstone {
                kind: FileTransferKind::FileTransfer,
                transfer_id: record.transfer_id,
                updated_hlc,
                status: DeletedStatus::Deleted,
            }),
        }
    }

    /// Reconcile the decrypted holder value before issuing a fresh revision CAS.
    pub fn merge_current(
        self,
        current: Self,
        namespace_key: &[u8],
        key: &str,
        now: &str,
        deletion_hlc: Hlc,
    ) -> Result<Self> {
        self.validate_for_account_data_key(namespace_key, key)?;
        current.validate_for_account_data_key(namespace_key, key)?;
        if self.transfer_id() != current.transfer_id() {
            return Err(WireError::Protocol(
                "file-transfer identity mismatch".into(),
            ));
        }
        // Observe expiry on both sides before LWW can discard the expired copy.
        let local = self.expire(now, deletion_hlc.clone())?;
        let current = current.expire(now, deletion_hlc)?;
        let keep_local = match (&local, &current) {
            (Self::Deleted(a), Self::Deleted(b)) => a.updated_hlc.as_str() > b.updated_hlc.as_str(),
            (Self::Deleted(_), _) => true,
            (_, Self::Deleted(_)) => false,
            (Self::Live(a), Self::Live(b)) => a.updated_hlc > b.updated_hlc,
        };
        Ok(if keep_local { local } else { current })
    }

    /// Evaluate after authenticating and decrypting the current account-data value.
    pub fn expire(self, now: &str, updated_hlc: Hlc) -> Result<Self> {
        canonical::validate_timestamp_canonical(now)?;
        if let Self::Live(record) = &self {
            record.validate()?;
            if now >= record.retention_expires_at.as_str() {
                return Ok(self.delete(updated_hlc));
            }
        }
        Ok(self)
    }

    pub fn live_at(&self, now: &str) -> Result<&FileTransferRecord> {
        canonical::validate_timestamp_canonical(now)?;
        if let Self::Live(record) = self {
            record.validate()?;
            if now < record.retention_expires_at.as_str() {
                return Ok(record);
            }
        }
        Err(WireError::Protocol(
            "deleted or expired file transfer".into(),
        ))
    }

    pub fn check_key_recipient(
        &self,
        transfer_id: &str,
        device_id: &str,
        now: &str,
        envelope_expires_at: &str,
    ) -> Result<()> {
        canonical::validate_timestamp_canonical(envelope_expires_at)?;
        if now >= envelope_expires_at {
            return Err(WireError::Protocol(
                "expired file-transfer key delivery".into(),
            ));
        }
        let record = self.live_at(now)?;
        if record.transfer_id != transfer_id
            || record.access.visibility != FileTransferAccessVisibility::DeviceBound
            || !record
                .access
                .recipient_device_ids
                .iter()
                .any(|id| id == device_id)
        {
            return Err(WireError::Protocol(
                "file-transfer key recipient mismatch".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlindIndexQuery {
    #[serde(
        serialize_with = "ScopeRef::serialize_chat",
        deserialize_with = "ScopeRef::deserialize_chat"
    )]
    pub effective_scope: ScopeRef,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub epoch: u64,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub index_generation: u64,
    pub blind_tokens: Vec<String>,
}

impl BlindIndexQuery {
    pub fn validate(&self) -> Result<()> {
        self.effective_scope.validate_chat()?;
        if self.index_generation > 9_007_199_254_740_991 {
            return Err(WireError::Protocol(
                "blind_index_query.index_generation exceeds JSON safe integer upper bound"
                    .to_owned(),
            ));
        }
        if self.blind_tokens.is_empty() {
            return Err(WireError::Protocol(
                "blind_index_query.blind_tokens must not be empty".to_owned(),
            ));
        }
        let mut seen = BTreeSet::new();
        for token in &self.blind_tokens {
            if !looks_derived_key(token) {
                return Err(WireError::Protocol(
                    "blind_index_query.blind_tokens must be opaque derived tokens".to_owned(),
                ));
            }
            if !seen.insert(token) {
                return Err(WireError::Protocol(
                    "blind_index_query.blind_tokens must be unique".to_owned(),
                ));
            }
        }
        Ok(())
    }
}
