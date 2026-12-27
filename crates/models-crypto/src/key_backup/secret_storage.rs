use super::*;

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
    pub secret_key: Option<String>,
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
pub(super) enum StorageIndexWire {
    Secret {
        item_kind: SecretStorageItemKind,
        #[serde(deserialize_with = "arkret_wire::deserialize_secret_storage_identifier")]
        secret_key: String,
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
                secret_key,
                key_ref,
                root_context,
                root_ref,
            } => Self {
                item_kind,
                secret_key: Some(secret_key),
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
            secret_key: None,
            key_ref: None,
            capture_segment: Some(coords),
            root_context: None,
            root_ref: None,
        }
    }
    pub fn validate(&self) -> Result<()> {
        if self.item_kind == SecretStorageItemKind::CallCaptureSegmentKey {
            if self.capture_segment.is_some()
                && self.secret_key.is_none()
                && self.key_ref.is_none()
                && self.root_context.is_none()
                && self.root_ref.is_none()
            {
                return Ok(());
            }
            return protocol("an indexed capture must contain only its original coordinates");
        }
        let Some(secret_key) = self
            .secret_key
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
        if arkret_wire::validate_secret_storage_identifier(secret_key).is_err()
            || !secret_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return protocol("secret storage content secret_key is invalid");
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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
    #[serde(default, flatten)]
    pub extensions: arkret_wire::XExtensionMap,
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

/// Counterpart: `key-backup.schema.json#/properties/retention`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize)]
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
}

impl<'de> Deserialize<'de> for KeyBackupRetention {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        /// Counterpart: `key-backup.schema.json#/properties/retention`.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(
                default,
                with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
            )]
            deletion_eligible_at: Option<Timestamp>,
            #[serde(
                default,
                rename = "legal_hold_active",
                deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
            )]
            legal_hold: Option<bool>,
        }

        struct ObjectOnlyVisitor;

        impl<'de> serde::de::Visitor<'de> for ObjectOnlyVisitor {
            type Value = KeyBackupRetention;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a closed retention object")
            }

            fn visit_map<A>(self, map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let fields =
                    Fields::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(KeyBackupRetention {
                    deletion_eligible_at: fields.deletion_eligible_at,
                    legal_hold: fields.legal_hold,
                })
            }
        }

        deserializer.deserialize_map(ObjectOnlyVisitor)
    }
}

pub(super) fn protocol<T>(message: &str) -> Result<T> {
    Err(WireError::Protocol(message.to_owned()))
}
