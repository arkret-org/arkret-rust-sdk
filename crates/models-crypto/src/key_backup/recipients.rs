use super::*;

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
        self.validate_at(policy, evaluated_at, false)
    }

    /// Check a write-only deposit. Scheduled keys may receive ciphertext before activation.
    pub fn validate_deposit(&self, policy: &RecoveryPolicy, evaluated_at: Timestamp) -> Result<()> {
        self.validate_at(policy, evaluated_at, true)
    }

    fn validate_at(
        &self,
        policy: &RecoveryPolicy,
        evaluated_at: Timestamp,
        scheduled: bool,
    ) -> Result<()> {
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
        let immediate = policy.not_before.unwrap_or(policy.issued_at) == policy.issued_at;
        if (policy.issued_at > evaluated_at
            && (!immediate
                || !arkret_wire::ProtocolTimeToleranceScenario::PolicyRepublication
                    .accepts_at(policy.issued_at, evaluated_at)))
            || (!immediate && policy.not_before.is_some_and(|at| at > evaluated_at))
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
            .filter(|entry| entry.backup_hpke.key_agreement_ref.as_str() == recipient);
        let key = matches
            .next()
            .ok_or_else(|| mismatch("backup recipient is not an inline backup HPKE agreement"))?;
        let agreement = &key.backup_hpke;
        let start = agreement.not_before.max(key.not_before);
        let end = agreement.expires_at.min(key.expires_at);
        if matches.next().is_some()
            || key.revoked_at.is_some()
            || start >= end
            || policy.expires_at.is_some_and(|expiry| expiry <= start)
            || agreement.r#use != RecoveryKeyAgreementUse::BackupHpke
            || agreement.revoked_at.is_some()
            || (!scheduled
                && start > evaluated_at
                && (!immediate
                    || start != policy.issued_at
                    || !arkret_wire::ProtocolTimeToleranceScenario::RecoveryKey
                        .accepts_at(start, evaluated_at)))
            || end <= evaluated_at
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

pub(super) fn recovery_backup_hpke_suite(
    selector: Option<&str>,
) -> Result<RecoveryBackupHpkeSuite> {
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
