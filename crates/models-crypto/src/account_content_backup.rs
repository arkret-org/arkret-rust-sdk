//! Account and Sidecar backup operations.

use arkret_wire::{Result, WireError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

include!("generated/account_content_backup_contracts.rs");

/// Exact authority supplied for the current recipient and root context.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarCurrentEpochCoveredBackup {
    pub backup_id: arkret_wire::BackupId,
    pub root_ref: arkret_wire::Hash,
}

fn validate_prepared_recipient(
    recipient: &crate::RecoveryKeyAgreementEntry,
    policy: &crate::RecoveryPolicyRef,
    now: arkret_canonical::Timestamp,
) -> Result<()> {
    if policy.policy_revision == 0
        || recipient.not_before > now
        || recipient.expires_at <= now
        || recipient.revoked_at.is_some_and(|at| at <= now)
        || !recipient
            .hpke_suites
            .contains(&crate::RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1)
    {
        return Err(WireError::Protocol(
            "Sidecar recovery recipient is unavailable".into(),
        ));
    }
    Ok(())
}

impl SidecarCaptureSeriesContextResponseBody {
    pub fn validate_for_request(
        &self,
        query: &SidecarCapturePrepareQuery,
        now: arkret_canonical::Timestamp,
    ) -> Result<()> {
        if self.realm_id != query.realm_id
            || self.start_event_ref != query.start_event_ref
            || self.supersedes_id.is_some() != (self.series_sequence > 0)
            || self.supersedes_digest.is_some() != (self.series_sequence > 0)
        {
            return Err(WireError::Protocol(
                "Sidecar capture preparation context mismatch".into(),
            ));
        }
        validate_prepared_recipient(&self.backup_hpke, &self.recovery_policy_ref, now)
    }
}

impl SidecarBackupSeriesContextResponseBody {
    pub fn validate_for_request(
        &self,
        query: &SidecarBackupPrepareQuery,
        now: arkret_canonical::Timestamp,
    ) -> Result<()> {
        self.validate()?;
        if self.realm_id != query.realm_id {
            return Err(WireError::Protocol(
                "Sidecar backup preparation target mismatch".into(),
            ));
        }
        validate_prepared_recipient(&self.backup_hpke, &self.recovery_policy_ref, now)
    }

    pub fn validate(&self) -> Result<()> {
        self.root_context.validate()?;
        if !matches!(&self.root_context.effective_scope, arkret_wire::ScopeRef::Realm { realm_id, .. } if realm_id == &self.realm_id)
        {
            return Err(WireError::Protocol(
                "Sidecar backup preparation scope mismatch".into(),
            ));
        }
        if self.supersedes_id.is_some() != (self.series_sequence > 0)
            || self.supersedes_digest.is_some() != (self.series_sequence > 0)
        {
            return Err(WireError::Protocol(
                "Sidecar backup preparation predecessor mismatch".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for SidecarBackupSeriesContextResponseBody {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for SidecarBackupSeriesContextResponseBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let body = Self::deserialize(deserializer)?;
        body.validate().map_err(serde::de::Error::custom)?;
        Ok(body)
    }
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarBackupPrepareQuery {
    pub realm_id: arkret_wire::RealmId,
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarCapturePrepareQuery {
    pub realm_id: arkret_wire::RealmId,
    #[serde(rename = "start_event_id")]
    pub start_event_ref: arkret_wire::EventId,
}
/// The two Account authority branches of the registered backup unlock proof.
#[derive(Clone, Debug)]
pub enum KeyBackupUnlockProof {
    CurrentDevice(crate::AccountKeyBackupUnlockProof),
    RecoverySession(crate::AccountKeyBackupUnlockProof),
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for KeyBackupUnlockProof {
    fn to_schema(
        components: &mut salvo_oapi::Components,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        salvo_oapi::schema::OneOf::new()
            .item(crate::AccountKeyBackupUnlockProof::to_schema(components))
            .into()
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ComposeSchema for KeyBackupUnlockProof {
    fn compose(
        components: &mut salvo_oapi::Components,
        _generics: Vec<salvo_oapi::RefOr<salvo_oapi::schema::Schema>>,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        <Self as salvo_oapi::ToSchema>::to_schema(components)
    }
}

impl KeyBackupUnlockProof {
    pub fn account(proof: crate::AccountKeyBackupUnlockProof) -> Self {
        match &proof.authority {
            crate::KeyBackupUnlockAuthority::CurrentDevice { .. } => Self::CurrentDevice(proof),
            crate::KeyBackupUnlockAuthority::RecoverySession { .. } => Self::RecoverySession(proof),
        }
    }

    pub fn account_proof(&self) -> Result<&crate::AccountKeyBackupUnlockProof> {
        match self {
            Self::CurrentDevice(proof)
                if matches!(
                    proof.authority,
                    crate::KeyBackupUnlockAuthority::CurrentDevice { .. }
                ) =>
            {
                Ok(proof)
            }
            Self::RecoverySession(proof)
                if matches!(
                    proof.authority,
                    crate::KeyBackupUnlockAuthority::RecoverySession { .. }
                ) =>
            {
                Ok(proof)
            }
            _ => Err(WireError::Protocol(
                "unlock requires an exact Account proof".to_owned(),
            )),
        }
    }
}

impl Serialize for KeyBackupUnlockProof {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::CurrentDevice(_) | Self::RecoverySession(_) => self
                .account_proof()
                .map_err(serde::ser::Error::custom)?
                .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for KeyBackupUnlockProof {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        match value.get("kind").and_then(serde_json::Value::as_str) {
            Some("current_device" | "recovery_session") => serde_json::from_value(value)
                .map(Self::account)
                .map_err(serde::de::Error::custom),
            _ => Err(serde::de::Error::custom(
                "unregistered backup unlock authority kind",
            )),
        }
    }
}

/// The one registered unlock-operation request body.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysBackupsUnlockRequestBody {
    pub proof: KeyBackupUnlockProof,
}

impl KeysBackupsUnlockRequestBody {
    pub fn account(proof: crate::AccountKeyBackupUnlockProof) -> Self {
        Self {
            proof: KeyBackupUnlockProof::account(proof),
        }
    }
}

/// A private 32-byte key or transfer challenge. Copies and decoding buffers are
/// zeroized, and Debug never exposes the material.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Zeroizing<[u8; 32]>);

impl SecretBytes {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let encoded = Zeroizing::new(arkret_canonical::base64url_encode(self.expose()));
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let encoded = Zeroizing::new(String::deserialize(deserializer)?);
        let decoded = Zeroizing::new(
            arkret_canonical::base64url_decode(&encoded).map_err(serde::de::Error::custom)?,
        );
        let bytes = decoded
            .as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("secret must be exactly 32 bytes"))?;
        if *encoded != arkret_canonical::base64url_encode(decoded.as_slice()) {
            return Err(serde::de::Error::custom("noncanonical secret encoding"));
        }
        Ok(Self::new(bytes))
    }
}

impl KeysBackupsListParameters {
    /// Parse decoded raw pairs exactly once. Deep-object members are closed;
    /// duplicates, partial identities, aliases and branch mixing are errors.
    pub fn from_query_pairs<K: AsRef<str>, V: AsRef<str>>(
        pairs: impl IntoIterator<Item = (K, V)>,
    ) -> Result<Self> {
        use arkret_wire::RealmId;
        let mut values = std::collections::BTreeMap::new();
        for (key, value) in pairs {
            if values
                .insert(key.as_ref().to_owned(), value.as_ref().to_owned())
                .is_some()
            {
                return Err(WireError::Protocol("duplicate backup query member".into()));
            }
        }
        let purpose = values.remove("query_kind");
        let result = match purpose.as_deref() {
            None if values.contains_key("realm_id") => {
                let id = values.remove("realm_id").expect("present Sidecar selector");
                let realm_id = RealmId::new(id)?;
                if let Some(start) = values.remove("start_event_id") {
                    Self::SidecarCapture(SidecarCapturePrepareQuery {
                        realm_id,
                        start_event_ref: arkret_wire::EventId::new(start)?,
                    })
                } else {
                    Self::Sidecar(SidecarBackupPrepareQuery { realm_id })
                }
            }
            None => {
                let query = crate::KeyBackupsListQuery {
                    series_id: values
                        .remove("series_id")
                        .map(arkret_wire::BackupSeriesId::new)
                        .transpose()?,
                    backup_kind: values
                        .remove("backup_kind")
                        .map(|s| {
                            crate::BackupKind::try_from(s.as_str())
                                .map_err(|_| WireError::Protocol("unsupported backup kind".into()))
                        })
                        .transpose()?,
                    cursor: values
                        .remove("cursor")
                        .map(arkret_wire::Cursor::new)
                        .transpose()?,
                    limit: values
                        .remove("limit")
                        .map(|s| parse_limit(&s).map(|n| n as u32))
                        .transpose()?,
                };
                Self::Account(query)
            }
            _ => {
                return Err(WireError::Protocol(
                    "unsupported backup query purpose".into(),
                ));
            }
        };
        if !values.is_empty() {
            return Err(WireError::Protocol(
                "unknown or mixed backup query member".into(),
            ));
        }
        Ok(result)
    }

    /// Return decoded raw pairs for a standards-compliant URL form encoder.
    /// The encoder percent-escapes deepObject brackets; values are never JSON.
    pub fn to_query_pairs(&self) -> Result<Vec<(String, String)>> {
        let mut pairs = Vec::new();
        let mut push = |key: &str, value: String| pairs.push((key.to_owned(), value));
        match self {
            Self::SidecarCapture(q) => {
                push("realm_id", q.realm_id.to_string());
                push("start_event_id", q.start_event_ref.to_string());
            }
            Self::Sidecar(q) => push("realm_id", q.realm_id.to_string()),
            Self::Account(q) => {
                if let Some(id) = &q.series_id {
                    push("series_id", id.to_string());
                }
                if let Some(kind) = q.backup_kind {
                    push("backup_kind", kind.as_str().to_owned());
                }
                if let Some(cursor) = &q.cursor {
                    push("cursor", cursor.to_string());
                }
                if let Some(limit) = q.limit {
                    push("limit", limit.to_string());
                }
            }
        }
        Self::from_query_pairs(pairs.iter().map(|(k, v)| (k, v)))?;
        Ok(pairs)
    }
}

fn parse_limit(value: &str) -> Result<u64> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| WireError::Protocol("invalid backup query limit".into()))?;
    if !(1..=200).contains(&parsed) || parsed.to_string() != value {
        return Err(WireError::Protocol(
            "backup query limit must be canonical 1..200".into(),
        ));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_listing_preserves_both_backup_kinds_and_rejects_invalid_queries() {
        for kind in [
            crate::BackupKind::SecretStorage,
            crate::BackupKind::ContentEpochRootDeposit,
        ] {
            let query = KeysBackupsListParameters::Account(crate::KeyBackupsListQuery {
                series_id: None,
                backup_kind: Some(kind),
                cursor: None,
                limit: Some(200),
            });
            let pairs = query.to_query_pairs().unwrap();
            assert_eq!(
                pairs,
                [
                    ("backup_kind".to_owned(), kind.as_str().to_owned()),
                    ("limit".to_owned(), "200".to_owned()),
                ]
            );
            let decoded = KeysBackupsListParameters::from_query_pairs(pairs).unwrap();
            assert_eq!(
                serde_json::to_value(decoded).unwrap(),
                serde_json::to_value(query).unwrap()
            );
        }

        let unfiltered = KeysBackupsListParameters::Account(crate::KeyBackupsListQuery::default());
        assert!(unfiltered.to_query_pairs().unwrap().is_empty());

        assert!(
            KeysBackupsListParameters::from_query_pairs([("backup_kind", "unknown_kind")]).is_err()
        );
        assert!(
            KeysBackupsListParameters::from_query_pairs([
                ("backup_kind", "secret_storage"),
                ("backup_kind", "content_epoch_root_deposit"),
            ])
            .is_err()
        );
        assert!(
            KeysBackupsListParameters::from_query_pairs([
                (
                    "realm_id",
                    "ak:realm:AWtGn0YZ0jaVJfj6d5os50OlpvNe8GIjZnyw04m4N4kS"
                ),
                ("backup_kind", "content_epoch_root_deposit"),
            ])
            .is_err()
        );
        for bad_limit in [0_u32, 201_u32] {
            let invalid = KeysBackupsListParameters::Account(crate::KeyBackupsListQuery {
                series_id: None,
                backup_kind: Some(crate::BackupKind::ContentEpochRootDeposit),
                cursor: None,
                limit: Some(bad_limit),
            });
            assert!(invalid.to_query_pairs().is_err());
        }
    }
}
