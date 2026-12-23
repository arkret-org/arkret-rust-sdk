//! Native Realm-actor backup wire carriers. Authority and durable custody are
//! established by the bound operation, never by deserializing these values.

use arkret_wire::{Result, WireError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

include!("generated/realm_actor_content_backup_contracts.rs");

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

// Serde remote-Self emits the canonical field decoder without a second DTO.
// Cross-field/curve invariants are then enforced at actual Deserialize ingress.
macro_rules! checked_native_serde {
    ($($ty:ty),+ $(,)?) => {$(
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                <$ty>::serialize(self, serializer)
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
                let value = serde_json::Value::deserialize(deserializer)?;
                let result = <$ty>::deserialize(value).map_err(serde::de::Error::custom)?;
                result.validate().map_err(serde::de::Error::custom)?;
                Ok(result)
            }
        }
    )+};
}
checked_native_serde!(
    RealmActorContentBackupRecipient,
    RealmActorBackupAuthorizationBinding,
    RealmActorBackupIssueUnlockChallengeRequestBody,
    RealmActorDeviceKeyBackupUnlockProof,
    RealmActorManagerKeyBackupUnlockProof
);

/// The four authority branches of the registered backup unlock proof.
#[derive(Clone, Debug)]
pub enum KeyBackupUnlockProof {
    CurrentDevice(crate::AccountKeyBackupUnlockProof),
    RecoverySession(crate::AccountKeyBackupUnlockProof),
    Device(RealmActorDeviceKeyBackupUnlockProof),
    Manager(RealmActorManagerKeyBackupUnlockProof),
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for KeyBackupUnlockProof {
    fn to_schema(
        components: &mut salvo_oapi::Components,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        salvo_oapi::schema::OneOf::new()
            .item(crate::AccountKeyBackupUnlockProof::to_schema(components))
            .item(RealmActorDeviceKeyBackupUnlockProof::to_schema(components))
            .item(RealmActorManagerKeyBackupUnlockProof::to_schema(components))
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
            Self::Device(proof) => proof.serialize(serializer),
            Self::Manager(proof) => proof.serialize(serializer),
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
            Some("realm_actor_device") => serde_json::from_value(value)
                .map(Self::Device)
                .map_err(serde::de::Error::custom),
            Some("realm_actor_manager") => serde_json::from_value(value)
                .map(Self::Manager)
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

pub fn validate_realm_actor_backup_scope(
    actor: &arkret_wire::RealmActorId,
    scope: &arkret_wire::ScopeRef,
) -> Result<()> {
    actor.validate()?;
    match scope {
        arkret_wire::ScopeRef::Realm { realm_id } if realm_id == &actor.realm_id => Ok(()),
        _ => Err(WireError::Protocol(
            "native backup requires the actor's exact Realm".into(),
        )),
    }
}

impl RealmActorContentBackupRecipient {
    pub fn validate(&self) -> Result<()> {
        validate_native_archive_recipient_public_key(&self.public_key_base64url)?;
        Ok(())
    }
}

/// Deterministic contributory-key check. X25519 with a fixed clamped scalar
/// rejects every low-order/noncontributory input (including masked/noncanonical
/// representatives), without trusting a caller assertion or requiring entropy.
pub fn validate_native_archive_recipient_public_key(encoded: &str) -> Result<[u8; 32]> {
    let public = crate::content_history::bytes32(encoded)?;
    let shared = curve25519_dalek::montgomery::MontgomeryPoint(public)
        .mul_clamped([0x42; 32])
        .to_bytes();
    if shared == [0; 32] {
        return Err(WireError::Protocol(
            "native archive recipient is a noncontributory X25519 key".into(),
        ));
    }
    Ok(public)
}

impl RealmActorBackupAuthorizationBinding {
    pub fn validate(&self) -> Result<()> {
        if self.device_generation == 0 {
            return Err(WireError::Protocol(
                "native Device generation must be positive".into(),
            ));
        }
        Ok(())
    }
}

impl ContentBackupNextPrepareInput {
    pub fn validate(&self) -> Result<()> {
        self.authorization_binding.validate()?;
        self.content_backup_recipient.validate()
    }
}

impl RealmActorBackupHeadQuery {
    pub fn new(actor: arkret_wire::RealmActorId) -> Self {
        Self {
            purpose: KeysBackupsListQueryOneOf1Purpose::Value,
            realm_actor_id: actor,
        }
    }

    pub fn effective_scope(&self) -> arkret_wire::ScopeRef {
        arkret_wire::ScopeRef::realm(self.realm_actor_id.realm_id.clone())
    }
}

impl RealmActorArchiveInventoryQuery {
    pub fn new(actor: arkret_wire::RealmActorId) -> Self {
        Self {
            purpose: KeysBackupsListQueryOneOf2Purpose::Value,
            realm_actor_id: actor,
            cursor: None,
            limit: None,
        }
    }
}

impl KeysBackupsListParameters {
    /// Parse decoded raw pairs exactly once. Deep-object members are closed;
    /// duplicates, partial identities, aliases and branch mixing are errors.
    pub fn from_query_pairs<K: AsRef<str>, V: AsRef<str>>(
        pairs: impl IntoIterator<Item = (K, V)>,
    ) -> Result<Self> {
        use arkret_wire::{DidCoreId, RealmActorId, RealmId};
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
            Some("series_predecessor" | "archive_inventory") => {
                let realm = values.remove("realm_actor_id[realm_id]").ok_or_else(|| {
                    WireError::Protocol("backup query requires complete RealmActorId".into())
                })?;
                let principal = values
                    .remove("realm_actor_id[principal_id]")
                    .ok_or_else(|| {
                        WireError::Protocol("backup query requires complete RealmActorId".into())
                    })?;
                let actor = RealmActorId::new(RealmId::new(realm)?, DidCoreId::new(principal)?)?;
                if purpose.as_deref() == Some("series_predecessor") {
                    Self::Device(RealmActorBackupHeadQuery::new(actor))
                } else {
                    let mut query = RealmActorArchiveInventoryQuery::new(actor);
                    query.cursor = values
                        .remove("cursor")
                        .map(arkret_wire::Cursor::new)
                        .transpose()?;
                    query.limit = values
                        .remove("limit")
                        .map(|s| parse_limit(&s))
                        .transpose()?;
                    Self::Manager(query)
                }
            }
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
                        .map(|s| match s.as_str() {
                            "secret_storage" => Ok(crate::BackupKind::SecretStorage),
                            _ => Err(WireError::Protocol("unsupported backup kind".into())),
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
                if q.backup_kind.is_some() {
                    push("backup_kind", "secret_storage".into());
                }
                if let Some(cursor) = &q.cursor {
                    push("cursor", cursor.to_string());
                }
                if let Some(limit) = q.limit {
                    push("limit", limit.to_string());
                }
            }
            Self::Device(q) => {
                push("query_kind", "series_predecessor".into());
                push(
                    "realm_actor_id[realm_id]",
                    q.realm_actor_id.realm_id.to_string(),
                );
                push(
                    "realm_actor_id[principal_id]",
                    q.realm_actor_id.principal_id.to_string(),
                );
            }
            Self::Manager(q) => {
                push("query_kind", "archive_inventory".into());
                push(
                    "realm_actor_id[realm_id]",
                    q.realm_actor_id.realm_id.to_string(),
                );
                push(
                    "realm_actor_id[principal_id]",
                    q.realm_actor_id.principal_id.to_string(),
                );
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

impl RealmActorBackupIssueUnlockChallengeRequestBody {
    pub fn validate(&self) -> Result<()> {
        validate_realm_actor_backup_scope(&self.realm_actor_id, &self.effective_scope)?;
        let roles_match = matches!(
            (&self.kind, &self.purpose),
            (
                RealmActorBackupUnlockChallengeKind::RealmActorDevice,
                RealmActorBackupUnlockChallengePurpose::SeriesPredecessor
            ) | (
                RealmActorBackupUnlockChallengeKind::RealmActorManager,
                RealmActorBackupUnlockChallengePurpose::ArchiveRecovery
            )
        );
        if !roles_match || !self.envelope_digest.as_str().starts_with("sha256:") {
            return Err(WireError::Protocol(
                "invalid native backup challenge role or request binding".into(),
            ));
        }
        Ok(())
    }
}

impl RealmActorBackupUnlockChallenge {
    pub fn validate_for_native_request(
        &self,
        request: &RealmActorBackupIssueUnlockChallengeRequestBody,
        backup_id: &arkret_wire::BackupId,
    ) -> Result<()> {
        request.validate()?;
        if self.realm_actor_id != request.realm_actor_id
            || self.effective_scope != request.effective_scope
            || self.kind != request.kind
            || self.purpose != request.purpose
            || self.request_id != request.request_id
            || &self.backup_id != backup_id
            || self.envelope_digest != request.envelope_digest
        {
            return Err(WireError::Protocol(
                "native challenge differs from its exact request".into(),
            ));
        }
        self.validate_at(arkret_canonical::Timestamp::now())
    }

    pub fn validate_at(&self, now: arkret_canonical::Timestamp) -> Result<()> {
        validate_realm_actor_backup_scope(&self.realm_actor_id, &self.effective_scope)?;
        validate_native_unlock_window(
            &self.challenge,
            &self.challenge_token,
            self.issued_at,
            self.expires_at,
        )?;
        let device = self.kind == RealmActorBackupUnlockChallengeKind::RealmActorDevice;
        if device != (self.purpose == RealmActorBackupUnlockChallengePurpose::SeriesPredecessor)
            || device != self.requesting_device_id.is_some()
            || device != self.device_authorize_event_id.is_some()
            || device != self.device_generation.is_some()
            || self.device_generation == Some(0)
            || !arkret_wire::ProtocolTimeToleranceScenario::ServerChallenge
                .accepts_at(self.issued_at, now)
            || now >= self.expires_at
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > jiff::SignedDuration::from_secs(300)
        {
            return Err(WireError::Protocol(
                "invalid native challenge requester, freshness or authority branch".into(),
            ));
        }
        Ok(())
    }

    fn unlock_value_at(
        &self,
        verification_method: arkret_wire::DidUrl,
        now: arkret_canonical::Timestamp,
    ) -> Result<serde_json::Value> {
        self.validate_at(now)?;
        let mut value = serde_json::to_value(self)?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| WireError::Protocol("invalid challenge object".into()))?;
        for field in ["operation", "request_id"] {
            object.remove(field);
        }
        object.insert(
            "schema".into(),
            serde_json::json!(crate::AccountKeyBackupUnlockProof::SCHEMA),
        );
        object.insert("backup_kind".into(), serde_json::json!("secret_storage"));
        object.insert("signature_proof".into(), serde_json::json!({"verification_method":verification_method,"signature_algorithm":"Ed25519"}));
        Ok(value)
    }

    fn signed_unlock_value_at(
        &self,
        verification_method: arkret_wire::DidUrl,
        now: arkret_canonical::Timestamp,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<serde_json::Value> {
        let mut value = self.unlock_value_at(verification_method, now)?;
        let signature = sign(&arkret_canonical::canonical::signature_transcript(arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_KEY_BACKUP_UNLOCK_PROOF_SIGNATURE_V1, &value)?)?;
        if signature.len() != 64 {
            return Err(WireError::Protocol(
                "native unlock requires an actual Ed25519 signature".into(),
            ));
        }
        value["signature_proof"]["signature"] =
            serde_json::json!(arkret_canonical::base64url_encode(signature));
        Ok(value)
    }

    /// Freeze the challenge before yielding to the device key provider.
    pub async fn sign_device_unlock_proof<F: Future<Output = Result<[u8; 64]>>>(
        &self,
        verification_method: arkret_wire::DidUrl,
        sign: impl FnOnce(Vec<u8>) -> F,
    ) -> Result<RealmActorDeviceKeyBackupUnlockProof> {
        if self.kind != RealmActorBackupUnlockChallengeKind::RealmActorDevice {
            return Err(WireError::Protocol(
                "Device cannot sign a Manager archive intent".into(),
            ));
        }
        let mut value =
            self.unlock_value_at(verification_method, arkret_canonical::Timestamp::now())?;
        let signature = sign(arkret_canonical::canonical::signature_transcript(arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_KEY_BACKUP_UNLOCK_PROOF_SIGNATURE_V1, &value)?).await?;
        value["signature_proof"]["signature"] =
            serde_json::json!(arkret_canonical::base64url_encode(signature));
        Ok(serde_json::from_value(value)?)
    }

    pub fn sign_device_unlock_proof_at(
        &self,
        verification_method: arkret_wire::DidUrl,
        now: arkret_canonical::Timestamp,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<RealmActorDeviceKeyBackupUnlockProof> {
        if self.kind != RealmActorBackupUnlockChallengeKind::RealmActorDevice {
            return Err(WireError::Protocol(
                "Device cannot sign a Manager archive intent".into(),
            ));
        }
        Ok(serde_json::from_value(self.signed_unlock_value_at(
            verification_method,
            now,
            sign,
        )?)?)
    }

    pub fn sign_manager_unlock_proof_at(
        &self,
        verification_method: arkret_wire::DidUrl,
        now: arkret_canonical::Timestamp,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<RealmActorManagerKeyBackupUnlockProof> {
        if self.kind != RealmActorBackupUnlockChallengeKind::RealmActorManager {
            return Err(WireError::Protocol(
                "Manager cannot sign a Device predecessor intent".into(),
            ));
        }
        Ok(serde_json::from_value(self.signed_unlock_value_at(
            verification_method,
            now,
            sign,
        )?)?)
    }
}

fn validate_native_unlock_window(
    challenge: &arkret_wire::Base64UrlString,
    challenge_token: &arkret_wire::Base64UrlString,
    issued_at: arkret_canonical::Timestamp,
    expires_at: arkret_canonical::Timestamp,
) -> Result<()> {
    if !crate::key_backup_operations::is_canonical_backup_challenge(challenge)
        || !(22..=128).contains(&challenge_token.as_str().len())
        || expires_at <= issued_at
        || expires_at - issued_at > jiff::SignedDuration::from_secs(300)
    {
        return Err(WireError::Protocol(
            "invalid canonical native challenge or <=300s window".into(),
        ));
    }
    Ok(())
}

fn validate_native_unlock_source(
    proof: &impl Serialize,
    challenge: &RealmActorBackupUnlockChallenge,
) -> Result<()> {
    challenge.validate_at(challenge.issued_at)?;
    let source = serde_json::to_value(challenge)?;
    let proof = serde_json::to_value(proof)?;
    for (name, value) in source
        .as_object()
        .ok_or_else(|| WireError::Protocol("challenge must be an object".into()))?
    {
        if name != "operation" && name != "request_id" && proof.get(name) != Some(value) {
            return Err(WireError::Protocol(format!(
                "native proof changed issued challenge member {name}"
            )));
        }
    }
    Ok(())
}

impl RealmActorDeviceKeyBackupUnlockProof {
    pub fn validate_for_challenge(
        &self,
        challenge: &RealmActorBackupUnlockChallenge,
    ) -> Result<()> {
        self.validate()?;
        validate_native_unlock_source(self, challenge)
    }

    pub fn validate(&self) -> Result<()> {
        validate_realm_actor_backup_scope(&self.realm_actor_id, &self.effective_scope)?;
        validate_native_unlock_window(
            &self.challenge,
            &self.challenge_token,
            self.issued_at,
            self.expires_at,
        )?;
        if self.schema != crate::AccountKeyBackupUnlockProof::SCHEMA
            || self.kind != RealmActorBackupUnlockChallengeKind::RealmActorDevice
            || self.purpose != RealmActorBackupUnlockChallengePurpose::SeriesPredecessor
            || self.device_generation == 0
            || self.signature_proof.signature_algorithm
                != crate::KeyBackupSignatureAlgorithm::Ed25519
            || self.expires_at <= self.issued_at
        {
            return Err(WireError::Protocol(
                "invalid native Device unlock intent".into(),
            ));
        }
        Ok(())
    }

    pub fn signing_payload_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut value = serde_json::to_value(self)?;
        value
            .get_mut("signature_proof")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(|| WireError::Protocol("missing native unlock signature".into()))?
            .remove("signature");
        Ok(arkret_canonical::canonical::signature_transcript(arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_KEY_BACKUP_UNLOCK_PROOF_SIGNATURE_V1, &value)?)
    }
}

impl RealmActorManagerKeyBackupUnlockProof {
    pub fn validate_for_challenge(
        &self,
        challenge: &RealmActorBackupUnlockChallenge,
    ) -> Result<()> {
        self.validate()?;
        validate_native_unlock_source(self, challenge)
    }

    pub fn validate(&self) -> Result<()> {
        validate_realm_actor_backup_scope(&self.realm_actor_id, &self.effective_scope)?;
        validate_native_unlock_window(
            &self.challenge,
            &self.challenge_token,
            self.issued_at,
            self.expires_at,
        )?;
        if self.schema != crate::AccountKeyBackupUnlockProof::SCHEMA
            || self.kind != RealmActorBackupUnlockChallengeKind::RealmActorManager
            || self.purpose != RealmActorBackupUnlockChallengePurpose::ArchiveRecovery
            || self.signature_proof.signature_algorithm
                != crate::KeyBackupSignatureAlgorithm::Ed25519
            || self.expires_at <= self.issued_at
        {
            return Err(WireError::Protocol(
                "invalid native Manager archive unlock intent".into(),
            ));
        }
        Ok(())
    }

    pub fn signing_payload_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut value = serde_json::to_value(self)?;
        value
            .get_mut("signature_proof")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(|| WireError::Protocol("missing native unlock signature".into()))?
            .remove("signature");
        Ok(arkret_canonical::canonical::signature_transcript(arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_KEY_BACKUP_UNLOCK_PROOF_SIGNATURE_V1, &value)?)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn fixture() -> Value {
        serde_json::from_str(include_str!(
            "../../../../arkret/spec/v1/artifacts/fixtures/realm-actor-content-backup-fixture.json"
        ))
        .unwrap()
    }

    #[test]
    fn native_expiry_is_rejected_by_presence_at_deserialize() {
        let original = fixture()["native_packet"].clone();
        let packet: crate::KeyBackup = serde_json::from_value(original.clone()).unwrap();
        assert_eq!(serde_json::to_value(packet).unwrap(), original);
        for expiry in [Value::Null, json!("2027-01-01T00:00:00Z")] {
            let mut value = original.clone();
            value["expires_at"] = expiry;
            assert!(serde_json::from_value::<crate::KeyBackup>(value).is_err());
        }
    }

    #[test]
    fn archive_curve_check_rejects_all_low_order_representatives() {
        let low = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        for encoded in low {
            let mut bytes = hex::decode(encoded).unwrap();
            for masked in [false, true] {
                if masked {
                    bytes[31] |= 0x80;
                }
                assert!(
                    validate_native_archive_recipient_public_key(
                        &arkret_canonical::base64url_encode(&bytes)
                    )
                    .is_err(),
                    "{encoded} masked={masked}"
                );
            }
        }
        let recipient: RealmActorContentBackupRecipient =
            serde_json::from_value(fixture()["recipient"].clone()).unwrap();
        recipient.validate().unwrap();
        let mut malformed = fixture()["recipient"].clone();
        malformed["public_key_base64url"] = json!(arkret_canonical::base64url_encode([0; 32]));
        assert!(serde_json::from_value::<RealmActorContentBackupRecipient>(malformed).is_err());
    }

    #[test]
    fn sidecar_prepare_query_accepts_only_the_single_target() {
        let id = "ak:realm:AUD2WOhX-Xh47vBHtRJPMRfXRQXGiOWQqOrJGJnE8CaI";
        let query = KeysBackupsListParameters::from_query_pairs([("realm_id", id)]).unwrap();
        assert!(matches!(&query,KeysBackupsListParameters::Sidecar(q) if q.realm_id.as_str()==id));
        assert_eq!(
            query.to_query_pairs().unwrap(),
            vec![("realm_id".to_owned(), id.to_owned())]
        );
        for extra in [
            ("realm_id", id),
            ("limit", "1"),
            ("query_kind", "series_predecessor"),
            ("agent_id", "another"),
        ] {
            assert!(
                KeysBackupsListParameters::from_query_pairs([("realm_id", id), extra]).is_err()
            );
        }
    }

    #[test]
    fn native_deep_object_query_is_closed_and_roundtrips_exact_pairs() {
        let actor = fixture()["current_reference_cut"]["realm_actor_id"].clone();
        let actor: arkret_wire::RealmActorId = serde_json::from_value(actor).unwrap_or_else(|_| {
            serde_json::from_value(fixture()["native_packet"]["actor_id"]["realm_actor_id"].clone())
                .unwrap()
        });
        let query = KeysBackupsListParameters::Device(RealmActorBackupHeadQuery::new(actor));
        let pairs = query.to_query_pairs().unwrap();
        assert_eq!(
            serde_json::to_value(
                KeysBackupsListParameters::from_query_pairs(pairs.clone()).unwrap()
            )
            .unwrap(),
            serde_json::to_value(query).unwrap()
        );
        for key in ["agent_id", "realm_actor_id", "cursor", "limit", "unknown"] {
            let mut bad = pairs.clone();
            bad.push((key.into(), "x".into()));
            assert!(
                KeysBackupsListParameters::from_query_pairs(bad).is_err(),
                "{key}"
            );
        }
        let mut duplicate = pairs.clone();
        duplicate.push(pairs[0].clone());
        assert!(KeysBackupsListParameters::from_query_pairs(duplicate).is_err());
        let missing = pairs
            .into_iter()
            .filter(|(key, _)| key != "realm_actor_id[principal_id]");
        assert!(KeysBackupsListParameters::from_query_pairs(missing).is_err());
    }

    #[test]
    fn device_head_cannot_deserialize_a_sibling_full_source() {
        let mut head = fixture()["device_head_response"].clone();
        head["backup_heads"][0]["native_source"] = fixture()["native_source"].clone();
        assert!(serde_json::from_value::<RealmActorBackupSeriesHeadResponseBody>(head).is_err());
        let admission = serde_json::to_string(&fixture()["device_head_response"]).unwrap();
        assert!(!admission.contains("device_authorization"));
    }

    #[test]
    fn private_material_debug_is_redacted_and_null_is_not_a_key() {
        let secret = SecretBytes::new([73; 32]);
        assert_eq!(format!("{secret:?}"), "SecretBytes(<redacted>)");
        let value = serde_json::to_value(&secret).unwrap();
        assert_eq!(
            serde_json::from_value::<SecretBytes>(value)
                .unwrap()
                .expose(),
            secret.expose()
        );
        assert!(serde_json::from_value::<SecretBytes>(Value::Null).is_err());
    }
}

arkret_wire::wire_enum_subset!(
    device_unlock_kind,
    super::RealmActorBackupUnlockChallengeKind,
    RealmActorDevice
);

arkret_wire::wire_enum_subset!(
    device_unlock_purpose,
    super::RealmActorBackupUnlockChallengePurpose,
    SeriesPredecessor
);

arkret_wire::wire_enum_subset!(
    manager_unlock_kind,
    super::RealmActorBackupUnlockChallengeKind,
    RealmActorManager
);

arkret_wire::wire_enum_subset!(
    manager_unlock_purpose,
    super::RealmActorBackupUnlockChallengePurpose,
    ArchiveRecovery
);
