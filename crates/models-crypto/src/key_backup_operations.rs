//! Typed request and response models for the encrypted key-backup service.

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, ActorId, AuditReasonText, BackupId, BackupSeriesId, Base64UrlString, Cursor,
    DeviceId, DidCoreId, DidUrl, Hash, NonEmptyString, RecoverySessionId, RequestId,
    StreamCommitId,
};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{BackupKind, KeyBackupRecipientMethod, KeyBackupSignatureAlgorithm};

pub(crate) fn is_canonical_backup_challenge(value: &Base64UrlString) -> bool {
    let encoded = value.as_str();
    encoded.len() == 43
        && arkret_canonical::base64url_decode(encoded).is_ok_and(|bytes| {
            bytes.len() == 32 && arkret_canonical::base64url_encode(&bytes) == encoded
        })
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBackupsListQuery {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub series_id: Option<BackupSeriesId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub backup_kind: Option<BackupKind>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cursor: Option<Cursor>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_backup_limit"
    )]
    pub limit: Option<u32>,
}
fn deserialize_backup_limit<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    match u32::deserialize(d)? {
        n @ 1..=200 => Ok(Some(n)),
        _ => Err(serde::de::Error::custom("backup limit must be 1..200")),
    }
}

impl KeysBackupsPage {
    /// Account filters apply only to the inventory. The active pointer always
    /// describes secret storage, even for a deposit-only listing.
    pub fn validate_for_query(&self, query: &KeyBackupsListQuery) -> arkret_wire::Result<()> {
        use arkret_wire::WireError;
        let limit = query.limit.unwrap_or(50);
        if !(1..=200).contains(&limit)
            || arkret_canonical::canonical_json_bytes(self)?.len() > 1024 * 1024
        {
            return Err(WireError::Protocol(
                "invalid backup page limit or canonical byte size".into(),
            ));
        }
        arkret_wire::cursor::validate_page_boundary(
            self.backups.len(),
            limit as usize,
            self.has_more,
            self.next_cursor.as_ref().map(Cursor::as_str),
        )?;
        let mut last = None;
        for row in &self.backups {
            let sort_key = (
                row.backup_kind.as_str(),
                row.series_id.as_str(),
                row.series_sequence,
                row.backup_id.as_str(),
            );
            if query
                .backup_kind
                .is_some_and(|kind| kind != row.backup_kind)
                || query
                    .series_id
                    .as_ref()
                    .is_some_and(|id| id != &row.series_id)
                || last.is_some_and(|previous| previous >= sort_key)
            {
                return Err(WireError::Protocol(
                    "backup inventory order or query filter mismatch".into(),
                ));
            }
            last = Some(sort_key);
        }
        Ok(())
    }
}

/// `keys-operations.schema.json#/$defs/backup_active_series_pointer`: the
/// closed `absent` / `active` branches of one accepted backup-class pointer.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackupActiveSeriesPointer {
    Absent {},
    Active {
        active_series_id: BackupSeriesId,
        /// Commit of this exact pointer, independent of the PCR head.
        current_commit_id: StreamCommitId,
        #[serde(with = "arkret_canonical::serde_helpers::positive_uint64_decimal")]
        series_pointer_revision: u64,
        #[serde(with = "arkret_canonical::serde_helpers::nonnegative_int64_decimal")]
        series_tail_mutation_revision: u64,
        #[serde(deserialize_with = "deserialize_retained_series")]
        retained_superseded_series_ids: Vec<BackupSeriesId>,
        #[serde(with = "arkret_canonical::serde_helpers::nonnegative_int64_decimal")]
        superseded_retention_revision: u64,
    },
}

fn deserialize_retained_series<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Vec<BackupSeriesId>, D::Error> {
    let ids = Vec::<BackupSeriesId>::deserialize(d)?;
    if ids.len() > 64 || ids.windows(2).any(|w| w[0].as_str() >= w[1].as_str()) {
        return Err(serde::de::Error::custom(
            "expected at most 64 strictly increasing superseded series IDs",
        ));
    }
    Ok(ids)
}

/// Recovery for a refused active-series switch. Neither branch uploads
/// the replacement again. Unrelated or terminal reasons have no retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupSwitchRecovery {
    EraseThenReread,
    Reread,
}

impl BackupSwitchRecovery {
    pub fn from_reason(reason: &arkret_wire::ReasonCode) -> Option<Self> {
        match reason {
            arkret_wire::ReasonCode::SupersededSeriesLimitExceeded => Some(Self::EraseThenReread),
            arkret_wire::ReasonCode::BackupRevisionStale => Some(Self::Reread),
            _ => None,
        }
    }
}

impl BackupActiveSeriesPointer {
    /// Inventory signed after activation. Same-series re-anchoring adds nothing.
    pub fn previous_series_for(&self, next: &BackupSeriesId) -> Option<Vec<BackupSeriesId>> {
        let Self::Active {
            active_series_id,
            retained_superseded_series_ids,
            ..
        } = self
        else {
            return Some(vec![]);
        };
        let mut ids = retained_superseded_series_ids.clone();
        if ids.contains(next) || ids.contains(active_series_id) {
            return None;
        }
        if active_series_id != next {
            ids.push(active_series_id.clone());
            ids.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        }
        (ids.len() <= 64).then_some(ids)
    }

    pub fn series_id(&self) -> Option<&BackupSeriesId> {
        match self {
            Self::Absent {} => None,
            Self::Active {
                active_series_id, ..
            } => Some(active_series_id),
        }
    }
}

#[cfg(test)]
mod active_series_state_tests {
    use serde_json::{Value, json};

    use super::BackupActiveSeriesState;

    #[test]
    fn series_switch_recovery_never_erases_on_stale_or_generic_limits() {
        use arkret_wire::ReasonCode;

        use super::BackupSwitchRecovery as Action;
        assert_eq!(
            Action::from_reason(&ReasonCode::from_wire("superseded_series_limit_exceeded")),
            Some(Action::EraseThenReread)
        );
        assert_eq!(
            Action::from_reason(&ReasonCode::from_wire("backup_revision_stale")),
            Some(Action::Reread)
        );
        for code in ["limit_exceeded", "schema_violation", "unknown"] {
            assert_eq!(Action::from_reason(&ReasonCode::from_wire(code)), None);
        }
    }

    fn state() -> Value {
        json!({
            "account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:station.example"
            },
            "control_realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
            "authority_commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
            "secret_storage": {"state": "absent"}
        })
    }

    #[test]
    fn active_series_state_has_the_closed_confirmed_basis_shape() {
        let value = state();
        let parsed: BackupActiveSeriesState = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), value);

        for member in [
            "account_id",
            "control_realm_id",
            "authority_commit_id",
            "secret_storage",
        ] {
            let mut missing = state();
            missing.as_object_mut().unwrap().remove(member);
            assert!(
                serde_json::from_value::<BackupActiveSeriesState>(missing).is_err(),
                "{member}"
            );
        }

        let mut old_alias = state();
        old_alias
            .as_object_mut()
            .unwrap()
            .remove("authority_commit_id");
        old_alias["source_commit_ref"] = json!({"stream_commit_id": value["authority_commit_id"]});
        assert!(serde_json::from_value::<BackupActiveSeriesState>(old_alias).is_err());

        let mut unknown = state();
        unknown["unregistered"] = json!(true);
        assert!(serde_json::from_value::<BackupActiveSeriesState>(unknown).is_err());

        let mut wrong_id = state();
        wrong_id["authority_commit_id"] =
            json!("ak:event:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4");
        assert!(serde_json::from_value::<BackupActiveSeriesState>(wrong_id).is_err());
    }

    #[test]
    fn secret_storage_is_the_only_backup_class() {
        let absent = json!({"state": "absent"});
        let active = json!({
            "state": "active","current_commit_id":arkret_wire::StreamCommitId::from_digest([41;32]),
            "active_series_id": "ak:backup_series:01964137-1000-7000-8000-000000000000",
            "series_pointer_revision": "1",
            "series_tail_mutation_revision": "0",
            "retained_superseded_series_ids": [],
            "superseded_retention_revision": "0"
        });
        for pointer in [&absent, &active] {
            let mut accepted = state();
            accepted["secret_storage"] = pointer.clone();
            let parsed: BackupActiveSeriesState = serde_json::from_value(accepted.clone()).unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), accepted);

            for class in ["mls_history", "org_example_private", "x-private"] {
                let mut extra_class = accepted.clone();
                extra_class[class] = pointer.clone();
                assert!(
                    serde_json::from_value::<BackupActiveSeriesState>(extra_class).is_err(),
                    "{class}"
                );
            }

            let mut renamed = accepted.clone();
            let moved = renamed
                .as_object_mut()
                .unwrap()
                .remove("secret_storage")
                .unwrap();
            renamed["mls_history"] = moved;
            assert!(serde_json::from_value::<BackupActiveSeriesState>(renamed).is_err());
        }

        let mut null_pointer = state();
        null_pointer["secret_storage"] = json!(null);
        assert!(serde_json::from_value::<BackupActiveSeriesState>(null_pointer).is_err());
    }

    #[test]
    fn pointer_branches_are_closed() {
        let parse =
            |pointer: Value| serde_json::from_value::<super::BackupActiveSeriesPointer>(pointer);
        let series = "ak:backup_series:01964137-1000-7000-8000-000000000000";
        assert!(parse(json!({"state": "absent"})).is_ok());
        assert!(
            parse(json!({
                "state": "active","current_commit_id":arkret_wire::StreamCommitId::from_digest([41;32]),
                "active_series_id": series,
                "series_pointer_revision": "1",
                "series_tail_mutation_revision": "0",
                "retained_superseded_series_ids": [],
                "superseded_retention_revision": "0"
            }))
            .is_ok()
        );
        for rejected in [
            json!({}),
            json!({"state": "unknown"}),
            json!({"state": "absent", "active_series_id": series}),
            json!({"state": "active","current_commit_id":arkret_wire::StreamCommitId::from_digest([41;32]), "active_series_id": series}),
            json!({"state": "active","current_commit_id":arkret_wire::StreamCommitId::from_digest([41;32]), "series_pointer_revision": "1", "series_tail_mutation_revision": "0"}),
            json!({"state": "active","current_commit_id":arkret_wire::StreamCommitId::from_digest([41;32]), "active_series_id": series, "series_pointer_revision": "0", "series_tail_mutation_revision": "0"}),
            json!({"state": "active","current_commit_id":arkret_wire::StreamCommitId::from_digest([41;32]), "active_series_id": series, "series_pointer_revision": 1, "series_tail_mutation_revision": 0}),
            json!({
                "state": "active","current_commit_id":arkret_wire::StreamCommitId::from_digest([41;32]), "active_series_id": series, "series_pointer_revision": "1",
                "series_tail_mutation_revision": "0",
                "backup_kind": "secret_storage"
            }),
        ] {
            assert!(parse(rejected.clone()).is_err(), "{rejected}");
        }
    }
}

// A present optional member must carry a value: `null` is schema-invalid.

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysBackupsIssueUnlockChallengeRequestBody {
    pub request_id: RequestId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub content_history: Option<crate::ContentHistoryBackupAccess>,
}

impl KeysBackupsIssueUnlockChallengeRequestBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if let Some(history) = &self.content_history {
            history.validate()?;
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysBackupsUnlockChallenge {
    pub challenge_token: Base64UrlString,
    pub challenge: Base64UrlString,
    pub operation: String,
    pub account_id: AccountId,
    pub backup_id: BackupId,
    pub audience: NonEmptyString,
    pub service_id: DidCoreId,
    pub request_id: RequestId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub requesting_device_id: DeviceId,
    pub series_id: BackupSeriesId,
    pub ciphertext_digest: Hash,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub content_history: Option<crate::ContentHistoryBackupAccess>,
}

impl KeysBackupsUnlockChallenge {
    pub fn validate_at(&self, now: Timestamp) -> arkret_wire::Result<()> {
        self.validate_for_request(&self.request_body(), &self.backup_id)?;
        if !arkret_wire::ProtocolTimeToleranceScenario::ServerChallenge.accepts_window(
            self.issued_at,
            self.expires_at,
            now,
        ) {
            return Err(arkret_wire::WireError::Protocol(
                "backup unlock challenge is outside its server-issued window".into(),
            ));
        }
        Ok(())
    }

    /// Sign the complete received challenge projection, including immutable
    /// object/context bindings. No caller nonce or provisional signature enters
    /// the canonical proof bytes.
    pub fn sign_unlock_proof_at(
        &self,
        backup_kind: BackupKind,
        verification_method: DidUrl,
        now: Timestamp,
        sign: impl FnOnce(&[u8]) -> arkret_wire::Result<Vec<u8>>,
    ) -> arkret_wire::Result<AccountKeyBackupUnlockProof> {
        self.validate_at(now)?;
        let mut value = serde_json::to_value(self)?;
        let object = value.as_object_mut().ok_or_else(|| {
            arkret_wire::WireError::Protocol("challenge must be an object".into())
        })?;
        object.remove("operation");
        object.remove("request_id");
        object.insert(
            "schema".into(),
            serde_json::json!(AccountKeyBackupUnlockProof::SCHEMA),
        );
        object.insert("kind".into(), serde_json::json!("current_device"));
        object.insert("backup_kind".into(), serde_json::json!(backup_kind));
        object.insert("signature_proof".into(), serde_json::json!({"verification_method":verification_method,"signature_algorithm":"Ed25519"}));
        let signature = sign(&arkret_canonical::canonical::signature_transcript(arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_KEY_BACKUP_UNLOCK_PROOF_SIGNATURE_V1, &value)?)?;
        if signature.len() != 64 {
            return Err(arkret_wire::WireError::Protocol(
                "backup unlock requires an actual Ed25519 signature".into(),
            ));
        }
        value["signature_proof"]["signature"] =
            serde_json::json!(arkret_canonical::base64url_encode(signature));
        serde_json::from_value(value).map_err(Into::into)
    }

    /// Recover the complete closed issuance request for durable idempotency.
    /// Fresh challenge bytes and issuance timestamps are server outputs.
    pub fn request_body(&self) -> KeysBackupsIssueUnlockChallengeRequestBody {
        KeysBackupsIssueUnlockChallengeRequestBody {
            request_id: self.request_id.clone(),
            content_history: self.content_history.clone(),
        }
    }

    pub fn validate_for_request(
        &self,
        request: &KeysBackupsIssueUnlockChallengeRequestBody,
        backup_id: &BackupId,
    ) -> arkret_wire::Result<()> {
        request.validate()?;
        if self.request_id != request.request_id
            || &self.backup_id != backup_id
            || self.content_history != request.content_history
            || self.operation != arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_UNLOCK_V1
            || self.service_id != self.account_id.station_id
            || !is_canonical_backup_challenge(&self.challenge)
            || !(22..=128).contains(&self.challenge_token.as_str().len())
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > jiff::SignedDuration::from_secs(300)
        {
            return Err(arkret_wire::WireError::Protocol(
                "unlock challenge differs from exact request or freshness binding".into(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyBackupUnlockAuthority {
    CurrentDevice {
        challenge_token: Base64UrlString,
    },
    RecoverySession {
        recovery_session_id: RecoverySessionId,
    },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBackupUnlockSignatureProof {
    pub verification_method: DidUrl,
    pub signature_algorithm: KeyBackupSignatureAlgorithm,
    #[serde(with = "arkret_canonical::serde_helpers::signature_64")]
    pub signature: Base64UrlString,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize)]
pub struct AccountKeyBackupUnlockProof {
    pub schema: String,
    #[serde(flatten)]
    pub authority: KeyBackupUnlockAuthority,
    pub account_id: AccountId,
    pub requesting_device_id: DeviceId,
    pub backup_id: BackupId,
    pub backup_kind: BackupKind,
    pub series_id: BackupSeriesId,
    pub ciphertext_digest: Hash,
    pub challenge: Base64UrlString,
    pub audience: NonEmptyString,
    pub service_id: DidCoreId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub content_history: Option<crate::ContentHistoryBackupAccess>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub signature_proof: KeyBackupUnlockSignatureProof,
}

#[derive(Deserialize)]
struct KeyBackupUnlockProofFields {
    schema: String,
    #[serde(flatten)]
    authority: KeyBackupUnlockAuthority,
    account_id: AccountId,
    requesting_device_id: DeviceId,
    backup_id: BackupId,
    backup_kind: BackupKind,
    series_id: BackupSeriesId,
    ciphertext_digest: Hash,
    challenge: Base64UrlString,
    service_id: DidCoreId,
    audience: NonEmptyString,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    expires_at: Timestamp,
    signature_proof: KeyBackupUnlockSignatureProof,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    content_history: Option<crate::ContentHistoryBackupAccess>,
}

impl<'de> Deserialize<'de> for AccountKeyBackupUnlockProof {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let value = serde_json::Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| D::Error::custom("unlock proof must be an object"))?;
        const FIELDS: &[&str] = &[
            "content_history",
            "schema",
            "kind",
            "challenge_token",
            "recovery_session_id",
            "account_id",
            "requesting_device_id",
            "backup_id",
            "backup_kind",
            "series_id",
            "ciphertext_digest",
            "challenge",
            "service_id",
            "audience",
            "issued_at",
            "expires_at",
            "signature_proof",
        ];
        if let Some(key) = object.keys().find(|key| !FIELDS.contains(&key.as_str())) {
            return Err(D::Error::custom(format!(
                "unknown unlock proof field {key}"
            )));
        }
        match object.get("kind").and_then(serde_json::Value::as_str) {
            Some("current_device")
                if object.contains_key("challenge_token")
                    && !object.contains_key("recovery_session_id") => {}
            Some("recovery_session")
                if object.contains_key("recovery_session_id")
                    && !object.contains_key("challenge_token") => {}
            _ => {
                return Err(D::Error::custom(
                    "unlock proof authority branch is incomplete or mixed",
                ));
            }
        }
        let fields: KeyBackupUnlockProofFields =
            serde_json::from_value(value).map_err(D::Error::custom)?;
        let proof = Self {
            schema: fields.schema,
            authority: fields.authority,
            account_id: fields.account_id,
            requesting_device_id: fields.requesting_device_id,
            backup_id: fields.backup_id,
            backup_kind: fields.backup_kind,
            series_id: fields.series_id,
            ciphertext_digest: fields.ciphertext_digest,
            challenge: fields.challenge,
            service_id: fields.service_id,
            audience: fields.audience,
            issued_at: fields.issued_at,
            expires_at: fields.expires_at,
            signature_proof: fields.signature_proof,
            content_history: fields.content_history,
        };
        proof.validate().map_err(D::Error::custom)?;
        Ok(proof)
    }
}

impl AccountKeyBackupUnlockProof {
    pub const SCHEMA: &'static str = arkret_wire::SchemaId::KEY_BACKUP_UNLOCK_PROOF_V1;

    pub fn validate(&self) -> arkret_wire::Result<()> {
        if matches!(
            self.authority,
            KeyBackupUnlockAuthority::RecoverySession { .. }
        ) && self.content_history.is_some()
        {
            return Err(arkret_wire::WireError::Protocol(
                "unlock history requires exact current-device authority".to_owned(),
            ));
        }
        if let Some(history) = &self.content_history {
            history.validate()?;
        }
        if self.schema != Self::SCHEMA
            || !is_canonical_backup_challenge(&self.challenge)
            || self.expires_at <= self.issued_at
            || self.service_id != self.account_id.station_id
        {
            return Err(arkret_wire::WireError::Protocol(
                "invalid exact backup unlock binding".to_owned(),
            ));
        }
        if let KeyBackupUnlockAuthority::CurrentDevice { challenge_token } = &self.authority
            && (!(22..=128).contains(&challenge_token.as_str().len())
                || self.expires_at - self.issued_at > jiff::SignedDuration::from_secs(300))
        {
            return Err(arkret_wire::WireError::Protocol(
                "invalid current-device unlock freshness".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn validate_for_challenge(
        &self,
        challenge: &KeysBackupsUnlockChallenge,
    ) -> arkret_wire::Result<()> {
        self.validate()?;
        challenge.validate_for_request(&challenge.request_body(), &challenge.backup_id)?;
        if !matches!(&self.authority, KeyBackupUnlockAuthority::CurrentDevice { challenge_token } if challenge_token == &challenge.challenge_token)
        {
            return Err(arkret_wire::WireError::Protocol(
                "unlock proof uses another challenge authority".into(),
            ));
        }
        let proof = serde_json::to_value(self)?;
        let source = serde_json::to_value(challenge)?;
        for (name, value) in source
            .as_object()
            .ok_or_else(|| arkret_wire::WireError::Protocol("challenge must be an object".into()))?
        {
            if name != "operation" && name != "request_id" && proof.get(name) != Some(value) {
                return Err(arkret_wire::WireError::Protocol(format!(
                    "unlock proof changed issued challenge member {name}"
                )));
            }
        }
        Ok(())
    }

    pub fn signing_payload_bytes(&self) -> arkret_wire::Result<Vec<u8>> {
        self.validate()?;
        let mut unsigned = serde_json::to_value(self)?;
        unsigned
            .get_mut("signature_proof")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(|| {
                arkret_wire::WireError::Protocol("missing unlock signature_proof".to_owned())
            })?
            .remove("signature");
        arkret_canonical::canonical::signature_transcript(arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_KEY_BACKUP_UNLOCK_PROOF_SIGNATURE_V1, &unsigned).map_err(Into::into)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyBackupPutStatus {
    Accepted,
    Duplicate,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysBackupsReplaceResponseBody {
    pub status: KeyBackupPutStatus,
    pub backup_id: BackupId,
    pub ciphertext_digest: Hash,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysBackupsIssueDeleteChallengeRequestBody {
    pub request_id: RequestId,
}

impl KeysBackupsIssueDeleteChallengeRequestBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysBackupsDeleteChallenge {
    pub challenge_token: Base64UrlString,
    pub challenge: Base64UrlString,
    pub operation: String,
    pub account_id: AccountId,
    pub backup_id: BackupId,
    pub tail_backup_id: BackupId,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub policy_authority_commit_ref: Option<StreamCommitId>,
    pub root_authority_commit_ref: StreamCommitId,
    pub active_series_id: BackupSeriesId,
    #[serde(with = "arkret_canonical::serde_helpers::positive_uint64_decimal")]
    pub series_pointer_revision: u64,
    #[serde(with = "arkret_canonical::serde_helpers::nonnegative_int64_decimal")]
    pub series_tail_mutation_revision: u64,
    pub audience: NonEmptyString,
    pub service_id: DidCoreId,
    pub request_id: RequestId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

impl KeysBackupsDeleteChallenge {
    pub fn validate_for_request(
        &self,
        request: &KeysBackupsIssueDeleteChallengeRequestBody,
        backup_id: &BackupId,
    ) -> arkret_wire::Result<()> {
        request.validate()?;
        self.validate()?;
        if self.request_id != request.request_id || self.backup_id != *backup_id {
            return Err(arkret_wire::WireError::Protocol(
                "delete challenge differs from its exact issuance request/backup".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_at(&self, now: Timestamp) -> arkret_wire::Result<()> {
        self.validate()?;
        if !arkret_wire::ProtocolTimeToleranceScenario::ServerChallenge.accepts_window(
            self.issued_at,
            self.expires_at,
            now,
        ) {
            return Err(arkret_wire::WireError::Protocol(
                "backup delete challenge is outside its server-issued window".into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> arkret_wire::Result<()> {
        if self.operation != arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_ERASE_V1
            || self.service_id != self.account_id.station_id
            || self.tail_backup_id != self.backup_id
            || self.series_pointer_revision == 0
            || self.series_tail_mutation_revision > i64::MAX as u64
            || !is_canonical_backup_challenge(&self.challenge)
            || !(22..=128).contains(&self.challenge_token.as_str().len())
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > jiff::SignedDuration::from_secs(300)
        {
            return Err(arkret_wire::WireError::Protocol(
                "invalid exact backup delete challenge binding".into(),
            ));
        }
        Ok(())
    }

    /// Branch-bound delete-intent transcript for `recovery_unlock`.
    pub fn delete_intent_transcript_for_recovery_unlock(
        &self,
        reason: Option<&str>,
    ) -> serde_json::Value {
        let mut transcript = self.delete_intent_transcript(reason);
        let map = transcript
            .as_object_mut()
            .expect("delete intent transcript is an object");
        map.insert(
            "authority_branch".to_owned(),
            serde_json::Value::String("recovery_unlock".to_owned()),
        );
        transcript
    }

    /// Branch-bound delete-intent transcript for `did_root`.
    pub fn delete_intent_transcript_for_did_root(&self, reason: Option<&str>) -> serde_json::Value {
        let mut transcript = self.delete_intent_transcript(reason);
        let map = transcript
            .as_object_mut()
            .expect("delete intent transcript is an object");
        map.insert(
            "authority_branch".to_owned(),
            serde_json::Value::String("did_root".to_owned()),
        );
        transcript
    }

    /// Branch-bound delete-intent transcript for `trusted_recovery_service`.
    pub fn delete_intent_transcript_for_trusted_recovery_service(
        &self,
        reason: Option<&str>,
        recovery_service_id: &DidCoreId,
    ) -> serde_json::Value {
        let mut transcript = self.delete_intent_transcript(reason);
        let map = transcript
            .as_object_mut()
            .expect("delete intent transcript is an object");
        map.insert(
            "authority_branch".to_owned(),
            serde_json::Value::String("trusted_recovery_service".to_owned()),
        );
        map.insert(
            "recovery_service_id".to_owned(),
            serde_json::Value::String(recovery_service_id.to_string()),
        );
        transcript
    }

    /// Branch-bound delete-intent transcript for `device_quorum`.
    pub fn delete_intent_transcript_for_device_quorum(
        &self,
        reason: Option<&str>,
        min_device_count: u32,
    ) -> serde_json::Value {
        let mut transcript = self.delete_intent_transcript(reason);
        let map = transcript
            .as_object_mut()
            .expect("delete intent transcript is an object");
        map.insert(
            "authority_branch".to_owned(),
            serde_json::Value::String("device_quorum".to_owned()),
        );
        map.insert(
            "min_device_count".to_owned(),
            serde_json::Value::from(min_device_count),
        );
        transcript
    }

    /// The single signed transcript for every high-risk backup-delete proof
    /// branch (key-management.md §7.8.1). Binds `authority_branch` and any
    /// branch-specific quorum/service anchor so proofs cannot be replayed
    /// across high-risk branches. A missing reason is an explicit null.
    pub fn delete_intent_transcript_for_proof(
        &self,
        reason: Option<&str>,
        proof: &crate::HighRiskAuthorityProof,
    ) -> serde_json::Value {
        match proof {
            crate::HighRiskAuthorityProof::RecoveryUnlock(_) => {
                self.delete_intent_transcript_for_recovery_unlock(reason)
            }
            crate::HighRiskAuthorityProof::DidRoot(_) => {
                self.delete_intent_transcript_for_did_root(reason)
            }
            crate::HighRiskAuthorityProof::TrustedRecoveryService(body) => self
                .delete_intent_transcript_for_trusted_recovery_service(
                    reason,
                    &body.recovery_service_id,
                ),
            crate::HighRiskAuthorityProof::DeviceQuorum(body) => {
                self.delete_intent_transcript_for_device_quorum(reason, body.min_device_count)
            }
        }
    }

    pub fn delete_intent_digest_for_proof(
        &self,
        reason: Option<&str>,
        proof: &crate::HighRiskAuthorityProof,
    ) -> arkret_wire::Result<Hash> {
        self.validate()?;
        Ok(Hash::new(arkret_canonical::canonical_sha256(
            &self.delete_intent_transcript_for_proof(reason, proof),
        )?)?)
    }

    /// Canonical JCS binding bytes signed by one detached leaf of a 4-branch
    /// `HighRiskAuthorityProof` (`{...transcript, payload_digest, verification_method,
    /// created_at}`).
    pub fn delete_proof_binding_bytes(
        &self,
        transcript: &serde_json::Value,
        verification_method: &DidUrl,
        created_at: Timestamp,
    ) -> arkret_wire::Result<(Hash, Vec<u8>)> {
        self.validate()?;
        let payload_digest = Hash::new(arkret_canonical::canonical_sha256(transcript)?)?;
        let mut binding = transcript.as_object().cloned().ok_or_else(|| {
            arkret_wire::WireError::Protocol("transcript must be an object".into())
        })?;
        binding.insert(
            "payload_digest".to_owned(),
            serde_json::Value::String(payload_digest.as_str().to_owned()),
        );
        binding.insert(
            "verification_method".to_owned(),
            serde_json::Value::String(verification_method.as_str().to_owned()),
        );
        binding.insert(
            "created_at".to_owned(),
            serde_json::Value::String(arkret_canonical::format_timestamp_canonical(created_at)),
        );
        let bytes = arkret_wire::native_signing_bytes(
            arkret_wire::ProofContextId::KEY_BACKUP_DELETE_PROOF_V1,
            &serde_json::Value::Object(binding),
        )?;
        Ok((payload_digest, bytes))
    }

    /// Base backup-delete challenge transcript without branch binding.
    /// Prefer `delete_intent_transcript_for_proof` for high-risk proof signing/verification.
    pub fn delete_intent_transcript(&self, reason: Option<&str>) -> serde_json::Value {
        let mut transcript = serde_json::to_value(self)
            .expect("typed backup-delete challenge always serializes")
            .as_object()
            .expect("backup-delete challenge serializes as an object")
            .clone();
        transcript.insert(
            "context".to_owned(),
            serde_json::Value::String(
                arkret_wire::ProofContextId::KEY_BACKUP_DELETE_PROOF_V1.to_owned(),
            ),
        );
        transcript.insert(
            "reason".to_owned(),
            reason.map_or(serde_json::Value::Null, |value| {
                serde_json::Value::String(value.to_owned())
            }),
        );
        serde_json::Value::Object(transcript)
    }

    pub fn delete_intent_digest(&self, reason: Option<&str>) -> arkret_wire::Result<Hash> {
        self.validate()?;
        Ok(Hash::new(arkret_canonical::canonical_sha256(
            &self.delete_intent_transcript(reason),
        )?)?)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum KeysBackupsEraseRequestBody {
    Package {
        request_id: RequestId,
        backup_id: BackupId,
        challenge_token: Base64UrlString,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        reason: Option<AuditReasonText>,
        proof: crate::HighRiskAuthorityProof,
    },
    SupersededSeries {
        request_id: RequestId,
        superseded_series_id: BackupSeriesId,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        reason: Option<AuditReasonText>,
    },
}

impl KeysBackupsEraseRequestBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if let Self::Package {
            challenge_token,
            proof,
            ..
        } = self
        {
            if !(22..=128).contains(&challenge_token.as_str().len()) {
                return Err(arkret_wire::WireError::Protocol(
                    "backup erase challenge_token must contain 22 to 128 base64url characters"
                        .into(),
                ));
            }
            proof.validate_shape()?;
        }
        Ok(())
    }
}

#[test]
fn erase_selector_is_exclusive() {
    let series = serde_json::json!({
        "request_id":"ak:request:01964137-0000-7000-8000-000000000001",
        "superseded_series_id":"ak:backup_series:0196419b-0000-7000-8000-000000000002"
    });
    serde_json::from_value::<KeysBackupsEraseRequestBody>(series.clone())
        .unwrap()
        .validate()
        .unwrap();
    for key in ["challenge_token", "proof", "backup_id", "reason"] {
        let mut mixed = series.clone();
        mixed[key] = serde_json::Value::Null;
        assert!(serde_json::from_value::<KeysBackupsEraseRequestBody>(mixed).is_err());
    }
}

#[cfg(test)]
mod unlock_proof_wire_tests {
    use serde_json::{Value, json};

    use super::*;

    fn proof() -> Value {
        json!({
            "schema": AccountKeyBackupUnlockProof::SCHEMA,
            "kind": "current_device",
            "challenge_token": "AAAAAAAAAAAAAAAAAAAAAA",
            "account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:station.example"
            },
            "requesting_device_id": "ak:device:0196419b-0000-7000-8000-000000000003",
            "backup_id": "ak:backup:0196419b-0000-7000-8000-000000000001",
            "backup_kind": "secret_storage",
            "series_id": "ak:backup_series:0196419b-0000-7000-8000-000000000002",
            "ciphertext_digest": format!("sha256:{}", "aa".repeat(32)),
            "challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "service_id": "ak:did_core:web:station.example",
            "audience": "https://station.example",
            "issued_at": "2026-09-23T00:00:00.000Z",
            "expires_at": "2026-09-23T00:05:00.000Z",
            "signature_proof": {
                "verification_method": "did:web:alice.example#key-1",
                "signature_algorithm": "Ed25519",
                "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            }
        })
    }

    #[test]
    fn flattened_authority_round_trips_without_losing_signed_fields() {
        let value = proof();
        let parsed: AccountKeyBackupUnlockProof = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), value);

        let mut recovery = proof();
        recovery["kind"] = json!("recovery_session");
        recovery.as_object_mut().unwrap().remove("challenge_token");
        recovery["recovery_session_id"] =
            json!("ak:recovery_session:0198ff00-0000-7000-8000-00000000000c");
        let parsed: AccountKeyBackupUnlockProof = serde_json::from_value(recovery.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), recovery);
    }

    #[test]
    fn closed_authority_rejects_unknown_mixed_and_missing_fields() {
        let mut unknown = proof();
        unknown["unregistered"] = json!(true);
        assert!(serde_json::from_value::<AccountKeyBackupUnlockProof>(unknown).is_err());

        let mut mixed = proof();
        mixed["recovery_session_id"] =
            json!("ak:recovery_session:0198ff00-0000-7000-8000-00000000000c");
        assert!(serde_json::from_value::<AccountKeyBackupUnlockProof>(mixed).is_err());

        let mut missing = proof();
        missing.as_object_mut().unwrap().remove("challenge_token");
        assert!(serde_json::from_value::<AccountKeyBackupUnlockProof>(missing).is_err());

        let mut retired_nonce = proof();
        retired_nonce["nonce"] = json!("AAAAAAAAAAAAAAAAAAAAAA");
        assert!(serde_json::from_value::<AccountKeyBackupUnlockProof>(retired_nonce).is_err());

        for challenge in [
            "A".repeat(42),
            format!("{}B", "A".repeat(42)),
            format!("{}=", "A".repeat(43)),
        ] {
            let mut malformed = proof();
            malformed["challenge"] = json!(challenge);
            assert!(serde_json::from_value::<AccountKeyBackupUnlockProof>(malformed).is_err());
        }
    }
}

include!("generated/key_backup_operations_contracts.rs");

arkret_wire::wire_enum_subset!(
    account_recipient,
    super::KeyBackupRecipientMethod,
    PassphraseKdf | RecoveryPublicKey | SecretStorageKey
);
