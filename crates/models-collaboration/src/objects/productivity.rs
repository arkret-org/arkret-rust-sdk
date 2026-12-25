use std::collections::{BTreeMap, BTreeSet};

use arkret_canonical::Timestamp;
use arkret_canonical::timezone::IanaTimeZone;
use arkret_models_crypto::encrypted_envelope::EncryptedEnvelope;
use arkret_wire::base64url::base64url_encode;
use arkret_wire::{
    AccountDataKey, ActorId, BlobRef, CallId, DeviceId, DidCoreId, EventId,
    HPKE_SUITE_X25519_CHACHA20POLY1305_V1, Hlc, RealmId, Result, ScheduledSendId, SchemaId,
    ScopeRef, StrandId, WireError, canonical,
};
use jiff::civil::{Date, DateTime as CivilDateTime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;

use crate::events_payloads::{
    MessageCreatePayload, notification_inbox_account_data_key_notification_id,
};

pub const FILE_TRANSFER_KEY_MESSAGE_KIND: &str = "ak.file_transfer.key.v1";

pub const MAX_CALENDAR_ATTENDEES: usize = 1_000;
pub const MAX_CALENDAR_RECURRENCE_COUNT: u64 = 10_000;
/// Single namespace holding the Calendar schedule subtree inside Strand
/// `metadata.fields`. Flat schedule keys and `profile` / `profile_refs`
/// activation impostors are rejected by `strand.schema.json`.
pub const CALENDAR_METADATA_FIELDS_NAMESPACE: &str = "calendar";
/// Media type pinned on `RsvpEntry::encrypted_response`, so a receiver can
/// route the ciphertext to exactly one decrypted schema.
pub const RSVP_RESPONSE_CONTENT_TYPE: &str = "application/vnd.arkret.calendar-rsvp-response+json";
pub const MAX_RSVP_COMMENT_CODE_POINTS: usize = 2_000;
/// The wire shape retains an array, but one RSVP names exactly one schedule Event.
pub const MAX_RSVP_SCHEDULE_BASIS_REFS: usize = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PersonalProductivityValue {
    Reminder(ReminderValue),
    ScheduledSend(Box<ScheduledSendValue>),
    Snooze(SnoozeValue),
    SavedItem(SavedItemValue),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReminderValue {
    pub target_ref: String,
    pub due_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(deserialize_with = "search::deserialize_canonical_hlc")]
    pub updated_hlc: String,
}

impl ReminderValue {
    pub fn validate(&self) -> Result<()> {
        canonical::validate_timestamp_canonical(&self.due_at)?;
        Hlc::new(self.updated_hlc.clone())
            .map_err(|_| WireError::Protocol("invalid reminder HLC".into()))?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledSendDispatchState {
    Pending,
    Dispatching,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct ScheduledSendValue {
    pub scheduled_send_id: ScheduledSendId,
    pub send_at: String,
    pub message_payload: MessageCreatePayload,
    pub executor_device_id: DeviceId,
    pub dispatch_state: ScheduledSendDispatchState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub candidate_event_id: Option<EventId>,
    pub updated_hlc: String,
}

impl ScheduledSendValue {
    pub fn validate(&self) -> Result<()> {
        canonical::validate_timestamp_canonical(&self.send_at)?;
        Hlc::new(self.updated_hlc.clone())
            .map_err(|_| WireError::Protocol("invalid scheduled send clock".into()))?;
        self.message_payload.to_value()?;
        match (self.dispatch_state, &self.candidate_event_id) {
            (ScheduledSendDispatchState::Pending, None)
            | (ScheduledSendDispatchState::Dispatching, Some(_)) => Ok(()),
            _ => Err(WireError::Protocol(
                "scheduled send state and candidate event disagree".into(),
            )),
        }
    }

    /// Build the proposed private CAS value. Delivery still requires a confirmed
    /// revision, the frozen signed original and current device authorization.
    pub fn dispatch_proposal(
        &self,
        executor: &DeviceId,
        candidate: EventId,
        updated_hlc: Hlc,
    ) -> Result<Self> {
        self.validate()?;
        if &self.executor_device_id != executor
            || self.dispatch_state != ScheduledSendDispatchState::Pending
        {
            return Err(WireError::Protocol(
                "only the pending plan executor may freeze a candidate".into(),
            ));
        }
        Ok(Self {
            dispatch_state: ScheduledSendDispatchState::Dispatching,
            candidate_event_id: Some(candidate),
            updated_hlc: updated_hlc.as_str().to_owned(),
            ..self.clone()
        })
    }

    /// Compare a confirmed private plan with a locally persisted dispatch.
    pub fn matches_dispatch(
        &self,
        plan: &ScheduledSendId,
        executor: &DeviceId,
        candidate: &EventId,
    ) -> bool {
        self.dispatch_state == ScheduledSendDispatchState::Dispatching
            && &self.scheduled_send_id == plan
            && &self.executor_device_id == executor
            && self.candidate_event_id.as_ref() == Some(candidate)
    }
}

impl Serialize for ScheduledSendValue {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for ScheduledSendValue {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

#[cfg(test)]
mod scheduled_send_tests;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnoozeValue {
    pub target_ref: String,
    pub snooze_expires_at: String,
    #[serde(deserialize_with = "search::deserialize_canonical_hlc")]
    pub updated_hlc: String,
}

impl SnoozeValue {
    pub fn validate(&self) -> Result<()> {
        canonical::validate_timestamp_canonical(&self.snooze_expires_at)?;
        Hlc::new(self.updated_hlc.clone())
            .map_err(|_| WireError::Protocol("invalid snooze HLC".into()))?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedItemValue {
    pub collection_title: String,
    pub target_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(deserialize_with = "search::deserialize_canonical_hlc")]
    pub updated_hlc: String,
}

impl SavedItemValue {
    pub fn validate(&self) -> Result<()> {
        Hlc::new(self.updated_hlc.clone())
            .map_err(|_| WireError::Protocol("invalid saved item HLC".into()))?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftKind {
    Message,
    StrandField,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DraftSyncValue {
    Message {
        target_ref: String,
        draft_slot: String,
        content: BTreeMap<String, Value>,
        #[serde(deserialize_with = "search::deserialize_canonical_hlc")]
        updated_hlc: String,
        origin_device_id: DeviceId,
        retention_expires_at: String,
    },
    StrandField {
        target_ref: String,
        draft_slot: String,
        content: BTreeMap<String, Value>,
        #[serde(deserialize_with = "search::deserialize_canonical_hlc")]
        updated_hlc: String,
        origin_device_id: DeviceId,
        retention_expires_at: String,
    },
}

impl DraftSyncValue {
    pub fn validate(&self) -> Result<()> {
        let (updated_hlc, retention_expires_at) = match self {
            Self::Message {
                updated_hlc,
                retention_expires_at,
                ..
            }
            | Self::StrandField {
                updated_hlc,
                retention_expires_at,
                ..
            } => (updated_hlc, retention_expires_at),
        };
        Hlc::new(updated_hlc.clone())
            .map_err(|_| WireError::Protocol("invalid draft sync HLC".into()))?;
        canonical::validate_timestamp_canonical(retention_expires_at)?;
        Ok(())
    }

    pub fn kind(&self) -> DraftKind {
        match self {
            Self::Message { .. } => DraftKind::Message,
            Self::StrandField { .. } => DraftKind::StrandField,
        }
    }

    pub fn content(&self) -> &BTreeMap<String, Value> {
        match self {
            Self::Message { content, .. } | Self::StrandField { content, .. } => content,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecurrenceFrequency {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecurrenceWeekday {
    Mo,
    Tu,
    We,
    Th,
    Fr,
    Sa,
    Su,
}

#[cfg(test)]
mod rsvp_entry_tests {
    use super::*;

    const EVENT: &str = "ak:event:AWnAqJ5-2jBzaey4VIckTGtKAtXIQYxWPNXLYnqGCMmg";

    #[test]
    fn schedule_basis_is_exactly_one_typed_event_id() {
        let response = Some(RsvpResponse {
            status: RsvpStatus::Accepted,
            comment: None,
        });
        let entry = RsvpEntry {
            schedule_basis_refs: vec![EventId::new(EVENT).unwrap()],
            response,
            encrypted_response: None,
        };
        entry.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&entry).unwrap()["schedule_basis_event_ids"],
            json!([EVENT])
        );
        let mut empty = entry.clone();
        empty.schedule_basis_refs.clear();
        assert!(empty.validate().is_err());
        let mut multiple = entry;
        multiple
            .schedule_basis_refs
            .push(EventId::new(EVENT).unwrap());
        assert!(multiple.validate().is_err());
    }
}

pub use arkret_wire::PinScope;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinAddPayload {
    pub pin_scope: PinScope,
    pub target_ref: String,
    pub rank: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub note: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub encrypted_note: Option<EncryptedEnvelope>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinRemovePayload {
    pub pin_scope: PinScope,
    pub target_ref: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub expected_rank: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinReorderPayload {
    pub pin_scope: PinScope,
    pub target_ref: String,
    pub rank: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub expected_rank: Option<String>,
}

include!("generated/productivity_contracts.rs");

/// Private UI preferences retain namespaced extension objects across edits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientUiState {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub sidebar_collapsed: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_recent_realms",
        serialize_with = "serialize_recent_realms"
    )]
    pub recent_realm_ids: Option<Vec<RealmId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub language: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub theme: Option<ClientUiTheme>,
    #[serde(
        flatten,
        deserialize_with = "deserialize_ui_extensions",
        serialize_with = "serialize_ui_extensions"
    )]
    pub extensions: BTreeMap<String, serde_json::Map<String, Value>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientUiTheme {
    Light,
    Dark,
    System,
}

fn validate_recent_realms(ids: &[RealmId]) -> std::result::Result<(), &'static str> {
    if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        Err("recent Realm IDs must be distinct")
    } else {
        Ok(())
    }
}
fn serialize_recent_realms<S: serde::Serializer>(
    ids: &Option<Vec<RealmId>>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if let Some(ids) = ids {
        validate_recent_realms(ids).map_err(serde::ser::Error::custom)?;
    }
    ids.serialize(serializer)
}
fn deserialize_recent_realms<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Option<Vec<RealmId>>, D::Error> {
    let ids = Vec::<RealmId>::deserialize(de)?;
    validate_recent_realms(&ids).map_err(serde::de::Error::custom)?;
    Ok(Some(ids))
}
type UiExtensions = BTreeMap<String, serde_json::Map<String, Value>>;
fn validate_ui_extensions(extensions: &UiExtensions) -> std::result::Result<(), &'static str> {
    if extensions.keys().all(|key| {
        let Some((namespace, member)) = key.rsplit_once('.') else {
            return false;
        };
        namespace.contains('.')
            && namespace.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            })
            && member
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
            && member
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
    }) {
        Ok(())
    } else {
        Err("client UI extensions require a namespaced object key")
    }
}
fn serialize_ui_extensions<S: serde::Serializer>(
    entries: &UiExtensions,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    validate_ui_extensions(entries).map_err(serde::ser::Error::custom)?;
    entries.serialize(serializer)
}
fn deserialize_ui_extensions<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<UiExtensions, D::Error> {
    let entries = UiExtensions::deserialize(de)?;
    validate_ui_extensions(&entries).map_err(serde::de::Error::custom)?;
    Ok(entries)
}

#[cfg(test)]
mod search_manifest_tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn encrypted_shards_keep_upload_addresses_under_each_native_scope() {
        let namespace = [71u8; 32];
        for scope in [
            json!({"kind":"realm","realm_id":"ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"}),
            json!({"kind":"realm","realm_id":"ak:realm:AUD2WOhX-Xh47vBHtRJPMRfXRQXGiOWQqOrJGJnE8CaI"}),
        ] {
            let wire = json!({
                "scope_ref":scope,"index_generation":3,"updated_hlc":"000001900000-0000-00000001",
                "shards":[
                    {"shard_key":"aabbccddeeff0011","format_name":"local.v1","key_base64url":"A".repeat(43),"nonce_base64url":"B".repeat(32),"blob_ref":BlobRef::from_sha256([0x11; 32])},
                    {"shard_key":"1122334455667788","format_name":"local.v1","key_base64url":"A".repeat(43),"nonce_base64url":"B".repeat(32),"blob_ref":BlobRef::from_blake3([0xaa; 32])}
                ]
            });
            let manifest: EncryptedIndexManifest = serde_json::from_value(wire.clone()).unwrap();
            let suffix =
                derive_account_data_key(&namespace, &json!(["ak.search.index_manifest.v1", scope]))
                    .unwrap();
            let key = format!("ak.search.index_manifest.{suffix}");
            manifest
                .validate_for_account_data_key(&namespace, &key)
                .unwrap();
            assert_eq!(serde_json::to_value(&manifest).unwrap(), wire);
        }
    }

    #[test]
    fn rejects_invalid_hlc_nonce_pcr_and_parent_realm_substitution() {
        let namespace = [71u8; 32];
        let sidecar_realm: RealmId = "ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"
            .parse()
            .unwrap();
        let parent_realm: RealmId = "ak:realm:AUD2WOhX-Xh47vBHtRJPMRfXRQXGiOWQqOrJGJnE8CaI"
            .parse()
            .unwrap();
        let scope = json!({"kind": "realm", "realm_id": parent_realm});
        let wire = json!({
            "scope_ref": scope,
            "index_generation": 1,
            "updated_hlc": "000001900000-0000-00000001",
            "shards": [
                {
                    "shard_key": "aabbccddeeff0011",
                    "format_name": "local.v1",
                    "key_base64url": "A".repeat(43),
                    "nonce_base64url": "B".repeat(32),
                    "blob_ref": BlobRef::from_sha256([0x11; 32])
                }
            ]
        });
        let manifest: EncryptedIndexManifest = serde_json::from_value(wire.clone()).unwrap();
        let parent_key = search_index_manifest_account_data_key(
            &namespace,
            &ScopeRef::realm(parent_realm.clone()),
        )
        .unwrap();
        let sidecar_key = search_index_manifest_account_data_key(
            &namespace,
            &ScopeRef::realm(sidecar_realm.clone()),
        )
        .unwrap();
        assert!(
            manifest
                .validate_for_account_data_key(&namespace, &sidecar_key)
                .is_err(),
            "parent Realm manifest cannot verify under Sidecar Account Data key"
        );
        assert!(
            manifest
                .validate_for_known_chat_scope(&namespace, &parent_key, &sidecar_realm, false)
                .is_err(),
            "Sidecar stream must reject manifest naming parent project Realm"
        );
        assert!(
            manifest
                .validate_for_known_chat_scope(&namespace, &parent_key, &parent_realm, true)
                .is_err(),
            "PCR scope must be rejected"
        );

        let mut bad_hlc = wire.clone();
        bad_hlc["updated_hlc"] = json!("fixture-1");
        assert!(serde_json::from_value::<EncryptedIndexManifest>(bad_hlc).is_err());

        let mut bad_nonce = wire;
        bad_nonce["shards"][0]["nonce_base64url"] = json!("B".repeat(31) + "=");
        let bad_nonce_manifest: std::result::Result<EncryptedIndexManifest, _> =
            serde_json::from_value(bad_nonce);
        if let Ok(parsed) = bad_nonce_manifest {
            assert!(parsed.validate().is_err());
        }

        let policy: SearchPolicy = serde_json::from_value(json!({
            "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
            "allowed_service_ids": [],
            "data_classes": ["search_snippet"]
        }))
        .unwrap();
        policy.validate().unwrap();
        assert_eq!(policy.data_classes, vec![SearchDataClass::SearchSnippet]);
        assert!(
            serde_json::from_value::<SearchDataClass>(json!("message_content")).is_err(),
            "unregistered search_policy data_class must be rejected"
        );
    }
}

mod pins;
pub use pins::*;
mod search;
pub use search::*;
mod file_transfer;
pub use file_transfer::*;
mod remarks;
pub use remarks::*;
mod account_data;
pub use account_data::*;
mod validation;
pub use validation::*;

mod calendar;
pub use calendar::*;
