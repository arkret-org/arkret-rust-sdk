//! Account-aggregate subscription frames.
//!
//! The account cursor orders delivery of aggregate frames only. Durable Realm
//! and Sidecar data remains in independent governance-authority commit
//! streams; each timeline item retains its own `StreamRef` coordinate.

use std::collections::{BTreeMap, BTreeSet};

use arkret_canonical::Timestamp;
use arkret_models_identity::account::AccountDataEntry;
use arkret_models_kernel::device_messages::DeviceMessagesGetResponseBody;
use arkret_wire::cursor::validate_stream_cursor;
use arkret_wire::{
    AccountId, ActorId, CommittedEventView, Cursor, Event, EventId, RealmId, Result, SchemaId,
    StreamRef, WireError, canonical,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::objects::read_receipts::{NotificationIdentity, OrdinaryProjectionContent};
use crate::sync_frames::account_sync::{
    AccountSubscribeRealmSummary, AccountSubscribeUnreadCounts, RealmStreamWindow,
    StateAtWindowStart,
};
use crate::sync_frames::current_states::{AccountCurrentCoverage, AccountStateView};
use crate::sync_frames::demand_sync::{
    AccountBaselineSegment, RealmDetailUnavailable, RealmInvalidation, RealmListChanges,
    RealmListPage,
};

pub const ACCOUNT_SUBSCRIBE_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
pub const ACCOUNT_SUBSCRIBE_MAX_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const ACCOUNT_SUBSCRIBE_MAX_ROUND_BYTES: usize = 16 * 1024 * 1024;
pub const ACCOUNT_SUBSCRIBE_MAX_ROUND_FRAMES: usize = 16;
pub const DEFAULT_ACCOUNT_SUBSCRIBE_RECONNECT_AFTER_MS: u64 = 5_000;
pub const MAX_ACCOUNT_SUBSCRIBE_RECONNECT_AFTER_MS: u64 = 60_000;

fn protocol_error(message: impl Into<String>) -> WireError {
    WireError::Protocol(message.into())
}

fn bounded_unique<T: Ord>(values: &[T], maximum: usize, field: &str) -> Result<()> {
    if values.len() > maximum || values.iter().collect::<BTreeSet<_>>().len() != values.len() {
        return Err(protocol_error(format!(
            "{field} exceeds its bound or contains duplicates"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountSubscribeParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "catchup_requested")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub catchup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub filter: Option<AccountFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub realm_list_parameters: Option<RealmListParameters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "filter_replaced")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub replace_filter: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub include_authority_signatures: Option<bool>,
}

impl AccountSubscribeParameters {
    pub fn validate(&self) -> Result<()> {
        if let Some(after) = &self.after {
            validate_stream_cursor(after, "account stream cursor")?;
        }
        if self.replace_filter == Some(true) && (self.after.is_none() || self.filter.is_none()) {
            return Err(protocol_error(
                "replace_filter requires after and an explicit filter",
            ));
        }
        if let Some(filter) = &self.filter {
            filter.validate()?;
        }
        if let Some(realm_list) = &self.realm_list_parameters {
            realm_list.validate()?;
        }
        Ok(())
    }
}

// A member that is present must carry a value of its type: `null` is not an
// absent member, and the schema admits no `null` for any filter member.

impl AccountFilter {
    pub fn validate(&self) -> Result<()> {
        bounded_unique(
            self.realm_ids.as_deref().unwrap_or_default(),
            16,
            "filter.realm_ids",
        )?;
        if let Some(stream_refs) = &self.stream_refs {
            bounded_unique(stream_refs, 64, "filter.stream_refs")?;
        }
        if self.max_window_event_count.is_some_and(|limit| limit > 100) {
            return Err(protocol_error(
                "filter.max_window_event_count must be <= 100",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmListParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub after: Option<Cursor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub limit: Option<u32>,
}

impl RealmListParameters {
    pub fn validate(&self) -> Result<()> {
        if let Some(after) = &self.after {
            validate_stream_cursor(after.as_str(), "account stream cursor")?;
        }
        if self.limit.is_some_and(|limit| !(1..=100).contains(&limit)) {
            return Err(protocol_error("Realm list limit must be 1..=100"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountSubscribeFrame {
    pub kind: AccountSubscribeFrameKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub realms_page: Option<AccountSubscribeRealms>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub to_device: Option<DeviceMessagesGetResponseBody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub device_lists: Option<AccountSubscribeDeviceListChanges>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub account_data: Option<AccountDataContainer>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub notifications: Option<NotificationContainer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub priority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reconnect_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub realm_list: Option<RealmListPage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub realm_list_changes: Option<RealmListChanges>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub baseline: Option<AccountBaselineSegment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub realm_invalidations: Option<Vec<RealmInvalidation>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub sidecar_windows: Option<Vec<SidecarSyncEntry>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub sidecar_admissions: Option<Vec<SidecarAdmission>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarAdmission {
    pub realm_id: RealmId,
    pub source_realm_id: RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub admission_generation: u64,
    #[serde(rename = "audience_event_id")]
    pub audience_event_ref: EventId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarSyncEntry {
    pub window: RealmStreamWindow,
    pub committed_events: Vec<CommittedEventView>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub audience_state: Option<crate::sidecar::SidecarAudienceState>,
}
impl SidecarSyncEntry {
    pub fn validate(&self) -> Result<()> {
        self.window.validate()?;
        if !matches!(self.window.stream_ref, StreamRef::Realm { .. })
            || self.committed_events.len() > 100
            || self
                .audience_state
                .as_ref()
                .is_some_and(|state| self.window.stream_ref.realm_id() != Some(&state.realm_id))
        {
            return Err(protocol_error("invalid Sidecar window"));
        }
        for event in &self.committed_events {
            event.validate_shape()?;
            if event.commit().stream_ref != self.window.stream_ref {
                return Err(protocol_error("Sidecar Event belongs to another stream"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountSubscribeFrameKind {
    Delta,
    CatchupComplete,
    Checkpoint,
    Heartbeat,
    Dropped,
    ResyncRequired,
    Unauthorized,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum AccountStreamInterrupt {
    Dropped {
        cursor: String,
        reconnect_after_ms: Option<u64>,
    },
    ResyncRequired {
        reconnect_after_ms: Option<u64>,
    },
    Unauthorized,
}

impl AccountSubscribeFrame {
    pub const SCHEMA: &'static str = SchemaId::ACCOUNT_SUBSCRIBE_FRAME_V1;

    pub fn from_ndjson_line(line: &str) -> Result<Option<Self>> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if line.len() > ACCOUNT_SUBSCRIBE_MAX_WIRE_FRAME_BYTES {
            return Err(protocol_error("account frame exceeds its wire byte limit"));
        }
        let frame: Self = canonical::from_canonical_json_str(trimmed)?;
        frame.validate()?;
        Ok(Some(frame))
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(cursor) = &self.cursor {
            validate_stream_cursor(cursor, "account stream cursor")?;
        }
        if canonical::canonical_json_bytes(self)?.len() > ACCOUNT_SUBSCRIBE_MAX_FRAME_BYTES {
            return Err(protocol_error(
                "account frame exceeds its canonical byte limit",
            ));
        }
        if self.reconnect_after_ms == Some(0) {
            return Err(protocol_error("reconnect_after_ms must be positive"));
        }
        if let Some(realms) = &self.realms_page {
            realms.validate()?;
        }
        if let Some(messages) = &self.to_device {
            messages.validate()?;
        }
        if let Some(devices) = &self.device_lists {
            devices.validate()?;
        }
        if let Some(account_data) = &self.account_data {
            account_data.validate()?;
        }
        if let Some(baseline) = &self.baseline {
            baseline.validate()?;
        }

        if self
            .notifications
            .as_ref()
            .is_some_and(|value| value.items.len() > 100)
        {
            return Err(protocol_error("account notifications exceed 100 items"));
        }
        if let Some(windows) = &self.sidecar_windows {
            if windows.is_empty() || windows.len() > 64 {
                return Err(protocol_error("invalid sidecar_windows length"));
            }
            for entry in windows {
                entry.validate()?;
            }
        }
        if let Some(entries) = &self.sidecar_admissions
            && (entries.is_empty()
                || entries.len() > 64
                || entries
                    .iter()
                    .enumerate()
                    .any(|(index, item)| entries[..index].contains(item)))
        {
            return Err(protocol_error("invalid sidecar_admissions"));
        }
        let has_data = self.sidecar_windows.is_some()
            || self.sidecar_admissions.is_some()
            || self.realms_page.is_some()
            || self.to_device.is_some()
            || self.device_lists.is_some()
            || self.account_data.is_some()
            || self.notifications.is_some()
            || self.priority.is_some()
            || self.realm_list.is_some()
            || self.realm_list_changes.is_some()
            || self.baseline.is_some()
            || self.realm_invalidations.is_some();
        let valid = match self.kind {
            AccountSubscribeFrameKind::Delta => {
                self.cursor.is_some() && self.reconnect_after_ms.is_none()
            }
            AccountSubscribeFrameKind::CatchupComplete | AccountSubscribeFrameKind::Checkpoint => {
                self.cursor.is_some() && !has_data && self.reconnect_after_ms.is_none()
            }
            AccountSubscribeFrameKind::Dropped => self.cursor.is_some() && !has_data,
            AccountSubscribeFrameKind::Heartbeat | AccountSubscribeFrameKind::Unauthorized => {
                self.cursor.is_none() && !has_data && self.reconnect_after_ms.is_none()
            }
            AccountSubscribeFrameKind::ResyncRequired => self.cursor.is_none() && !has_data,
        };
        if !valid {
            return Err(protocol_error(
                "invalid fields for account subscribe frame kind",
            ));
        }
        Ok(())
    }

    pub fn requires_resubscribe(&self) -> bool {
        matches!(
            self.kind,
            AccountSubscribeFrameKind::Dropped | AccountSubscribeFrameKind::ResyncRequired
        )
    }

    pub fn reconnect_after_ms(&self) -> Option<u64> {
        self.reconnect_after_ms
    }

    pub fn interrupt(&self) -> Result<Option<AccountStreamInterrupt>> {
        Ok(match self.kind {
            AccountSubscribeFrameKind::Dropped => Some(AccountStreamInterrupt::Dropped {
                cursor: self
                    .cursor
                    .clone()
                    .ok_or_else(|| protocol_error("stream trace dropped_missing_cursor"))?,
                reconnect_after_ms: self.reconnect_after_ms,
            }),
            AccountSubscribeFrameKind::ResyncRequired => {
                Some(AccountStreamInterrupt::ResyncRequired {
                    reconnect_after_ms: self.reconnect_after_ms,
                })
            }
            AccountSubscribeFrameKind::Unauthorized => Some(AccountStreamInterrupt::Unauthorized),
            _ => None,
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AccountSubscribeRealms {
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<String, RealmSyncEntry>,
}

impl AccountSubscribeRealms {
    fn validate(&self) -> Result<()> {
        if self.entries.len() > 16 {
            return Err(protocol_error("account frame exceeds 16 Realm details"));
        }
        for (realm, entry) in &self.entries {
            RealmId::new(realm.clone())?;
            entry.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSyncEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub streams: Option<Vec<RealmStreamWindow>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub streams_limited: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub window_snapshot_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub state_at_window_start: Option<StateAtWindowStart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub current: Option<AccountStateView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub account_data: Option<EventContainer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub summary: Option<AccountSubscribeRealmSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub member_roster: Option<crate::account_subscribe_projections::MemberRoster>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub unread_notifications: Option<AccountSubscribeUnreadCounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub baseline: Option<RealmDetailBaseline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub unavailable: Option<RealmDetailUnavailable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub committed_events: Option<Vec<CommittedEventView>>,
}

impl RealmSyncEntry {
    fn validate(&self) -> Result<()> {
        if let Some(streams) = &self.streams {
            if streams.len() > 64 {
                return Err(protocol_error("Realm detail exceeds 64 stream windows"));
            }
            let mut previous: Option<Vec<u8>> = None;
            let mut seen = BTreeSet::new();
            for stream in streams {
                stream.validate()?;
                let key = canonical::canonical_json_bytes(&stream.stream_ref)?;
                if !seen.insert(key.clone()) {
                    return Err(protocol_error("Realm detail repeats a stream window"));
                }
                if previous.as_ref().is_some_and(|earlier| *earlier >= key) {
                    return Err(protocol_error(
                        "Realm stream windows are not sorted by canonical stream_ref bytes",
                    ));
                }
                previous = Some(key);
            }
        }
        if let Some(cursor) = &self.window_snapshot_cursor {
            validate_stream_cursor(cursor, "account stream cursor")?;
            if self.streams.is_none() {
                return Err(protocol_error(
                    "window_snapshot_cursor requires stream windows",
                ));
            }
        }
        if let Some(state_at_window_start) = &self.state_at_window_start {
            state_at_window_start.validate()?;
        }
        if let Some(current) = &self.current {
            current.validate()?;
        }
        if let Some(roster) = &self.member_roster {
            roster.validate()?;
        }
        if let Some(summary) = &self.summary {
            summary.validate()?;
        }
        if let Some(baseline) = &self.baseline {
            baseline.validate()?;
        }
        if let Some(events) = &self.committed_events {
            if events.len() > 100 {
                return Err(protocol_error("Realm detail exceeds 100 committed Events"));
            }
            for event in events {
                event.validate_shape()?;
            }
        }
        // `unavailable` is exclusive with every projection member: a failure
        // and a partial answer for one Realm cannot both be true.
        if self.unavailable.is_some()
            && (self.streams.is_some()
                || self.streams_limited.is_some()
                || self.window_snapshot_cursor.is_some()
                || self.state_at_window_start.is_some()
                || self.current.is_some()
                || self.account_data.is_some()
                || self.summary.is_some()
                || self.member_roster.is_some()
                || self.unread_notifications.is_some()
                || self.baseline.is_some()
                || self.committed_events.is_some())
        {
            return Err(protocol_error(
                "unavailable Realm detail cannot carry projection data",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod container_contract_tests {
    use serde_json::json;

    use super::{DeviceMessagesGetResponseBody, EventContainer};

    #[test]
    fn event_container_preserves_the_registered_open_boundary() {
        let events: EventContainer =
            serde_json::from_value(json!({"events":[],"x_future_delivery_hint":{"enabled":true}}))
                .unwrap();
        assert!(events.events.is_empty());
        assert_eq!(serde_json::to_value(events).unwrap(), json!({"events":[]}));
        for invalid in [json!({}), json!({"events":false})] {
            assert!(serde_json::from_value::<EventContainer>(invalid).is_err());
        }
    }

    #[test]
    fn recipient_delivery_container_preserves_the_registered_closed_boundary() {
        let complete = json!({"deliveries":[],"has_more":false});
        let messages: DeviceMessagesGetResponseBody =
            serde_json::from_value(complete.clone()).unwrap();
        assert!(messages.deliveries.is_empty());
        assert_eq!(serde_json::to_value(messages).unwrap(), complete);
        for invalid in [
            json!({}),
            json!({"deliveries":false}),
            json!({"deliveries":[],"x_future_queue_hint":1}),
        ] {
            assert!(serde_json::from_value::<DeviceMessagesGetResponseBody>(invalid).is_err());
        }
        for field in ["acknowledgement_token", "lost", "has_more", "next_cursor"] {
            let mut invalid = complete.clone();
            invalid[field] = json!(null);
            assert!(
                serde_json::from_value::<DeviceMessagesGetResponseBody>(invalid).is_err(),
                "{field}"
            );
        }
    }
}

#[cfg(test)]
mod notification_delta_tests;

include!("generated/account_subscribe_contracts.rs");

mod station;
pub use station::*;
