//! Read-cursor, read-receipt, and notification wire shapes.

use std::collections::BTreeMap;
use std::fmt;

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, ActorId, BlobRef, DeviceId, EndpointId, EventId, Hlc, MessageId, NotificationKind,
    NotificationPriority, NotificationProjectionId, NotificationState, OrdinaryNotificationKind,
    ReadCursorScope, RealmId, RelationId, Result, SchemaId, StrandId, WireError, canonical,
};
pub use arkret_wire::{ReadCursorMarker, ReadCursorPosition};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Ordinary notifications bind a single recipient and immutable Event source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum NotificationIdentity {
    Projection(NotificationProjectionId),
}

impl<'de> Deserialize<'de> for NotificationIdentity {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

impl NotificationIdentity {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        Ok(Self::Projection(NotificationProjectionId::new(
            value.into(),
        )?))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Projection(id) => id.as_str(),
        }
    }
}

impl From<NotificationProjectionId> for NotificationIdentity {
    fn from(id: NotificationProjectionId) -> Self {
        Self::Projection(id)
    }
}

impl fmt::Display for NotificationIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Derive an ordinary notification identity from immutable, verified inputs.
/// Callers must separately authenticate the source and authorize its display.
///
/// This is the identity recomputation every recipient owes an account-subscribe
/// ordinary notification row: the preimage is the registered
/// `notification.schema.json#/$defs/projection_preimage`, the domain separator
/// is `ak.notification_projection.identity.v1` followed by LF, the body is RFC 8785 JCS,
/// and the token is the SHA-256 suite byte `0x01` followed by the complete
/// 32-byte digest, base64url without padding.
pub fn derive_notification_projection_id(
    recipient_account_id: &AccountId,
    scope_ref: &arkret_wire::ScopeRef,
    source_event_id: &EventId,
    notification_kind: OrdinaryNotificationKind,
) -> Result<NotificationProjectionId> {
    recipient_account_id.validate()?;
    #[derive(Serialize)]
    struct Preimage<'a> {
        recipient_account_id: &'a AccountId,
        scope_ref: &'a arkret_wire::ScopeRef,
        source_event_id: &'a EventId,
        notification_kind: OrdinaryNotificationKind,
    }
    let preimage = Preimage {
        recipient_account_id,
        scope_ref,
        source_event_id,
        notification_kind,
    };
    let mut bytes = b"ak.notification_projection.identity.v1\n".to_vec();
    bytes.extend_from_slice(&canonical::canonical_json_bytes(&preimage)?);
    Ok(NotificationProjectionId::from_projection_digest(
        canonical::sha256_bytes(bytes),
    ))
}

/// `notification.schema.json#/properties/track_name`: a Strand track key on the
/// source Strand. Shared by the full Notification object and by the ordinary
/// account-subscribe projection row so both reject the same values.
fn validate_notification_track_name(track_name: &str) -> Result<()> {
    if track_name.is_empty()
        || track_name.len() > 64
        || !track_name.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_lowercase() || index > 0 && (byte.is_ascii_digit() || byte == b'_')
        })
    {
        return Err(WireError::Protocol(
            "notification track_name is invalid".to_owned(),
        ));
    }
    Ok(())
}

/// Actor-private read cursor payload of `ak.read_cursor.advance`.
///
/// The object carries neither a typed `id` nor an `updated_at`
/// (private-objects.md §2.3, read-receipts.md §6.1). A cursor is never
/// updated in place (no revision / CAS): its identity is the
/// `(actor_id, realm_id, read_scope)` tuple, one "update" is a freshly
/// authored advance Event, and the time of that update is that Event envelope
/// `created_at`. There is no `read_cursor` typed id kind in the id-kind
/// registry and no id-addressed read surface. Derived views that need a time —
/// `ReadCursorMarker` and account-subscribe private projections take
/// `updated_at` from the accepted advance envelope, never from this payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
// Field declaration order is byte-for-byte the `properties` order of
// `read-cursor.schema.json`.
pub struct ReadCursor {
    pub read_scope: ReadCursorScope,
    pub position: ReadCursorPosition,
}

impl ReadCursor {
    pub const SCHEMA: &'static str = SchemaId::READ_CURSOR_V1;
    /// Deserialize an inbound read cursor after canonical JSON ingress checks.
    pub fn from_canonical_json_slice(bytes: &[u8]) -> Result<Self> {
        Ok(canonical::from_canonical_json_slice(bytes)?)
    }
}

/// Verified envelope and authenticated endpoint context retained for local merging.
/// Only the inner cursor belongs to the signed Event payload.
#[derive(Clone, Debug)]
pub struct BoundReadCursor {
    pub actor_id: ActorId,
    pub endpoint: EndpointId,
    pub realm_id: RealmId,
    pub cursor: ReadCursor,
}

impl std::ops::Deref for BoundReadCursor {
    type Target = ReadCursor;
    fn deref(&self) -> &ReadCursor {
        &self.cursor
    }
}

impl From<(ActorId, EndpointId, RealmId, ReadCursor)> for BoundReadCursor {
    fn from(
        (actor_id, endpoint, realm_id, cursor): (ActorId, EndpointId, RealmId, ReadCursor),
    ) -> Self {
        Self {
            actor_id,
            endpoint,
            realm_id,
            cursor,
        }
    }
}

impl BoundReadCursor {
    pub fn from_event(event: &arkret_wire::Event, endpoint: EndpointId) -> Result<Self> {
        if event.kind != arkret_wire::EventKind::ReadCursorAdvance
            || !matches!(&event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
            || event.actor_id.as_account_id().is_none()
        {
            return Err(WireError::Protocol(
                "expected an account read cursor advance".into(),
            ));
        }
        let cursor = ReadCursor::from_canonical_json_slice(&canonical::canonical_json_bytes(
            &event.payload,
        )?)?;
        Ok((
            event.actor_id.clone(),
            endpoint,
            event.require_realm_id()?,
            cursor,
        )
            .into())
    }
}

/// Both stream positions must be proven on the same Realm business stream.
/// Returns true only when the candidate is the new winning advance.
pub fn merge_read_cursors(
    current: (&BoundReadCursor, u64, &EventId),
    candidate: (&BoundReadCursor, u64, &EventId),
) -> Result<bool> {
    let (old, old_position, old_id) = current;
    let (new, new_position, new_id) = candidate;
    if old.actor_id != new.actor_id
        || old.realm_id != new.realm_id
        || old.read_scope != new.read_scope
    {
        return Err(WireError::Protocol("read cursor identity mismatch".into()));
    }
    if (old_position == new_position) != (old.position.event_id == new.position.event_id) {
        return Err(WireError::Protocol(
            "conflicting read cursor coordinates".into(),
        ));
    }
    if new_position != old_position {
        return Ok(new_position > old_position);
    }
    let old_endpoint = canonical::canonical_json_bytes(&old.endpoint)?;
    let new_endpoint = canonical::canonical_json_bytes(&new.endpoint)?;
    Ok(
        arkret_wire::hlc::compare_hlc(new.position.hlc.as_str(), old.position.hlc.as_str())?
            .then_with(|| new_endpoint.cmp(&old_endpoint))
            .then_with(|| new_id.as_str().cmp(old_id.as_str()))
            .is_gt(),
    )
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ReadCursorPage {
    pub markers: Vec<ReadCursorMarker>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

impl ReadCursorPage {
    pub fn validate_for_request(
        &self,
        realm: Option<&RealmId>,
        query: &arkret_wire::cursor::PageQuery,
    ) -> Result<()> {
        query.validate(200)?;
        self.validate()?;
        if self.markers.len() > query.limit.unwrap_or(100) as usize
            || realm.is_some_and(|id| self.markers.iter().any(|marker| &marker.realm_id != id))
            || self.next_cursor.is_some() && query.cursor == self.next_cursor
        {
            return Err(WireError::Protocol(
                "read cursor response violates request bounds".into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        arkret_wire::cursor::validate_page_boundary(
            self.markers.len(),
            200,
            self.has_more,
            self.next_cursor.as_deref(),
        )?;
        let mut previous = None;
        for marker in &self.markers {
            let key = marker.sort_key()?;
            if previous.as_ref().is_some_and(|value| value >= &key) {
                return Err(WireError::Protocol(
                    "read-cursor page scopes are not in unique canonical UTF-8 order".into(),
                ));
            }
            previous = Some(key);
        }
        arkret_wire::cursor::validate_self_read_page_bytes(self)?;
        Ok(())
    }
}

#[cfg(test)]
mod read_cursor_tests {
    use serde_json::json;

    use super::*;

    const EVENT_A: &str = "ak:event:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const EVENT_B: &str = "ak:event:Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn position_value(event_id: &str, hlc: &str) -> Value {
        json!({ "event_id": event_id, "hlc": hlc })
    }

    fn cursor(device_suffix: u32, event_id: &str, hlc: &str) -> BoundReadCursor {
        BoundReadCursor {
            actor_id: serde_json::from_value(json!({
                "kind":"account","account_id":{"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:station.example"}
            })).unwrap(),
            endpoint: EndpointId::Device { device_id: DeviceId::new(format!("ak:device:01964137-0000-7000-8000-{device_suffix:012x}")).unwrap() },
            realm_id: RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap(),
            cursor: serde_json::from_value(json!({
                "read_scope":{"kind":"realm"},
                "position":position_value(event_id,hlc)
            })).unwrap(),
        }
    }

    #[test]
    fn cursor_payload_rejects_copies_of_authenticated_context() {
        let bound = cursor(1, EVENT_A, "01970e589d21-0001-a13f9c2e");
        for (field, value) in [
            ("endpoint", json!(bound.endpoint)),
            ("device_id", json!(bound.endpoint)["device_id"].clone()),
            ("actor_id", json!(bound.actor_id)),
            ("realm_id", json!(bound.realm_id)),
            ("schema", json!(ReadCursor::SCHEMA)),
        ] {
            let mut payload = serde_json::to_value(&bound.cursor).unwrap();
            payload[field] = value;
            assert!(serde_json::from_value::<ReadCursor>(payload).is_err());
        }
    }

    #[test]
    fn position_round_trips_through_canonical_json() {
        let value = position_value(EVENT_A, "01970e589d21-0001-a13f9c2e");
        let decoded: ReadCursorPosition = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded.event_id.as_str(), EVENT_A);
        assert_eq!(decoded.hlc.as_str(), "01970e589d21-0001-a13f9c2e");
        assert_eq!(serde_json::to_value(&decoded).unwrap(), value);
    }

    #[test]
    fn position_rejects_a_member_outside_the_closed_field_set() {
        let mut value = position_value(EVENT_A, "01970e589d21-0001-a13f9c2e");
        value["stream_position"] = json!(7);
        assert!(serde_json::from_value::<ReadCursorPosition>(value).is_err());
    }

    #[test]
    fn position_rejects_an_omitted_required_member() {
        assert!(
            serde_json::from_value::<ReadCursorPosition>(json!({ "event_id": EVENT_A })).is_err()
        );
        assert!(
            serde_json::from_value::<ReadCursorPosition>(
                json!({ "hlc": "01970e589d21-0001-a13f9c2e" })
            )
            .is_err()
        );
    }

    #[test]
    fn proven_positions_precede_clock_device_and_advance_id() {
        let a = EventId::new(EVENT_A).unwrap();
        let b = EventId::new(EVENT_B).unwrap();
        let early = cursor(1, EVENT_A, "01970e589d21-0002-a13f9c2e");
        let later = cursor(2, EVENT_B, "01970e589d21-0001-a13f9c2e");
        let clock = cursor(1, EVENT_B, "01970e589d21-0002-a13f9c2e");
        let device = cursor(2, EVENT_B, "01970e589d21-0002-a13f9c2e");
        assert!(merge_read_cursors((&early, 1, &a), (&later, 2, &b)).unwrap());
        assert!(merge_read_cursors((&later, 2, &b), (&clock, 2, &a)).unwrap());
        assert!(merge_read_cursors((&clock, 2, &b), (&device, 2, &a)).unwrap());
        assert!(merge_read_cursors((&device, 2, &a), (&device, 2, &b)).unwrap());
        assert!(!merge_read_cursors((&device, 2, &b), (&device, 2, &a)).unwrap());
        assert!(merge_read_cursors((&early, 2, &a), (&later, 2, &b)).is_err());
        let mut runtime = device.clone();
        runtime.endpoint = EndpointId::AgentRuntime {
            verification_method: arkret_wire::DidUrl::new("did:web:agent.example#key-1").unwrap(),
        };
        // JCS starts with "kind" for runtimes and "device_id" for devices.
        assert!(merge_read_cursors((&device, 2, &b), (&runtime, 2, &a)).unwrap());
        assert!(!merge_read_cursors((&runtime, 2, &a), (&device, 2, &b)).unwrap());
        let mut other = later.clone();
        other.realm_id =
            RealmId::new("ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5").unwrap();
        assert!(merge_read_cursors((&early, 1, &a), (&other, 2, &b)).is_err());
    }

    #[test]
    fn pages_order_complete_scope_within_each_realm_and_forbid_equal_keys() {
        let bound = cursor(1, EVENT_A, "01970e589d21-0001-a13f9c2e");
        let first = ReadCursorMarker {
            realm_id: RealmId::new("ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5")
                .unwrap(),
            endpoint: bound.endpoint.clone(),
            read_scope: ReadCursorScope::realm(),
            position: bound.position.clone(),
            updated_at: "2026-08-15T00:00:00.000Z".parse().unwrap(),
            winner_sequence: 5,
        };
        let second = ReadCursorMarker {
            realm_id: bound.realm_id.clone(),
            winner_sequence: 1,
            ..first.clone()
        };
        let mut page = ReadCursorPage {
            markers: vec![first.clone(), second.clone()],
            next_cursor: None,
            has_more: false,
        };
        page.validate().unwrap();
        let mut query = arkret_wire::cursor::PageQuery {
            cursor: None,
            limit: Some(2),
        };
        page.validate_for_request(None, &query).unwrap();
        assert!(
            page.validate_for_request(Some(&first.realm_id), &query)
                .is_err()
        );
        query.limit = Some(1);
        assert!(page.validate_for_request(None, &query).is_err());
        page.markers.reverse();
        assert!(page.validate().is_err());
        page.markers = vec![
            first.clone(),
            ReadCursorMarker {
                winner_sequence: 6,
                ..first
            },
        ];
        assert!(page.validate().is_err());
        let strand = "ak:strand:AaalePlTK6W4ZKrbKyKzlmmcdhXVx-InxeWY4ul69tiN";
        let track = ReadCursorMarker {
            read_scope: ReadCursorScope::strand(strand, Some("discussion")),
            ..second.clone()
        };
        let full = ReadCursorMarker {
            read_scope: ReadCursorScope::strand(strand, None::<String>),
            ..second
        };
        page.markers = vec![track, full];
        page.validate().unwrap();
    }

    #[test]
    fn read_marker_outcome_round_trips_and_rejects_unknown_members() {
        let value = json!({
            "realm_id": "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            "endpoint": {"kind":"device", "device_id": "ak:device:01964137-0000-7000-8000-000000000001"},
            "read_scope": {"kind": "realm"},
            "position": position_value(EVENT_A, "01970e589d21-0001-a13f9c2e"),
            "updated_at": "2026-08-15T00:00:00.000Z",
            "winner_sequence": "18446744073709551615"
        });
        let mut legacy = value.clone();
        legacy["device_id"] = value["endpoint"]["device_id"].clone();
        legacy.as_object_mut().unwrap().remove("endpoint");
        assert!(serde_json::from_value::<ReadCursorMarker>(legacy).is_err());
        let mut agent = value.clone();
        agent["endpoint"] = json!({"kind":"agent_runtime", "verification_method":"did:web:agent.example#runtime-1"});
        let marker: ReadCursorMarker = serde_json::from_value(agent.clone()).unwrap();
        assert_eq!(serde_json::to_value(marker).unwrap(), agent);
        for invalid in [
            json!("0"),
            json!("01"),
            json!("18446744073709551616"),
            json!(1),
            Value::Null,
        ] {
            let mut bad = value.clone();
            bad["winner_sequence"] = invalid;
            assert!(serde_json::from_value::<ReadCursorMarker>(bad).is_err());
        }
        let decoded: ReadCursorMarker = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded.position.event_id.as_str(), EVENT_A);
        assert_eq!(serde_json::to_value(&decoded).unwrap(), value);

        let mut unknown = value.clone();
        unknown["stream_position"] = json!(3);
        assert!(serde_json::from_value::<ReadCursorMarker>(unknown).is_err());

        let mut missing = value;
        missing.as_object_mut().unwrap().remove("position");
        assert!(serde_json::from_value::<ReadCursorMarker>(missing).is_err());
    }
}

/// `ak.receipt.read` is a Signal plaintext profile, not a durable object, so
/// its type lives with the rest of the Signal plaintext family. Re-exported
/// here because the read-receipt policy types it is governed by are in this
/// module.
pub use crate::signal_plaintext::ReadReceipt;

/// Whether compliant clients generate read receipts for a Realm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadReceiptDisclosure {
    Required,
    #[default]
    Optional,
    Disabled,
}

/// Audience allowed to receive read receipts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadReceiptVisibility {
    Public,
    #[default]
    Members,
    Private,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadReceiptPolicy {
    #[serde(default)]
    pub disclosure: ReadReceiptDisclosure,
    #[serde(default)]
    pub visibility: ReadReceiptVisibility,
}

impl Default for ReadReceiptPolicy {
    fn default() -> Self {
        Self {
            disclosure: ReadReceiptDisclosure::Optional,
            visibility: ReadReceiptVisibility::Members,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotificationSchema {
    #[serde(rename = "ak.schema.notification.v1")]
    V1,
}

/// Closed union for `notification.schema.json#/properties/source_ref`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct NotificationBlobRef(BlobRef);

impl NotificationBlobRef {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !value.starts_with("ak:blob:") {
            return Err(WireError::Protocol(
                "notification Blob reference must use the ak:blob: prefix".to_owned(),
            ));
        }
        BlobRef::new(value).map(Self).map_err(WireError::from)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl<'de> Deserialize<'de> for NotificationBlobRef {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Closed union for `notification.schema.json#/properties/source_ref`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NotificationSourceRef {
    Message(MessageId),
    Strand(StrandId),
    Relation(RelationId),
    Blob(NotificationBlobRef),
}

impl NotificationSourceRef {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.starts_with("ak:message:") {
            MessageId::new(value)
                .map(Self::Message)
                .map_err(WireError::from)
        } else if value.starts_with("ak:strand:") {
            StrandId::new(value)
                .map(Self::Strand)
                .map_err(WireError::from)
        } else if value.starts_with("ak:relation:") {
            RelationId::new(value)
                .map(Self::Relation)
                .map_err(WireError::from)
        } else if value.starts_with("ak:blob:") {
            NotificationBlobRef::new(value).map(Self::Blob)
        } else {
            Err(WireError::Protocol(
                "notification source_ref has an unsupported object kind".to_owned(),
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Message(value) => value.as_str(),
            Self::Strand(value) => value.as_str(),
            Self::Relation(value) => value.as_str(),
            Self::Blob(value) => value.as_str(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationEventSource {
    pub source_event_id: EventId,
    pub scope_ref: arkret_wire::ScopeRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<NotificationSourceRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strand_id: Option<StrandId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub track_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NotificationSource {
    Event(NotificationEventSource),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "NotificationWire")]
pub struct Notification {
    pub id: NotificationIdentity,
    pub schema: NotificationSchema,
    pub actor_id: ActorId,
    #[serde(flatten)]
    pub source: NotificationSource,
    #[serde(serialize_with = "serialize_notification_kind")]
    pub notification_kind: NotificationKind,
    pub priority: NotificationPriority,
    pub state: NotificationState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<BTreeMap<String, Value>>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationWire {
    id: NotificationIdentity,
    schema: NotificationSchema,
    actor_id: ActorId,
    scope_ref: arkret_wire::ScopeRef,
    source_event_id: EventId,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    source_ref: Option<NotificationSourceRef>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    strand_id: Option<StrandId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    track_name: Option<String>,
    notification_kind: OrdinaryNotificationKind,
    priority: NotificationPriority,
    state: NotificationState,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    preview: Option<BTreeMap<String, Value>>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_canonical_timestamp")]
    created_at: Timestamp,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    updated_at: Option<Timestamp>,
}

impl TryFrom<NotificationWire> for Notification {
    type Error = WireError;

    fn try_from(wire: NotificationWire) -> Result<Self> {
        wire.scope_ref.validate_chat()?;
        let source = NotificationSource::Event(NotificationEventSource {
            source_event_id: wire.source_event_id,
            scope_ref: wire.scope_ref,
            source_ref: wire.source_ref,
            strand_id: wire.strand_id,
            track_name: wire.track_name,
        });
        let notification = Self {
            id: wire.id,
            schema: wire.schema,
            actor_id: wire.actor_id,
            source,
            notification_kind: wire.notification_kind.into(),
            priority: wire.priority,
            state: wire.state,
            preview: wire.preview,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
        };
        notification.validate()?;
        Ok(notification)
    }
}

fn serialize_notification_kind<S: serde::Serializer>(
    kind: &NotificationKind,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    OrdinaryNotificationKind::try_from(kind)
        .map_err(serde::ser::Error::custom)?
        .serialize(s)
}

impl Notification {
    pub const SCHEMA: &'static str = SchemaId::NOTIFICATION_V1;
    pub fn validate(&self) -> Result<()> {
        match &self.source {
            NotificationSource::Event(source) => {
                let recipient = self.actor_id.as_account_id().ok_or_else(|| {
                    WireError::Protocol("notification recipient must be an AccountId".to_owned())
                })?;
                let expected = derive_notification_projection_id(
                    recipient,
                    &source.scope_ref,
                    &source.source_event_id,
                    OrdinaryNotificationKind::try_from(&self.notification_kind)?,
                )?;
                if self.id != NotificationIdentity::Projection(expected) {
                    return Err(WireError::Protocol(
                        "notification identity does not bind its source inputs".to_owned(),
                    ));
                }
                if let Some(track_name) = source.track_name.as_deref() {
                    validate_notification_track_name(track_name)?;
                }
            }
        }
        Ok(())
    }
}

impl OrdinaryProjectionContent {
    pub fn validate(&self) -> Result<()> {
        if let Some(track_name) = self.track_name.as_deref() {
            validate_notification_track_name(track_name)?;
        }
        Ok(())
    }

    /// Recompute the deterministic projection identity this row must carry.
    ///
    /// The recipient is the authenticated account, never a wire field, so a
    /// Station cannot hand a client a row addressed to somebody else.
    pub fn derive_id(&self, recipient_account_id: &AccountId) -> Result<NotificationProjectionId> {
        derive_notification_projection_id(
            recipient_account_id,
            &self.scope_ref,
            &self.source_event_id,
            self.notification_kind,
        )
    }

    /// Compare the recomputed identity against the delivered row id byte for
    /// byte. A mismatch means the row is discarded, not repaired.
    pub fn verify_id(
        &self,
        recipient_account_id: &AccountId,
        delivered_id: &NotificationProjectionId,
    ) -> Result<()> {
        self.validate()?;
        if &self.derive_id(recipient_account_id)? != delivered_id {
            return Err(WireError::Protocol(
                "ordinary notification row id does not bind its own projection inputs".to_owned(),
            ));
        }
        Ok(())
    }

    /// Rebuild the display-side [`Notification`] from this row plus the four
    /// members the wire deliberately does not carry.
    pub fn into_notification(
        self,
        recipient_account_id: &AccountId,
        delivered_id: NotificationProjectionId,
        state: NotificationState,
    ) -> Result<Notification> {
        self.verify_id(recipient_account_id, &delivered_id)?;
        let notification = Notification {
            id: NotificationIdentity::Projection(delivered_id),
            schema: NotificationSchema::V1,
            actor_id: ActorId::account(recipient_account_id.clone()),
            source: NotificationSource::Event(NotificationEventSource {
                source_event_id: self.source_event_id,
                scope_ref: self.scope_ref,
                source_ref: self.source_ref,
                strand_id: self.strand_id,
                track_name: self.track_name,
            }),
            notification_kind: self.notification_kind.into(),
            priority: self.priority,
            state,
            preview: self.preview,
            created_at: self.created_at,
            updated_at: self.updated_at,
        };
        notification.validate()?;
        Ok(notification)
    }
}

/// Inbox state a client may synchronize cross-device under
/// `ak.notifications.inbox.<notification_id>`.
///
/// Deliberately narrower than [`NotificationState`]: `read` / `unread` stay
/// derived from the read cursor and MUST NOT be written to this key
/// (`zh/discovery/client-preferences.md` §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationInboxState {
    Dismissed,
    Archived,
}

impl From<NotificationInboxState> for NotificationState {
    fn from(state: NotificationInboxState) -> Self {
        match state {
            NotificationInboxState::Dismissed => Self::Dismissed,
            NotificationInboxState::Archived => Self::Archived,
        }
    }
}

/// Plaintext behind the encrypted `ak.notifications.inbox.<notification_id>`
/// account-data value.
///
/// The registry stores this key as a causal register, so concurrent devices
/// converge by re-reading and re-merging rather than by server-side ordering;
/// [`NotificationInboxValue::compare_precedence`] is that merge rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationInboxValue {
    pub notification_id: NotificationIdentity,
    pub state: NotificationInboxState,
    pub updated_hlc: Hlc,
    pub origin_device_id: DeviceId,
}

impl NotificationInboxValue {
    /// Decode a stored value and enforce the spec's binding between the
    /// account-data key and the value it carries. A value whose
    /// `notification_id` disagrees with its key is rejected rather than
    /// silently re-keyed.
    pub fn from_account_data(account_data_key: &str, value: &Value) -> Result<Self> {
        let notification_id =
            crate::events_payloads::notification_inbox_account_data_key_notification_id(
                account_data_key,
            )
            .ok_or_else(|| {
                WireError::Protocol(
                    "notification inbox key must be ak.notifications.inbox.<notification_id>"
                        .to_owned(),
                )
            })?;
        let decoded: Self = serde_json::from_value(value.clone())
            .map_err(|error| WireError::Protocol(format!("notification inbox value: {error}")))?;
        if decoded.notification_id != notification_id {
            return Err(WireError::Protocol(
                "notification inbox value must bind its own account-data key".to_owned(),
            ));
        }
        Ok(decoded)
    }

    /// Account-data key this value belongs under.
    pub fn account_data_key(&self) -> String {
        crate::events_payloads::notification_inbox_account_data_key(&self.notification_id)
    }

    /// Merge order for two writes to the same notification: HLC first, then a
    /// deterministic `device_id` tie-break so every device elects the same
    /// winner without further coordination.
    pub fn compare_precedence(&self, other: &Self) -> Result<std::cmp::Ordering> {
        if self.notification_id != other.notification_id {
            return Err(WireError::Protocol(
                "notification inbox merge requires the same notification_id".to_owned(),
            ));
        }
        match arkret_wire::hlc::compare_hlc(self.updated_hlc.as_str(), other.updated_hlc.as_str())?
        {
            std::cmp::Ordering::Equal => Ok(self
                .origin_device_id
                .as_str()
                .cmp(other.origin_device_id.as_str())),
            other => Ok(other),
        }
    }
}

include!("generated/read_receipts_contracts.rs");
