use super::*;

impl RealmDetailBaseline {
    /// The baseline's own invariants: a well-formed opaque cursor and coverage
    /// that answers each stream once.
    pub fn validate(&self) -> Result<()> {
        validate_stream_cursor(&self.snapshot_cursor, "account stream cursor")?;
        self.coverage.validate()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventContainer {
    pub events: Vec<Event>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountSubscribeDeviceListChanges {
    #[serde(default)]
    pub changed_ids: Vec<ActorId>,
    #[serde(default)]
    pub left_ids: Vec<ActorId>,
}

impl AccountSubscribeDeviceListChanges {
    pub(super) fn validate(&self) -> Result<()> {
        bounded_unique(&self.changed_ids, 100, "device_lists.changed_ids")?;
        bounded_unique(&self.left_ids, 100, "device_lists.left_ids")
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDataContainer {
    pub events: Vec<Event>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub station_cas: Option<StationCasAccountDataContainer>,
}

impl AccountDataContainer {
    pub(super) fn validate(&self) -> Result<()> {
        if self.events.len() > 100 {
            return Err(protocol_error("Account Data exceeds 100 Events"));
        }
        if let Some(station_cas) = &self.station_cas {
            station_cas.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StationCasAccountDataContainer {
    pub upserts: Vec<AccountDataEntry>,

    pub removals: Vec<StationCasAccountDataRemoval>,
}

impl StationCasAccountDataContainer {
    pub(super) fn validate(&self) -> Result<()> {
        if self.upserts.len() > 100 || self.removals.len() > 100 {
            return Err(protocol_error("Station-CAS data exceeds 100 items"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StationCasAccountDataRemoval {
    pub account_data_key: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub dismiss_entry_key: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::optional_nonnegative_int64_decimal"
    )]
    pub expected_entry_revision: Option<u64>,
    #[serde(with = "arkret_canonical::serde_helpers::nonnegative_int64_decimal")]
    pub revision: u64,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub updated_at: Timestamp,
}

/// Closed action set for account notification projection deltas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationDeltaAction {
    Upsert,
    Remove,
}

/// Closed terminal reasons for an ordinary source-Event notification row.
///
/// Every value is server-observable. Inbox disposition (read / dismissed /
/// archived) is holder-private state and never removes a current row, so it has
/// no representation here — a Station that wanted to express "the user read it"
/// would have to invent a reason, and there is none to invent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrdinaryNotificationRemovalReason {
    SourceRemoved,
    AccessRevoked,
    Expired,
    Superseded,
}

/// Required data of an ordinary source-Event notification `remove` delta.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryNotificationRemovalData {
    #[serde(rename = "reason_code")]
    pub reason: OrdinaryNotificationRemovalReason,
}

/// Closed data branches for account notification deltas.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum NotificationData {
    OrdinaryProjection(Box<OrdinaryProjectionContent>),
    OrdinaryRemoval(OrdinaryNotificationRemovalData),
}

/// Strongly typed account notification projection delta.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NotificationDelta {
    pub id: NotificationIdentity,
    pub action: NotificationDeltaAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<NotificationData>,
}

impl NotificationDelta {
    pub fn try_new(
        id: NotificationIdentity,
        action: NotificationDeltaAction,
        data: Option<NotificationData>,
    ) -> Result<Self> {
        let delta = Self { id, action, data };
        delta.validate_shape()?;
        Ok(delta)
    }

    pub fn validate_shape(&self) -> Result<()> {
        match (&self.id, self.action, self.data.as_ref()) {
            (
                NotificationIdentity::Projection(_),
                NotificationDeltaAction::Upsert,
                Some(NotificationData::OrdinaryProjection(content)),
            ) => content.validate(),
            (
                NotificationIdentity::Projection(_),
                NotificationDeltaAction::Remove,
                Some(NotificationData::OrdinaryRemoval(_)),
            ) => Ok(()),
            (NotificationIdentity::Projection(_), NotificationDeltaAction::Upsert, _) => {
                Err(WireError::Protocol(
                    "ordinary notification upsert requires ordinary projection content".to_owned(),
                ))
            }
            (NotificationIdentity::Projection(_), NotificationDeltaAction::Remove, _) => {
                Err(WireError::Protocol(
                    "ordinary notification remove requires a server-observable reason".to_owned(),
                ))
            }
        }
    }

    pub fn ordinary_projection(&self) -> Option<&OrdinaryProjectionContent> {
        match self.data.as_ref() {
            Some(NotificationData::OrdinaryProjection(content)) => Some(content),
            _ => None,
        }
    }

    pub fn ordinary_removal_reason(&self) -> Option<OrdinaryNotificationRemovalReason> {
        match self.data.as_ref() {
            Some(NotificationData::OrdinaryRemoval(data)) => Some(data.reason),
            _ => None,
        }
    }

    /// Recompute the ordinary projection identity from the authenticated
    /// recipient's own AccountId and compare it with the delivered row id.
    pub fn verify_recipient_binding(&self, recipient_account_id: &AccountId) -> Result<()> {
        self.validate_shape()?;
        match (&self.id, self.data.as_ref()) {
            (
                NotificationIdentity::Projection(id),
                Some(NotificationData::OrdinaryProjection(content)),
            ) => content.verify_id(recipient_account_id, id),
            _ => Ok(()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NotificationDeltaWire {
    pub(super) id: NotificationIdentity,
    pub(super) action: NotificationDeltaAction,
    #[serde(default)]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub(super) data: Option<Value>,
}

impl<'de> Deserialize<'de> for NotificationDelta {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = NotificationDeltaWire::deserialize(deserializer)?;
        let data = match (&wire.id, wire.action, wire.data) {
            (_, _, None) => None,
            (NotificationIdentity::Projection(_), NotificationDeltaAction::Upsert, Some(raw)) => {
                Some(NotificationData::OrdinaryProjection(Box::new(
                    serde_json::from_value(raw).map_err(serde::de::Error::custom)?,
                )))
            }
            (NotificationIdentity::Projection(_), NotificationDeltaAction::Remove, Some(raw)) => {
                Some(NotificationData::OrdinaryRemoval(
                    serde_json::from_value(raw).map_err(serde::de::Error::custom)?,
                ))
            }
        };
        Self::try_new(wire.id, wire.action, data).map_err(serde::de::Error::custom)
    }
}

/// Dedicated notification container for account subscribe.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationContainer {
    #[serde(rename = "deltas")]
    pub items: Vec<NotificationDelta>,
}

#[derive(Clone, Debug, Default)]
pub struct AccountSyncRoundBudget {
    pub(super) frame_count: usize,
    pub(super) canonical_bytes: usize,
}

impl AccountSyncRoundBudget {
    pub fn observe(&mut self, canonical_bytes: usize) -> Result<()> {
        let total = self
            .canonical_bytes
            .checked_add(canonical_bytes)
            .ok_or_else(|| protocol_error("account round size overflow"))?;
        if self.frame_count >= ACCOUNT_SUBSCRIBE_MAX_ROUND_FRAMES
            || canonical_bytes > ACCOUNT_SUBSCRIBE_MAX_FRAME_BYTES
            || total > ACCOUNT_SUBSCRIBE_MAX_ROUND_BYTES
        {
            return Err(protocol_error("account sync round exceeds its budget"));
        }
        self.frame_count += 1;
        self.canonical_bytes = total;
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub enum AccountSubscribeReadAction {
    Batch(AccountSubscribeBatch),
    ReconnectAfter {
        reconnect_after_ms: u64,
        reconnect_cursor: Option<String>,
        reason: Option<String>,
        reset_cursor: bool,
    },
}

#[derive(Clone, Debug)]
pub struct AccountSubscribeBatch {
    pub frames: Vec<AccountSubscribeFrame>,
    pub cursor: String,
    pub reconnect_after_ms: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct AccountSubscribeReconnectAfter {
    pub reconnect_after_ms: u64,
    pub reconnect_cursor: Option<String>,
    pub reason: Option<String>,
    pub reset_cursor: bool,
}

impl std::fmt::Display for AccountSubscribeReconnectAfter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "account subscribe requested reconnect after {} ms",
            self.reconnect_after_ms
        )
    }
}

impl std::error::Error for AccountSubscribeReconnectAfter {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamTraceFrameKind {
    Data,
    Checkpoint,
    Heartbeat,
    CatchupComplete,
    Dropped,
    ResyncRequired,
    Unauthorized,
}

impl StreamTraceFrameKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Checkpoint => "checkpoint",
            Self::Heartbeat => "heartbeat",
            Self::CatchupComplete => "catchup_complete",
            Self::Dropped => "dropped",
            Self::ResyncRequired => "resync_required",
            Self::Unauthorized => "unauthorized",
        }
    }

    pub(super) fn terminal(self) -> bool {
        matches!(
            self,
            Self::Dropped | Self::ResyncRequired | Self::Unauthorized
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StreamTraceError {
    #[error("stream frame `{kind}` requires a non-empty cursor")]
    MissingCursor { kind: &'static str },
    #[error("catchup_complete arrived before baseline data")]
    CatchupCompleteBeforeData,
    #[error("catchup_complete is forbidden when catchup=false")]
    UnexpectedCatchupComplete,
    #[error("stream frame arrived after terminal `{terminal}`")]
    FrameAfterTerminal { terminal: &'static str },
    #[error("stream trace was already rejected")]
    TraceAlreadyRejected,
    #[error("stream ended before catchup_complete")]
    CatchupIncomplete,
}

impl StreamTraceError {
    pub fn violation(&self) -> &'static str {
        match self {
            Self::MissingCursor { kind: "dropped" } => "dropped_missing_cursor",
            Self::MissingCursor { .. } => "cursor_required",
            Self::CatchupCompleteBeforeData => "catchup_complete_before_delta",
            Self::UnexpectedCatchupComplete => "unexpected_catchup_complete",
            Self::FrameAfterTerminal { .. } => "frame_after_terminal",
            Self::TraceAlreadyRejected => "trace_already_rejected",
            Self::CatchupIncomplete => "catchup_incomplete",
        }
    }
}

#[derive(Clone, Debug)]
pub struct StreamTraceValidator {
    pub(super) catchup: bool,
    pub(super) baseline_data_seen: bool,
    pub(super) catchup_complete_seen: bool,
    pub(super) reconnect_cursor: Option<String>,
    pub(super) terminal: Option<StreamTraceFrameKind>,
    pub(super) rejected: bool,
}

impl StreamTraceValidator {
    pub fn new(catchup: bool, reconnect_cursor: Option<String>) -> Self {
        Self {
            catchup,
            baseline_data_seen: false,
            catchup_complete_seen: false,
            reconnect_cursor,
            terminal: None,
            rejected: false,
        }
    }

    pub fn push(
        &mut self,
        frame: &AccountSubscribeFrame,
    ) -> std::result::Result<(), StreamTraceError> {
        if self.rejected {
            return Err(StreamTraceError::TraceAlreadyRejected);
        }
        if let Some(terminal) = self.terminal {
            self.rejected = true;
            return Err(StreamTraceError::FrameAfterTerminal {
                terminal: terminal.as_str(),
            });
        }
        let kind = match frame.kind {
            AccountSubscribeFrameKind::Delta => StreamTraceFrameKind::Data,
            AccountSubscribeFrameKind::Checkpoint => StreamTraceFrameKind::Checkpoint,
            AccountSubscribeFrameKind::Heartbeat => StreamTraceFrameKind::Heartbeat,
            AccountSubscribeFrameKind::CatchupComplete => StreamTraceFrameKind::CatchupComplete,
            AccountSubscribeFrameKind::Dropped => StreamTraceFrameKind::Dropped,
            AccountSubscribeFrameKind::ResyncRequired => StreamTraceFrameKind::ResyncRequired,
            AccountSubscribeFrameKind::Unauthorized => StreamTraceFrameKind::Unauthorized,
        };
        if matches!(
            kind,
            StreamTraceFrameKind::Data
                | StreamTraceFrameKind::Checkpoint
                | StreamTraceFrameKind::CatchupComplete
                | StreamTraceFrameKind::Dropped
        ) && frame.cursor.as_deref().is_none_or(str::is_empty)
        {
            self.rejected = true;
            return Err(StreamTraceError::MissingCursor {
                kind: kind.as_str(),
            });
        }
        if kind == StreamTraceFrameKind::CatchupComplete {
            if !self.catchup {
                self.rejected = true;
                return Err(StreamTraceError::UnexpectedCatchupComplete);
            }
            if !self.baseline_data_seen {
                self.rejected = true;
                return Err(StreamTraceError::CatchupCompleteBeforeData);
            }
            self.catchup_complete_seen = true;
        }
        if matches!(
            kind,
            StreamTraceFrameKind::Data | StreamTraceFrameKind::Checkpoint
        ) {
            self.baseline_data_seen = true;
        }
        match kind {
            StreamTraceFrameKind::Data
            | StreamTraceFrameKind::Checkpoint
            | StreamTraceFrameKind::CatchupComplete
            | StreamTraceFrameKind::Dropped => self.reconnect_cursor = frame.cursor.clone(),
            StreamTraceFrameKind::ResyncRequired => self.reconnect_cursor = None,
            _ => {}
        }
        if kind.terminal() {
            self.terminal = Some(kind);
        }
        Ok(())
    }

    pub fn finish(&mut self) -> std::result::Result<(), StreamTraceError> {
        if self.rejected {
            return Err(StreamTraceError::TraceAlreadyRejected);
        }
        if self.catchup && !self.catchup_complete_seen && self.terminal.is_none() {
            self.rejected = true;
            return Err(StreamTraceError::CatchupIncomplete);
        }
        Ok(())
    }

    pub fn reconnect_cursor(&self) -> Option<&str> {
        self.reconnect_cursor.as_deref()
    }

    pub const fn is_terminal(&self) -> bool {
        self.terminal.is_some()
    }
}
