//! Per-Realm authority-committed Event subscription frames.
//!
//! Counterpart of `committed-event-subscribe-frame.schema.json`, the closed frame union
//! emitted by `ak.self.committed_event.stream.subscribe.v1` over NDJSON and as the
//! `payload` of a WebSocket channel frame.
//!
//! Only checkpoints, catchup completion and dropped controls carry a cursor. There is no
//! Realm-global position: a client resuming a subscription passes back the cursor it last saw, and
//! per-stream continuity is re-established through [`arkret_wire::StreamScanRequestBody`], which is
//! addressed by [`arkret_wire::StreamRef`] and `stream_position`.

use arkret_wire::cursor::validate_stream_cursor;
use arkret_wire::{CommittedEventView, Result, StreamRef, WireError};
use serde::{Deserialize, Serialize};

/// Largest `reconnect_after_ms` the schema admits.
pub const COMMITTED_EVENT_SUBSCRIBE_MAX_RECONNECT_AFTER_MS: u64 = 300_000;

fn protocol_error(message: impl Into<String>) -> WireError {
    WireError::Protocol(message.into())
}

/// Closed `kind` discriminator of `committed-event-subscribe-frame.schema.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CommittedEventSubscribeFrameKind {
    CommittedEvent,
    Checkpoint,
    Heartbeat,
    CatchupComplete,
    EpochRotation,
    Dropped,
    ResyncRequired,
    Unauthorized,
    Quarantined,
}

/// Payload of an `epoch_rotation` frame.
// Field declaration order is byte-for-byte the `properties` order of
// `committed-event-subscribe-frame.schema.json#/$defs/epoch_rotation_payload`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochRotationPayload {
    pub new_epoch: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuarantinedErrorCode {
    #[serde(rename = "witness_disagreement")]
    WitnessDisagreement,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinedPayload {
    pub error_code: QuarantinedErrorCode,
    pub affected_stream_refs: Vec<StreamRef>,
}

/// The `payload` member, typed by the frame kind that may carry it.
///
/// Only `event` and `epoch_rotation` admit a payload, and they admit different
/// ones, so this is an untagged union of exactly those two shapes rather than a
/// free JSON value: a control frame cannot express a payload at all.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CommittedEventSubscribeFramePayload {
    CommittedEvent(Box<CommittedEventView>),
    EpochRotation(EpochRotationPayload),
    Quarantined(QuarantinedPayload),
}

/// One frame of `ak.self.committed_event.stream.subscribe.v1`.
// Field declaration order is byte-for-byte the `properties` order of
// `committed-event-subscribe-frame.schema.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommittedEventSubscribeFrame {
    pub kind: CommittedEventSubscribeFrameKind,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub stream_ref: Option<StreamRef>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub cursor: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub payload: Option<CommittedEventSubscribeFramePayload>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub reconnect_after_ms: Option<u64>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub stream_heads: Option<Vec<arkret_wire::CommitStreamHead>>,
}

/// What a terminal frame tells the client to do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommittedEventStreamInterrupt {
    /// Frames were lost; resume the subscription from `cursor` with catch-up.
    Dropped {
        stream_ref: StreamRef,
        cursor: String,
        reconnect_after_ms: Option<u64>,
    },
    /// The client's position is no longer resumable; re-bootstrap from a
    /// signed typed snapshot plus each stream's authorized tail.
    ResyncRequired { reconnect_after_ms: Option<u64> },
    /// The subscription is no longer authorized. Not retryable by delay.
    Unauthorized,
    /// The authority detected conflicting successful commits and froze the
    /// affected stream set.
    Quarantined(QuarantinedPayload),
}

impl CommittedEventSubscribeFrame {
    /// Parse one NDJSON line, returning `Ok(None)` for a blank keep-alive line.
    pub fn from_ndjson_line(line: &str) -> Result<Option<Self>> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let frame: Self = serde_json::from_str(trimmed).map_err(|error| {
            protocol_error(format!("invalid committed-event subscribe frame: {error}"))
        })?;
        frame.validate()?;
        Ok(Some(frame))
    }

    /// Enforce the schema's `oneOf`: each kind admits an exact field set.
    ///
    /// The schema expresses this as seven mutually exclusive branches with
    /// explicit `not: {required: [...]}` clauses, so a frame that merely omits
    /// a forbidden member is not enough — carrying one at all is the
    /// violation. This mirrors that branch by branch.
    pub fn validate(&self) -> Result<()> {
        if let Some(cursor) = &self.cursor {
            validate_stream_cursor(cursor, "committed-event stream cursor")?;
        }
        if let Some(reconnect_after_ms) = self.reconnect_after_ms
            && !(1..=COMMITTED_EVENT_SUBSCRIBE_MAX_RECONNECT_AFTER_MS).contains(&reconnect_after_ms)
        {
            return Err(protocol_error(
                "events frame reconnect_after_ms must be 1..=300000",
            ));
        }

        if let Some(heads) = &self.stream_heads
            && (self.kind != CommittedEventSubscribeFrameKind::Checkpoint
                || heads.len() > 64
                || heads
                    .iter()
                    .map(|head| &head.stream_ref)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != heads.len())
        {
            return Err(protocol_error("invalid checkpoint stream heads"));
        }
        let has_stream = self.stream_ref.is_some();
        let has_cursor = self.cursor.is_some();
        let has_reconnect = self.reconnect_after_ms.is_some();
        let payload_shape = match &self.payload {
            None => PayloadShape::Absent,
            Some(CommittedEventSubscribeFramePayload::CommittedEvent(_)) => {
                PayloadShape::CommittedEvent
            }
            Some(CommittedEventSubscribeFramePayload::EpochRotation(_)) => {
                PayloadShape::EpochRotation
            }
            Some(CommittedEventSubscribeFramePayload::Quarantined(_)) => PayloadShape::Quarantined,
        };

        let valid = match self.kind {
            CommittedEventSubscribeFrameKind::CommittedEvent => {
                !has_stream
                    && !has_cursor
                    && payload_shape == PayloadShape::CommittedEvent
                    && !has_reconnect
            }
            CommittedEventSubscribeFrameKind::EpochRotation => {
                has_stream
                    && !has_cursor
                    && payload_shape == PayloadShape::EpochRotation
                    && !has_reconnect
            }
            CommittedEventSubscribeFrameKind::Checkpoint
            | CommittedEventSubscribeFrameKind::CatchupComplete => {
                has_cursor && payload_shape == PayloadShape::Absent && !has_reconnect
            }
            CommittedEventSubscribeFrameKind::Dropped => {
                has_stream && has_cursor && payload_shape == PayloadShape::Absent
            }
            CommittedEventSubscribeFrameKind::ResyncRequired => {
                !has_cursor && payload_shape == PayloadShape::Absent
            }
            CommittedEventSubscribeFrameKind::Unauthorized => {
                !has_cursor && payload_shape == PayloadShape::Absent && !has_reconnect
            }
            CommittedEventSubscribeFrameKind::Heartbeat => {
                !has_stream
                    && !has_cursor
                    && payload_shape == PayloadShape::Absent
                    && !has_reconnect
            }
            CommittedEventSubscribeFrameKind::Quarantined => {
                !has_stream
                    && !has_cursor
                    && payload_shape == PayloadShape::Quarantined
                    && !has_reconnect
            }
        };
        if !valid {
            return Err(protocol_error(
                "invalid fields for committed-event subscribe frame kind",
            ));
        }

        if let Some(CommittedEventSubscribeFramePayload::CommittedEvent(view)) = &self.payload {
            view.validate_shape()?;
        }
        if let Some(CommittedEventSubscribeFramePayload::Quarantined(payload)) = &self.payload
            && (payload.affected_stream_refs.is_empty()
                || payload
                    .affected_stream_refs
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
                || payload.affected_stream_refs.len() > 64)
        {
            return Err(protocol_error("invalid quarantined stream selector set"));
        }
        Ok(())
    }

    /// The committed Event view this frame delivers.
    pub fn committed_event(&self) -> Option<&CommittedEventView> {
        match &self.payload {
            Some(CommittedEventSubscribeFramePayload::CommittedEvent(view)) => Some(view),
            _ => None,
        }
    }

    /// The rotated epoch this frame announces, if it is an `epoch_rotation`.
    pub fn new_epoch(&self) -> Option<u32> {
        match &self.payload {
            Some(CommittedEventSubscribeFramePayload::EpochRotation(payload)) => {
                Some(payload.new_epoch)
            }
            _ => None,
        }
    }

    /// True for the three kinds after which no further frame may arrive.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.kind,
            CommittedEventSubscribeFrameKind::Dropped
                | CommittedEventSubscribeFrameKind::ResyncRequired
                | CommittedEventSubscribeFrameKind::Unauthorized
                | CommittedEventSubscribeFrameKind::Quarantined
        )
    }

    /// Typed terminal disposition, or `None` for a non-terminal frame.
    pub fn interrupt(&self) -> Result<Option<CommittedEventStreamInterrupt>> {
        Ok(match self.kind {
            CommittedEventSubscribeFrameKind::Dropped => {
                Some(CommittedEventStreamInterrupt::Dropped {
                    stream_ref: self
                        .stream_ref
                        .clone()
                        .ok_or_else(|| protocol_error("dropped frame requires stream_ref"))?,
                    cursor: self
                        .cursor
                        .clone()
                        .ok_or_else(|| protocol_error("dropped frame requires a cursor"))?,
                    reconnect_after_ms: self.reconnect_after_ms,
                })
            }
            CommittedEventSubscribeFrameKind::ResyncRequired => {
                Some(CommittedEventStreamInterrupt::ResyncRequired {
                    reconnect_after_ms: self.reconnect_after_ms,
                })
            }
            CommittedEventSubscribeFrameKind::Unauthorized => {
                Some(CommittedEventStreamInterrupt::Unauthorized)
            }
            CommittedEventSubscribeFrameKind::Quarantined => {
                let Some(CommittedEventSubscribeFramePayload::Quarantined(payload)) = &self.payload
                else {
                    return Err(protocol_error(
                        "quarantined frame requires its typed payload",
                    ));
                };
                Some(CommittedEventStreamInterrupt::Quarantined(payload.clone()))
            }
            _ => None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PayloadShape {
    Absent,
    CommittedEvent,
    EpochRotation,
    Quarantined,
}

/// Local trace of one events subscription, mirroring the account rail's
/// [`crate::sync_frames::account_subscribe::StreamTraceValidator`].
///
/// It holds a single resume cursor for this subscription, never a Realm-global
/// position: two Realms subscribed over one connection each advance their own
/// frames, and the cursor is the subscription's opaque resume token.
#[derive(Clone, Debug)]
pub struct CommittedEventStreamTrace {
    catchup: bool,
    data_seen: bool,
    first: bool,
    selected: Option<Vec<StreamRef>>,
    unanchored: u8,
    catchup_complete_seen: bool,
    resume_cursor: Option<String>,
    terminal: Option<CommittedEventSubscribeFrameKind>,
    rejected: bool,
}

/// Why an events subscription trace was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CommittedEventStreamTraceError {
    #[error("invalid subscription boundary, stream selection or checkpoint interval")]
    InvalidBoundary,
    #[error("events frame `{kind}` requires a non-empty cursor")]
    MissingCursor { kind: &'static str },
    #[error("catchup_complete arrived before any replayed frame")]
    CatchupCompleteBeforeData,
    #[error("catchup_complete is forbidden when catchup=false")]
    UnexpectedCatchupComplete,
    #[error("events frame arrived after terminal `{terminal}`")]
    FrameAfterTerminal { terminal: &'static str },
    #[error("committed-event stream trace was already rejected")]
    TraceAlreadyRejected,
    #[error("committed-event stream ended before catchup_complete")]
    CatchupIncomplete,
}

impl CommittedEventSubscribeFrameKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CommittedEvent => "committed_event",
            Self::Checkpoint => "checkpoint",
            Self::Heartbeat => "heartbeat",
            Self::CatchupComplete => "catchup_complete",
            Self::EpochRotation => "epoch_rotation",
            Self::Dropped => "dropped",
            Self::ResyncRequired => "resync_required",
            Self::Unauthorized => "unauthorized",
            Self::Quarantined => "quarantined",
        }
    }
}

impl CommittedEventStreamTrace {
    pub fn new(catchup: bool, resume_cursor: Option<String>) -> Self {
        Self {
            catchup,
            data_seen: false,
            first: true,
            selected: None,
            unanchored: 0,
            catchup_complete_seen: false,
            resume_cursor,
            terminal: None,
            rejected: false,
        }
    }

    /// Bind initial boundary disclosure to the actual selector. An empty list
    /// denotes an actor-only subscription.
    pub fn for_selection(catchup: bool, after: Option<String>, streams: Vec<StreamRef>) -> Self {
        let mut trace = Self::new(catchup, after);
        trace.selected = Some(streams);
        trace
    }

    pub fn push(
        &mut self,
        frame: &CommittedEventSubscribeFrame,
    ) -> std::result::Result<(), CommittedEventStreamTraceError> {
        if self.rejected {
            return Err(CommittedEventStreamTraceError::TraceAlreadyRejected);
        }
        if let Some(terminal) = self.terminal {
            self.rejected = true;
            return Err(CommittedEventStreamTraceError::FrameAfterTerminal {
                terminal: terminal.as_str(),
            });
        }
        if matches!(
            frame.kind,
            CommittedEventSubscribeFrameKind::Checkpoint
                | CommittedEventSubscribeFrameKind::CatchupComplete
                | CommittedEventSubscribeFrameKind::Dropped
        ) && frame.cursor.as_deref().is_none_or(str::is_empty)
        {
            self.rejected = true;
            return Err(CommittedEventStreamTraceError::MissingCursor {
                kind: frame.kind.as_str(),
            });
        }
        use CommittedEventSubscribeFrameKind as Kind;
        let initial = self.first && self.resume_cursor.is_none();
        let invalid_selection = self.selected.as_ref().is_some_and(|streams| {
            (initial && !frame.is_terminal() && frame.kind != Kind::Checkpoint)
                || (initial
                    && frame.kind == Kind::Checkpoint
                    && frame.stream_heads.is_some() == streams.is_empty())
                || frame
                    .stream_heads
                    .as_ref()
                    .is_some_and(|heads| heads.iter().any(|h| !streams.contains(&h.stream_ref)))
                || (!streams.is_empty()
                    && frame
                        .committed_event()
                        .is_some_and(|view| !streams.contains(&view.commit().stream_ref)))
                || (!streams.is_empty()
                    && frame
                        .stream_ref
                        .as_ref()
                        .is_some_and(|stream| !streams.contains(stream)))
        });
        if invalid_selection
            || frame.validate().is_err()
            || (!initial && frame.stream_heads.is_some())
            || (frame.kind == Kind::CommittedEvent
                && (frame.cursor.is_some() || self.unanchored >= 64))
            || (frame.kind == Kind::CatchupComplete && self.catchup_complete_seen)
        {
            self.rejected = true;
            return Err(CommittedEventStreamTraceError::InvalidBoundary);
        }
        self.first = false;
        if frame.kind == Kind::CommittedEvent {
            self.unanchored += 1;
        }
        if frame.kind == CommittedEventSubscribeFrameKind::CatchupComplete {
            if !self.catchup {
                self.rejected = true;
                return Err(CommittedEventStreamTraceError::UnexpectedCatchupComplete);
            }
            if !self.data_seen {
                self.rejected = true;
                return Err(CommittedEventStreamTraceError::CatchupCompleteBeforeData);
            }
            self.catchup_complete_seen = true;
        }
        if matches!(
            frame.kind,
            CommittedEventSubscribeFrameKind::CommittedEvent
                | CommittedEventSubscribeFrameKind::Checkpoint
        ) {
            self.data_seen = true;
        }
        match frame.kind {
            CommittedEventSubscribeFrameKind::Checkpoint
            | CommittedEventSubscribeFrameKind::CatchupComplete
            | CommittedEventSubscribeFrameKind::Dropped => {
                self.unanchored = 0;
                self.resume_cursor = frame.cursor.clone()
            }
            CommittedEventSubscribeFrameKind::ResyncRequired => self.resume_cursor = None,
            _ => {}
        }
        if frame.is_terminal() {
            self.terminal = Some(frame.kind);
        }
        Ok(())
    }

    pub fn finish(&mut self) -> std::result::Result<(), CommittedEventStreamTraceError> {
        if self.rejected {
            return Err(CommittedEventStreamTraceError::TraceAlreadyRejected);
        }
        if self.terminal.is_none()
            && (self.unanchored != 0
                || (self.selected.is_some() && self.first && self.resume_cursor.is_none()))
        {
            self.rejected = true;
            return Err(CommittedEventStreamTraceError::InvalidBoundary);
        }
        if self.catchup && !self.catchup_complete_seen && self.terminal.is_none() {
            self.rejected = true;
            return Err(CommittedEventStreamTraceError::CatchupIncomplete);
        }
        Ok(())
    }

    pub fn resume_cursor(&self) -> Option<&str> {
        self.resume_cursor.as_deref()
    }

    pub const fn is_terminal(&self) -> bool {
        self.terminal.is_some()
    }
}
