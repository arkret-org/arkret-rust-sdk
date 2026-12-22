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

/// Ordinary Self delivery cannot be passed to an authority verifier as an
/// original. The absence of a signature is structural, never a dummy proof.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfReadCommit {
    pub event_id: arkret_wire::EventId,
    pub commit_id: arkret_wire::StreamCommitId,
    pub stream_ref: StreamRef,
    pub stream_position: u64,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub previous_commit_id: Option<arkret_wire::StreamCommitId>,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub authority_ref: arkret_wire::StreamCommitAuthorityRef,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub committed_at: arkret_canonical::Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_signer_fact_digest: Option<arkret_wire::Hash>,
}

impl SelfReadCommit {
    /// Verify the original identity without asserting signer authority.
    pub fn validate_content_address(&self) -> Result<()> {
        let body = arkret_canonical::canonical::unsigned_value(self, &["commit_id"])?;
        let bytes = arkret_canonical::canonical::canonical_json_bytes(&body)?;
        if self.commit_id
            != arkret_wire::StreamCommitId::from_digest(arkret_canonical::canonical::sha256_bytes(
                bytes,
            ))
        {
            return Err(protocol_error("Self projection commit ID mismatch"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum SelfReadEvent {
    Full {
        commit: SelfReadCommit,
        event: Box<arkret_wire::Event>,
    },
    Withheld {
        commit: SelfReadCommit,
        event_disclosure: arkret_wire::EventDisclosure,
    },
}
impl SelfReadEvent {
    pub fn commit(&self) -> &SelfReadCommit {
        match self {
            Self::Full { commit, .. } | Self::Withheld { commit, .. } => commit,
        }
    }
    fn validate_shape(&self) -> Result<()> {
        let commit = self.commit();
        if commit.stream_position > 9_007_199_254_740_991
            || (commit.stream_position == 0) != commit.previous_commit_id.is_none()
            || commit
                .producer_signer_fact_digest
                .as_ref()
                .is_some_and(|d| !d.as_str().starts_with("sha256:"))
        {
            return Err(protocol_error("invalid Self commit projection"));
        }
        if let Self::Full { event, .. } = self {
            if event.event_id != commit.event_id
                || event.stream_ref()? != commit.stream_ref
                || event
                    .kind
                    .requires_authority_signature(&serde_json::to_value(&event.payload)?, None)
            {
                return Err(protocol_error(
                    "Self event requires a matching stream and any mandatory authority proof",
                ));
            }
        }
        Ok(())
    }
}

/// Closed event and control payloads. Only Self subscriptions may carry
/// the read projection. Peer and audit contracts retain the original type.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CommittedEventSubscribeFramePayload {
    CommittedEvent(Box<CommittedEventView>),
    Projection(Box<SelfReadEvent>),
    EpochRotation(EpochRotationPayload),
    Quarantined(QuarantinedPayload),
}

/// Original authority proof of the final commitment in one continuous segment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchoredStreamCommit {
    pub stream_ref: StreamRef,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub stream_position: u64,
    pub commit_id: arkret_wire::StreamCommitId,
    pub signature: arkret_wire::DetachedObjectSignature,
}

impl From<&arkret_wire::StreamCommit> for AnchoredStreamCommit {
    fn from(commit: &arkret_wire::StreamCommit) -> Self {
        Self {
            stream_ref: commit.stream_ref.clone(),
            governance_generation: commit.governance_generation,
            stream_position: commit.stream_position,
            commit_id: commit.commit_id.clone(),
            signature: commit.signature.clone(),
        }
    }
}

impl From<&arkret_wire::StreamCommit> for SelfReadCommit {
    fn from(c: &arkret_wire::StreamCommit) -> Self {
        Self {
            event_id: c.event_ref.clone(),
            commit_id: c.commit_id.clone(),
            stream_ref: c.stream_ref.clone(),
            stream_position: c.stream_position,
            previous_commit_id: c.previous_commit_ref.clone(),
            governance_generation: c.governance_generation,
            authority_ref: c.authority_ref.clone(),
            committed_at: c.committed_at,
            producer_signer_fact_digest: c.producer_signer_fact_digest.clone(),
        }
    }
}

impl SelfReadCommit {
    /// Reattach only the original matching endpoint signature. This verifies
    /// the content address; authentication remains with the authority verifier.
    pub fn signed_terminal(
        &self,
        anchor: &AnchoredStreamCommit,
    ) -> Result<arkret_wire::StreamCommit> {
        if self.stream_ref != anchor.stream_ref
            || self.stream_position != anchor.stream_position
            || self.governance_generation != anchor.governance_generation
            || self.commit_id != anchor.commit_id
        {
            return Err(protocol_error(
                "segment tail does not match delivered commitment",
            ));
        }
        let original = arkret_wire::StreamCommit {
            event_ref: self.event_id.clone(),
            commit_id: self.commit_id.clone(),
            stream_ref: self.stream_ref.clone(),
            stream_position: self.stream_position,
            previous_commit_ref: self.previous_commit_id.clone(),
            governance_generation: self.governance_generation,
            authority_ref: self.authority_ref.clone(),
            committed_at: self.committed_at,
            producer_signer_fact_digest: self.producer_signer_fact_digest.clone(),
            signature: anchor.signature.clone(),
        };
        original.validate_content_address()?;
        Ok(original)
    }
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
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub anchored_stream_commits: Option<Vec<AnchoredStreamCommit>>,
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
        if let Some(anchors) = &self.anchored_stream_commits {
            let mut seen = std::collections::BTreeSet::new();
            if !matches!(
                self.kind,
                CommittedEventSubscribeFrameKind::Checkpoint
                    | CommittedEventSubscribeFrameKind::CatchupComplete
            ) || self.stream_heads.is_some()
                || !(1..=64).contains(&anchors.len())
                || anchors.iter().any(|a| {
                    a.stream_position > 9_007_199_254_740_991
                        || !seen.insert((&a.stream_ref, a.stream_position))
                })
            {
                return Err(protocol_error("invalid signed segment boundary"));
            }
        }
        let has_stream = self.stream_ref.is_some();
        let has_cursor = self.cursor.is_some();
        let has_reconnect = self.reconnect_after_ms.is_some();
        let payload_shape = match &self.payload {
            None => PayloadShape::Absent,
            Some(
                CommittedEventSubscribeFramePayload::CommittedEvent(_)
                | CommittedEventSubscribeFramePayload::Projection(_),
            ) => PayloadShape::CommittedEvent,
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

        if let Some(CommittedEventSubscribeFramePayload::Projection(view)) = &self.payload {
            view.validate_shape()?;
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

    /// Use this before accepting a projection into a continuity index.
    /// A signed-only subscription must reject projections even when well formed.
    pub fn read_projection(&self, signatures_requested: bool) -> Result<Option<&SelfReadEvent>> {
        let Some(CommittedEventSubscribeFramePayload::Projection(row)) = &self.payload else {
            return Ok(None);
        };
        if signatures_requested {
            return Err(protocol_error("requested original missing"));
        }
        self.validate()?;
        row.commit().validate_content_address()?;
        Ok(Some(row))
    }

    /// Only signed originals can be returned here.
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
    require_originals: bool,
    segments: Vec<Segment>,

    catchup_complete_seen: bool,
    resume_cursor: Option<String>,
    terminal: Option<CommittedEventSubscribeFrameKind>,
    rejected: bool,
}

#[derive(Clone, Debug)]
struct Segment {
    terminal: SelfReadCommit,
    signature: Option<arkret_wire::DetachedObjectSignature>,
    omitted: bool,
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
            require_originals: false,
            segments: Vec::new(),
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

    pub fn require_originals(mut self, required: bool) -> Self {
        self.require_originals = required;
        self
    }

    /// Transport-level verification under the authenticated Station trust
    /// model. Independent auditors use push_with_verifier for original proofs.
    pub fn push(
        &mut self,
        frame: &CommittedEventSubscribeFrame,
    ) -> std::result::Result<(), CommittedEventStreamTraceError> {
        self.push_with_verifier(frame, |_| Ok(()))
    }

    fn observe_segments(
        &mut self,
        frame: &CommittedEventSubscribeFrame,
        verify: &mut impl FnMut(&arkret_wire::StreamCommit) -> Result<()>,
    ) -> Result<()> {
        use CommittedEventSubscribeFrameKind as Kind;
        use CommittedEventSubscribeFramePayload as Payload;
        if matches!(frame.kind, Kind::Checkpoint | Kind::CatchupComplete) {
            let mut anchors = frame.anchored_stream_commits.iter().flatten();
            for segment in self.segments.iter().filter(|s| s.omitted) {
                let anchor = anchors
                    .next()
                    .ok_or_else(|| protocol_error("missing segment signature"))?;
                if segment
                    .signature
                    .as_ref()
                    .is_some_and(|signature| signature != &anchor.signature)
                {
                    return Err(protocol_error("segment changed a delivered signature"));
                }
                let original = segment.terminal.signed_terminal(anchor)?;
                verify(&original)?;
            }
            if anchors.next().is_some() {
                return Err(protocol_error("unexpected segment signature"));
            }
            self.segments.clear();
            return Ok(());
        }
        let (terminal, signature) = match &frame.payload {
            Some(Payload::CommittedEvent(view)) => {
                let commit = view.commit();
                commit.validate_content_address()?;
                verify(commit)?;
                (SelfReadCommit::from(commit), Some(commit.signature.clone()))
            }
            Some(Payload::Projection(view)) if !self.require_originals => {
                view.commit().validate_content_address()?;
                (view.commit().clone(), None)
            }
            Some(Payload::Projection(_)) => {
                return Err(protocol_error("missing requested original"));
            }
            _ => return Ok(()),
        };
        if self
            .selected
            .as_ref()
            .is_some_and(|s| !s.is_empty() && !s.contains(&terminal.stream_ref))
        {
            return Err(protocol_error("unselected stream"));
        }
        let mut omitted = signature.is_none();
        if let Some(index) = self
            .segments
            .iter()
            .rposition(|s| s.terminal.stream_ref == terminal.stream_ref)
        {
            let prior = &self.segments[index].terminal;
            if terminal.stream_position != prior.stream_position + 1
                || terminal.previous_commit_id.as_ref() != Some(&prior.commit_id)
            {
                return Err(protocol_error("discontinuous stream segment"));
            }
            if prior.governance_generation == terminal.governance_generation {
                omitted |= self.segments.remove(index).omitted;
            }
        }
        // Moving a continued segment to the back preserves terminal delivery
        // order even when two streams interleave.
        self.segments.push(Segment {
            terminal,
            signature,
            omitted,
        });
        Ok(())
    }

    pub fn push_with_verifier(
        &mut self,
        frame: &CommittedEventSubscribeFrame,
        mut verify: impl FnMut(&arkret_wire::StreamCommit) -> Result<()>,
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
            || self.observe_segments(frame, &mut verify).is_err()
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
            | CommittedEventSubscribeFrameKind::CatchupComplete => {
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

#[cfg(test)]
mod projection_tests {
    use super::*;
    #[test]
    fn self_projection_is_never_an_original() {
        let mut raw = serde_json::json!({"kind": "committed_event", "payload": {"commit": {"authority_ref": "ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD", "commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4", "committed_at": "2026-09-20T00:00:00.000Z", "event_id": "ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD", "governance_generation": "1", "previous_commit_id": null, "stream_position": 0, "stream_ref": {"kind": "realm", "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"}}, "event_disclosure": {"status": "withheld"}}});
        let frame: CommittedEventSubscribeFrame = serde_json::from_value(raw.clone()).unwrap();
        frame.validate().unwrap();
        assert_eq!(serde_json::to_value(&frame).unwrap(), raw);
        assert!(frame.committed_event().is_none());
        assert!(frame.read_projection(true).is_err());
        let mut basis = raw["payload"]["commit"].clone();
        basis.as_object_mut().unwrap().remove("commit_id");
        let bytes = arkret_canonical::canonical::canonical_json_bytes(&basis).unwrap();
        raw["payload"]["commit"]["commit_id"] =
            serde_json::json!(arkret_wire::StreamCommitId::from_digest(
                arkret_canonical::canonical::sha256_bytes(bytes)
            ));
        let checked: CommittedEventSubscribeFrame = serde_json::from_value(raw.clone()).unwrap();
        assert!(checked.read_projection(false).unwrap().is_some());
        assert!(checked.read_projection(true).is_err());
        verify_checkpoint_boundaries(&checked);
        raw["payload"]["commit"]["governance_generation"] = serde_json::json!("4");
        let changed: CommittedEventSubscribeFrame = serde_json::from_value(raw.clone()).unwrap();
        assert!(changed.read_projection(false).is_err());
        raw["payload"]["commit"]["signature"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<CommittedEventSubscribeFrame>(raw).is_err());
    }

    fn verify_checkpoint_boundaries(checked: &CommittedEventSubscribeFrame) {
        let commit = checked.read_projection(false).unwrap().unwrap().commit();
        let original=AnchoredStreamCommit {
            stream_ref:commit.stream_ref.clone(),
            governance_generation:commit.governance_generation,
            stream_position:commit.stream_position,
            commit_id:commit.commit_id.clone(),
            signature:serde_json::from_value(serde_json::json!({
                "verification_method":"did:web:example.org#sign",
                "created_at":"2026-09-20T00:00:00.000Z",
                "signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            })).unwrap(),
        };
        let mut checkpoint: CommittedEventSubscribeFrame =
            serde_json::from_value(serde_json::json!({
                "kind":"checkpoint","cursor":"ak:cursor:YWJj"
            }))
            .unwrap();
        let start = || CommittedEventStreamTrace::new(false, Some("ak:cursor:ZGVm".into()));
        assert!(start().require_originals(true).push(checked).is_err());
        let mut waiting = start();
        waiting.push(checked).unwrap();
        assert!(waiting.clone().finish().is_err());
        assert!(waiting.clone().push(checked).is_err());
        assert!(waiting.clone().push(&checkpoint).is_err());
        checkpoint.anchored_stream_commits = Some(vec![original.clone(), original.clone()]);
        assert!(checkpoint.validate().is_err());
        checkpoint.anchored_stream_commits = Some(vec![original.clone()]);
        assert!(start().push(&checkpoint).is_err());
        let mut invalid = waiting.clone();
        assert!(
            invalid
                .push_with_verifier(&checkpoint, |_| Err(protocol_error("unverified authority")))
                .is_err()
        );
        assert_eq!(invalid.resume_cursor(), Some("ak:cursor:ZGVm"));
        let mut wrong = checkpoint.clone();
        wrong.anchored_stream_commits.as_mut().unwrap()[0].governance_generation += 1;
        assert!(waiting.clone().push(&wrong).is_err());
        let mut verified = false;
        waiting
            .push_with_verifier(&checkpoint, |tail| {
                assert_eq!(&AnchoredStreamCommit::from(tail), &original);
                verified = true;
                Ok(())
            })
            .unwrap();
        assert!(verified);
        assert_eq!(waiting.resume_cursor(), checkpoint.cursor.as_deref());
        waiting.finish().unwrap();
    }
}
