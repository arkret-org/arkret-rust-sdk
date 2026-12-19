//! `ak.profile.binding.websocket.v1` application frames.
//!
//! Counterpart of `websocket-frame.schema.json`: one closed union of server
//! frames and one of client frames. The connection-level primitives — profile
//! constants, the DPoP challenge shapes, the transport error body and the close
//! codes — live in [`arkret_wire::websocket_binding`]; this module owns the
//! frames, because their `data` and `control` payloads are the canonical
//! account, events and Signal frames.
//!
//! The socket is a **delivery rail only**. It multiplexes channels, it does not
//! own durable coordinates: an account frame keeps the account subscribe
//! cursor, an events frame keeps its own per-subscription cursor and
//! `realm_id`, and durable stream continuity is always
//! [`arkret_wire::StreamRef`] plus `stream_position`. Nothing on this
//! rail expresses a Realm-global position, and `channel_id` is a per-connection
//! multiplexing handle with no protocol meaning outside the socket.

use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_wire::cursor::validate_stream_cursor;
use arkret_wire::websocket_binding::{
    WEBSOCKET_HARD_MAX_FRAME_BYTES, WebSocketCloseCode, validate_websocket_channel_id,
    validate_websocket_opaque_id, validate_websocket_ping_id, validate_websocket_session_grant,
};
use arkret_wire::{
    ActorId, Result, StreamRef, WebSocketOperationId, WebSocketTransportError, WireError,
};
use serde::{Deserialize, Serialize};

use crate::SignalStreamFrame;

/// Failure at the WebSocket message ingress boundary. The close code is
/// selected before JSON parsing so an oversize message always closes as 1009.
#[derive(Clone, Debug)]
pub struct WebSocketIngressFailure {
    pub close_code: Option<WebSocketCloseCode>,
    pub message: String,
}

/// Bounded, direction-aware decoder for one complete WebSocket text message.
/// The transport must call `accepts_accumulated` while assembling fragments.
#[derive(Clone, Copy, Debug)]
pub struct WebSocketFrameIngress {
    effective_max_bytes: usize,
}

/// Server ingress preserves selector refusals before decoding parameters.
/// It is a local decoding result, never another application-frame schema.
#[derive(Clone, Debug)]
pub enum WebSocketClientIngress {
    Frame(WebSocketClientFrame),
    SelectorRefused {
        channel_id: String,
        error: WebSocketTransportError,
    },
}

/// Transport decision after a socket closes or its upgrade fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebSocketTransportAction {
    RetryWebSocket { after_ms: u32 },
    FallbackHttp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebSocketUpgradeFailure {
    UpgradeStatusNotSwitchingProtocols,
    SubprotocolNotSelected,
    ProxyBlocked,
}

/// §8.1 bounded reconnect policy. `welcomed` marks a successfully
/// authenticated socket, which resets the consecutive pre-welcome budget.
#[derive(Clone, Debug, Default)]
pub struct WebSocketReconnectPolicy {
    welcomed: bool,
    prewelcome_failures: u8,
    policy_retry_used: bool,
}

impl WebSocketReconnectPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn welcomed(&mut self) {
        self.welcomed = true;
        self.prewelcome_failures = 0;
    }

    pub fn on_handshake_failure(
        &mut self,
        _failure: WebSocketUpgradeFailure,
    ) -> WebSocketTransportAction {
        WebSocketTransportAction::FallbackHttp
    }

    pub fn on_close(
        &mut self,
        code: WebSocketCloseCode,
        reconnect_after_ms: Option<u32>,
    ) -> WebSocketTransportAction {
        if code.forces_http_fallback() {
            return WebSocketTransportAction::FallbackHttp;
        }
        match code {
            WebSocketCloseCode::PolicyViolation if !self.policy_retry_used => {
                self.policy_retry_used = true;
                WebSocketTransportAction::RetryWebSocket { after_ms: 0 }
            }
            WebSocketCloseCode::PolicyViolation => WebSocketTransportAction::FallbackHttp,
            WebSocketCloseCode::GoingAway | WebSocketCloseCode::ServiceRestart => {
                if !self.welcomed {
                    self.prewelcome_failures = self.prewelcome_failures.saturating_add(1);
                    if self.prewelcome_failures >= 3 {
                        return WebSocketTransportAction::FallbackHttp;
                    }
                }
                self.welcomed = false;
                WebSocketTransportAction::RetryWebSocket {
                    after_ms: reconnect_after_ms.unwrap_or(0),
                }
            }
            _ => WebSocketTransportAction::FallbackHttp,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebSocketConsumerOwner {
    WebSocket,
    Http,
}

/// Exclusive owner switch for account/events/signal consumers. A switch can
/// occur only after the old socket and its channels stop and durable cursors
/// have been persisted.
#[derive(Clone, Debug, Default)]
pub struct WebSocketConsumerTransition {
    owner: Option<WebSocketConsumerOwner>,
    stopped: bool,
    cursors_persisted: bool,
}

impl WebSocketConsumerTransition {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn owner(&self) -> Option<WebSocketConsumerOwner> {
        self.owner
    }

    pub fn start(&mut self, owner: WebSocketConsumerOwner) -> Result<()> {
        if self.owner.is_some() {
            return Err(protocol_error("a consumer already owns the stream"));
        }
        self.owner = Some(owner);
        self.stopped = false;
        self.cursors_persisted = false;
        Ok(())
    }

    pub fn stop(&mut self) {
        self.stopped = true;
    }

    pub fn persist_cursors(&mut self) {
        self.cursors_persisted = true;
    }

    pub fn switch_to(&mut self, owner: WebSocketConsumerOwner) -> Result<()> {
        if !self.stopped || !self.cursors_persisted {
            return Err(protocol_error(
                "consumer switch requires old owner stop and durable cursor persistence",
            ));
        }
        self.owner = Some(owner);
        self.stopped = false;
        self.cursors_persisted = false;
        Ok(())
    }
}

impl WebSocketFrameIngress {
    pub fn new(discovery_max_frame_bytes: u32, welcome_max_frame_bytes: Option<u32>) -> Self {
        let effective_max_bytes = usize::try_from(discovery_max_frame_bytes)
            .unwrap_or(WEBSOCKET_HARD_MAX_FRAME_BYTES)
            .min(
                welcome_max_frame_bytes
                    .map_or(WEBSOCKET_HARD_MAX_FRAME_BYTES, |value| value as usize),
            )
            .min(WEBSOCKET_HARD_MAX_FRAME_BYTES);
        Self {
            effective_max_bytes,
        }
    }

    pub const fn accepts_accumulated(&self, bytes: usize) -> bool {
        bytes <= self.effective_max_bytes
    }

    pub fn reject_binary_message(&self) -> WebSocketIngressFailure {
        WebSocketIngressFailure {
            close_code: Some(WebSocketCloseCode::ProtocolError),
            message: "binary WebSocket messages are forbidden".to_owned(),
        }
    }

    fn decode<T: for<'de> Deserialize<'de>>(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<T, WebSocketIngressFailure> {
        if !self.accepts_accumulated(bytes.len()) {
            return Err(WebSocketIngressFailure {
                close_code: Some(WebSocketCloseCode::MessageTooBig),
                message: "WebSocket text message exceeds the effective byte limit".to_owned(),
            });
        }
        let value = arkret_canonical::parse_json_rejecting_duplicate_keys_within(
            bytes,
            self.effective_max_bytes,
        )
        .map_err(|error| WebSocketIngressFailure {
            close_code: Some(WebSocketCloseCode::ProtocolError),
            message: format!("WebSocket text message is not strict JSON: {error}"),
        })?;
        serde_json::from_value(value).map_err(|error| WebSocketIngressFailure {
            close_code: Some(WebSocketCloseCode::ProtocolError),
            message: format!("WebSocket frame violates its direction schema: {error}"),
        })
    }

    pub fn decode_client_frame(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<WebSocketClientFrame, WebSocketIngressFailure> {
        let frame: WebSocketClientFrame = self.decode(bytes)?;
        frame.validate().map_err(|error| WebSocketIngressFailure {
            close_code: Some(WebSocketCloseCode::ProtocolError),
            message: error.to_string(),
        })?;
        Ok(frame)
    }

    /// Apply §5's operation-selector precedence without relaxing the closed
    /// shape or duplicate-key/byte gates of the normal direction decoder.
    pub fn decode_server_ingress(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<WebSocketClientIngress, WebSocketIngressFailure> {
        let value: serde_json::Value = self.decode(bytes)?;
        let protocol = |message: &str| WebSocketIngressFailure {
            close_code: Some(WebSocketCloseCode::ProtocolError),
            message: message.to_owned(),
        };
        if value.get("kind").and_then(serde_json::Value::as_str) == Some("open") {
            let object = value
                .as_object()
                .ok_or_else(|| protocol("open must be an object"))?;
            if object.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "kind" | "channel_id" | "operation_id" | "parameters"
                )
            }) {
                return Err(protocol("open has an unknown field"));
            }
            let channel_id = object
                .get("channel_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| protocol("open requires channel_id"))?;
            validate_websocket_channel_id(channel_id)
                .map_err(|_| protocol("invalid channel_id"))?;
            let refusal = |code| {
                Ok(WebSocketClientIngress::SelectorRefused {
                    channel_id: channel_id.to_owned(),
                    error: WebSocketTransportError::new(
                        code,
                        "operation selector is not available for this channel",
                    ),
                })
            };
            let Some(selector) = object.get("operation_id") else {
                return refusal(arkret_wire::ErrorCode::OperationSelectorRequired);
            };
            let selector = selector
                .as_str()
                .ok_or_else(|| protocol("operation selector must be a string"))?;
            // Exact registered selectors on another operation family and
            // canonical unknown versions are channel failures. Aliases and
            // malformed registry names are connection protocol failures.
            let parts = selector.split('.').collect::<Vec<_>>();
            let canonical = parts.len() >= 4
                && parts[0] == "ak"
                && parts[..parts.len() - 1].iter().all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                })
                && parts.last().is_some_and(|part| {
                    part.strip_prefix('v').is_some_and(|version| {
                        !version.is_empty()
                            && !version.starts_with('0')
                            && version.bytes().all(|b| b.is_ascii_digit())
                    })
                });
            if !canonical {
                return Err(protocol("operation selector is not canonical"));
            }
            if WebSocketOperationId::from_wire(selector).is_none() {
                return refusal(arkret_wire::ErrorCode::UnsupportedOperationVersion);
            }
        }
        let frame: WebSocketClientFrame = serde_json::from_value(value)
            .map_err(|_| protocol("client frame violates its closed schema"))?;
        frame
            .validate()
            .map_err(|_| protocol("client frame violates its field constraints"))?;
        Ok(WebSocketClientIngress::Frame(frame))
    }

    pub fn decode_server_frame(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<WebSocketServerFrame, WebSocketIngressFailure> {
        self.decode_server_frame_for_channels(bytes, |_| None)
    }

    /// Shared control shapes have no operation discriminator. The opened
    /// channel, rather than untagged union order, selects their closed schema.
    pub fn decode_server_frame_for_channels(
        &self,
        bytes: &[u8],
        operation_for: impl Fn(&str) -> Option<WebSocketOperationId>,
    ) -> std::result::Result<WebSocketServerFrame, WebSocketIngressFailure> {
        let value: serde_json::Value = self.decode(bytes)?;
        let protocol = |error: serde_json::Error| WebSocketIngressFailure {
            close_code: Some(WebSocketCloseCode::ProtocolError),
            message: format!("WebSocket payload violates its channel operation schema: {error}"),
        };
        let mut frame: WebSocketServerFrame =
            serde_json::from_value(value.clone()).map_err(protocol)?;
        if let Some(operation) = frame.channel_id().and_then(operation_for) {
            let payload = value
                .get("payload")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            match &mut frame {
                WebSocketServerFrame::Data { payload: slot, .. } => {
                    *slot = match operation {
                        WebSocketOperationId::AccountStreamSubscribe => {
                            WebSocketDataPayload::Account(Box::new(
                                serde_json::from_value(payload).map_err(protocol)?,
                            ))
                        }
                        WebSocketOperationId::CommittedEventStreamSubscribe => {
                            WebSocketDataPayload::Events(Box::new(
                                serde_json::from_value(payload).map_err(protocol)?,
                            ))
                        }
                        WebSocketOperationId::SignalStreamSubscribe => {
                            if !matches!(slot, WebSocketDataPayload::Signal(_)) {
                                return Err(protocol(serde::de::Error::custom(
                                    "expected signal data",
                                )));
                            }
                            slot.clone()
                        }
                    };
                }
                WebSocketServerFrame::ChannelControl { payload: slot, .. } => {
                    *slot = match operation {
                        WebSocketOperationId::AccountStreamSubscribe => {
                            WebSocketChannelControlPayload::Account(Box::new(
                                serde_json::from_value(payload).map_err(protocol)?,
                            ))
                        }
                        WebSocketOperationId::CommittedEventStreamSubscribe => {
                            WebSocketChannelControlPayload::Events(Box::new(
                                serde_json::from_value(payload).map_err(protocol)?,
                            ))
                        }
                        WebSocketOperationId::SignalStreamSubscribe => {
                            WebSocketChannelControlPayload::Signal(Box::new(
                                serde_json::from_value(payload).map_err(protocol)?,
                            ))
                        }
                    };
                }
                _ => {}
            }
        }
        frame.validate().map_err(|error| WebSocketIngressFailure {
            close_code: Some(WebSocketCloseCode::ProtocolError),
            message: error.to_string(),
        })?;
        Ok(frame)
    }

    pub fn encode<T: Serialize>(&self, frame: &T) -> Result<String> {
        Ok(serde_json::to_string(frame)?)
    }
}

use crate::string_marker;
use crate::sync_frames::account_subscribe::{
    AccountFilter, AccountSubscribeFrame, AccountSubscribeFrameKind, RealmListParameters,
};
use crate::sync_frames::committed_event_subscribe::{
    CommittedEventSubscribeFrame, CommittedEventSubscribeFrameKind,
};

/// Ceiling on either `events` open-parameter selector array.
pub const WEBSOCKET_MAX_SELECTOR_ITEMS: usize = 256;
/// Ceiling on a connection drain `reason`.
pub const WEBSOCKET_MAX_DRAIN_REASON_CHARS: usize = 128;
/// Ceiling on a connection drain `reconnect_after_ms`.
pub const WEBSOCKET_MAX_DRAIN_RECONNECT_AFTER_MS: u32 = 300_000;

fn protocol_error(message: impl Into<String>) -> WireError {
    WireError::Protocol(message.into())
}

string_marker!(WebSocketChannelScope, Channel, "channel");
string_marker!(WebSocketConnectionScope, Connection, "connection");
string_marker!(WebSocketDrainMarker, Drain, "drain");

/// Which half of the connection a `control` or `error` frame addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebSocketFrameScope {
    Channel,
    Connection,
}

/// Why a client closed one channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebSocketCloseReason {
    ClientRequest,
    TransportSwitch,
}

/// Why the server closed one channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebSocketClosedReason {
    Completed,
    ClientRequest,
    Error,
    Drain,
    Unauthorized,
}

/// The only reason the server may demand re-authentication mid-connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebSocketReauthReason {
    GrantExpiring,
}

/// Open parameters for the account channel.
///
/// `wait_for` is the long-poll variant: the server holds the channel until the
/// account stream reaches that cursor. `replace_filter` rewrites the live
/// filter and therefore requires both `after` and an explicit `filter` —
/// replacing a filter without restating the position would silently change
/// which frames the cursor means.
// Field declaration order is byte-for-byte the `properties` order of
// `websocket-frame.schema.json#/$defs/account_open_parameters`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketAccountOpenParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "catchup_requested")]
    pub catchup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<AccountFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_list_parameters: Option<RealmListParameters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "filter_replaced")]
    pub replace_filter: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_authority_signatures: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_for: Option<String>,
}

impl WebSocketAccountOpenParameters {
    pub fn validate(&self) -> Result<()> {
        if let Some(after) = &self.after {
            validate_stream_cursor(after, "account open after")?;
        }
        if let Some(wait_for) = &self.wait_for {
            validate_stream_cursor(wait_for, "account open wait_for")?;
        }
        if let Some(filter) = &self.filter {
            filter.validate()?;
        }
        if let Some(realm_list) = &self.realm_list_parameters {
            realm_list.validate()?;
        }
        if self.replace_filter == Some(true) && (self.after.is_none() || self.filter.is_none()) {
            return Err(protocol_error(
                "replace_filter requires after and an explicit filter",
            ));
        }
        Ok(())
    }
}

/// Open parameters for the events channel.
///
/// At least one selector array must be present: an unscoped Event channel has
/// no authorization to evaluate.
// Field declaration order is byte-for-byte the `properties` order of
// `websocket-frame.schema.json#/$defs/events_open_parameters`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketEventsOpenParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_refs: Option<Vec<StreamRef>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_ids: Option<Vec<ActorId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "catchup_requested")]
    pub catchup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_authority_signatures: Option<bool>,
}

impl WebSocketEventsOpenParameters {
    pub fn validate(&self) -> Result<()> {
        let streams = self.stream_refs.as_deref().unwrap_or_default();
        let actors = self.actor_ids.as_deref().unwrap_or_default();
        if streams.is_empty() && actors.is_empty() {
            return Err(protocol_error(
                "events channel requires stream_refs or actor_ids",
            ));
        }
        if streams.len() > 64
            || self.stream_refs.as_ref().is_some_and(Vec::is_empty)
            || self.actor_ids.as_ref().is_some_and(Vec::is_empty)
            || actors.len() > WEBSOCKET_MAX_SELECTOR_ITEMS
        {
            return Err(protocol_error(
                "events channel requires 1..=64 streams or at most 256 actors",
            ));
        }
        if streams.iter().collect::<BTreeSet<_>>().len() != streams.len() {
            return Err(protocol_error("events channel stream_refs repeat a stream"));
        }
        let mut seen = BTreeSet::new();
        for actor_id in actors {
            if !seen.insert(arkret_canonical::canonical_json_bytes(actor_id)?) {
                return Err(protocol_error("events channel actor_ids repeat an actor"));
            }
        }
        if let Some(after) = &self.after {
            validate_stream_cursor(after, "events open after")?;
        }
        Ok(())
    }
}

/// Open parameters for the Signal channel: closed and empty by schema.
///
/// Signals are momentary and cursorless, so there is nothing to parameterise;
/// the empty object is the whole contract and any member is a violation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketSignalOpenParameters {}

/// The `parameters` member, selected by the channel's `operation_id`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WebSocketOpenParameters {
    Account(WebSocketAccountOpenParameters),
    Events(WebSocketEventsOpenParameters),
    Signal(WebSocketSignalOpenParameters),
}

impl WebSocketOpenParameters {
    /// Decode the `parameters` member of an `open` frame under the shape its
    /// sibling `operation_id` selects.
    ///
    /// The three shapes overlap on the wire -- `{}` satisfies the Signal shape
    /// and equally the all-optional branch of the account shape -- so the
    /// operation is the only discriminator, exactly as
    /// `websocket-frame.schema.json` pins one `operation_id` const per `open`
    /// branch.
    pub fn from_value_for(
        operation_id: WebSocketOperationId,
        value: serde_json::Value,
    ) -> serde_json::Result<Self> {
        Ok(match operation_id {
            WebSocketOperationId::AccountStreamSubscribe => {
                Self::Account(serde_json::from_value(value)?)
            }
            WebSocketOperationId::CommittedEventStreamSubscribe => {
                Self::Events(serde_json::from_value(value)?)
            }
            WebSocketOperationId::SignalStreamSubscribe => {
                Self::Signal(serde_json::from_value(value)?)
            }
        })
    }

    /// Parameters and operation must agree: opening the events channel with
    /// account parameters would authorize one thing and deliver another.
    pub fn validate_for(&self, operation_id: WebSocketOperationId) -> Result<()> {
        match (self, operation_id) {
            (Self::Account(parameters), WebSocketOperationId::AccountStreamSubscribe) => {
                parameters.validate()
            }
            (Self::Events(parameters), WebSocketOperationId::CommittedEventStreamSubscribe) => {
                parameters.validate()
            }
            (Self::Signal(_), WebSocketOperationId::SignalStreamSubscribe) => Ok(()),
            _ => Err(protocol_error(
                "websocket open parameters do not match the channel operation",
            )),
        }
    }
}

/// The `data` frame payload: one positional frame of the channel's operation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WebSocketDataPayload {
    Account(Box<AccountSubscribeFrame>),
    Events(Box<CommittedEventSubscribeFrame>),
    Signal(Box<SignalStreamFrame>),
}

impl WebSocketDataPayload {
    /// A `data` frame carries only the positional kind of its rail: an account
    /// `delta`, an events `event`, or a Signal `signal`. Every other kind is a
    /// control frame and must travel as `control`, or a client counting data
    /// frames would count heartbeats as history.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Account(frame) => {
                frame.validate()?;
                if frame.kind != AccountSubscribeFrameKind::Delta {
                    return Err(protocol_error("account data payload must be a delta frame"));
                }
            }
            Self::Events(frame) => {
                frame.validate()?;
                if frame.kind != CommittedEventSubscribeFrameKind::CommittedEvent {
                    return Err(protocol_error("events data payload must be an event frame"));
                }
            }
            Self::Signal(frame) => {
                frame.validate()?;
                if !matches!(frame.as_ref(), SignalStreamFrame::Signal { .. }) {
                    return Err(protocol_error("signal data payload must be a signal frame"));
                }
            }
        }
        Ok(())
    }
}

/// The channel-scoped `control` payload: any non-positional frame of the rail.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WebSocketChannelHeartbeat {
    Heartbeat,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WebSocketChannelControlPayload {
    /// All three rails encode a heartbeat as the same closed object. Decode it
    /// before the rail-specific variants so untagged matching cannot assign
    /// the Signal heartbeat to the Account operation.
    Heartbeat(WebSocketChannelHeartbeat),
    Account(Box<AccountSubscribeFrame>),
    Events(Box<CommittedEventSubscribeFrame>),
    Signal(Box<SignalStreamFrame>),
}

impl WebSocketChannelControlPayload {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Heartbeat(_) => {}
            Self::Account(frame) => {
                frame.validate()?;
                if frame.kind == AccountSubscribeFrameKind::Delta {
                    return Err(protocol_error(
                        "account delta is data, not a control payload",
                    ));
                }
            }
            Self::Events(frame) => {
                frame.validate()?;
                if frame.kind == CommittedEventSubscribeFrameKind::CommittedEvent {
                    return Err(protocol_error(
                        "events event is data, not a control payload",
                    ));
                }
            }
            Self::Signal(frame) => {
                frame.validate()?;
                if matches!(frame.as_ref(), SignalStreamFrame::Signal { .. }) {
                    return Err(protocol_error("signal is data, not a control payload"));
                }
            }
        }
        Ok(())
    }

    /// True for a payload after which the channel is finished.
    pub fn is_terminal(&self) -> bool {
        match self {
            Self::Heartbeat(_) => false,
            Self::Account(frame) => matches!(
                frame.kind,
                AccountSubscribeFrameKind::Dropped
                    | AccountSubscribeFrameKind::ResyncRequired
                    | AccountSubscribeFrameKind::Unauthorized
            ),
            Self::Events(frame) => frame.is_terminal(),
            Self::Signal(frame) => matches!(
                frame.as_ref(),
                SignalStreamFrame::Drain { .. } | SignalStreamFrame::Unauthorized { .. }
            ),
        }
    }
}

/// The connection-scoped `control` payload: the server is draining the socket.
// Field declaration order is byte-for-byte the `properties` order of
// `websocket-frame.schema.json#/$defs/connection_drain_payload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketConnectionDrainPayload {
    pub kind: WebSocketDrainMarker,
    pub reconnect_after_ms: u32,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub close_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
}

impl WebSocketConnectionDrainPayload {
    pub fn validate(&self) -> Result<()> {
        if self.reconnect_after_ms > WEBSOCKET_MAX_DRAIN_RECONNECT_AFTER_MS {
            return Err(protocol_error(
                "websocket drain reconnect_after_ms must be <= 300000",
            ));
        }
        if self.reason.as_ref().is_some_and(|reason| {
            reason.is_empty() || reason.chars().count() > WEBSOCKET_MAX_DRAIN_REASON_CHARS
        }) {
            return Err(protocol_error(
                "websocket drain reason must be 1..=128 code points",
            ));
        }
        Ok(())
    }
}

/// Connection limits the server advertises in `welcome`.
///
/// They are the server's authoritative budget; a client that ignores them is
/// closed rather than throttled, so they are carried as required members.
// Field declaration order is byte-for-byte the `properties` order of
// `websocket-frame.schema.json#/$defs/welcome` after `connection_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketConnectionLimits {
    pub max_frame_bytes: u32,
    pub max_channel_count: u32,
    pub max_connection_pending_bytes: u64,
    pub max_channel_pending_bytes: u64,
    pub max_connection_pending_frame_count: u32,
    pub max_channel_pending_frame_count: u32,
    pub heartbeat_interval_ms: u32,
}

impl WebSocketConnectionLimits {
    pub fn validate(&self) -> Result<()> {
        for (field, value, low, high) in [
            (
                "max_frame_bytes",
                u64::from(self.max_frame_bytes),
                1024,
                1_048_576,
            ),
            (
                "max_channel_count",
                u64::from(self.max_channel_count),
                1,
                256,
            ),
            (
                "max_connection_pending_bytes",
                self.max_connection_pending_bytes,
                1024,
                67_108_864,
            ),
            (
                "max_channel_pending_bytes",
                self.max_channel_pending_bytes,
                1024,
                16_777_216,
            ),
            (
                "max_connection_pending_frame_count",
                u64::from(self.max_connection_pending_frame_count),
                1,
                65_536,
            ),
            (
                "max_channel_pending_frame_count",
                u64::from(self.max_channel_pending_frame_count),
                1,
                16_384,
            ),
            (
                "heartbeat_interval_ms",
                u64::from(self.heartbeat_interval_ms),
                1_000,
                300_000,
            ),
        ] {
            if !(low..=high).contains(&value) {
                return Err(protocol_error(format!(
                    "websocket welcome {field} must be {low}..={high}"
                )));
            }
        }
        Ok(())
    }
}

/// One frame the server may send.
// Variant order is the `server_frame` `oneOf` order of
// `websocket-frame.schema.json`.
//
// The wire format lives on `ServerFrameWire` below rather than on a derive
// here: `control` and `error` each tag two schema shapes, and an internally
// tagged derive resolves a tag to exactly one variant, which left every
// connection-scoped control and error frame undecodable. Keeping the four
// scoped variants public means callers still match on the scope directly.
#[derive(Clone, Debug)]
pub enum WebSocketServerFrame {
    Challenge {
        connection_id: String,
        nonce: String,
        expires_at: Timestamp,
    },
    Welcome {
        limits: WebSocketConnectionLimits,
        authentication_expires_at: Timestamp,
    },
    Opened {
        channel_id: String,
    },
    Data {
        channel_id: String,
        payload: WebSocketDataPayload,
    },
    ChannelControl {
        channel_id: String,
        payload: WebSocketChannelControlPayload,
    },
    ConnectionControl {
        payload: WebSocketConnectionDrainPayload,
    },
    ChannelError {
        channel_id: String,
        error: WebSocketTransportError,
    },
    ConnectionError {
        error: WebSocketTransportError,
    },
    Closed {
        channel_id: String,
        reason: WebSocketClosedReason,
    },
    Ping {
        ping_id: String,
        sent_at: Timestamp,
    },
    ReauthRequired {
        nonce: String,
        expires_at: Timestamp,
    },
}

/// Serialization mirror for [`WebSocketServerFrame`].
///
/// One variant per `kind` on the wire. The two tags the schema shares across
/// scopes carry an untagged body selected by the presence of a channel id,
/// exactly as `websocket-frame.schema.json` tells them apart.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ServerFrameWire {
    Challenge {
        connection_id: String,
        nonce: String,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        expires_at: Timestamp,
    },
    Welcome {
        #[serde(flatten)]
        limits: WebSocketConnectionLimits,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        authentication_expires_at: Timestamp,
    },
    Opened {
        channel_id: String,
    },
    Data(DataBodyWire),
    Control(ControlBodyWire),
    Error(ErrorBodyWire),
    Closed {
        channel_id: String,
        #[serde(rename = "reason_code")]
        reason: WebSocketClosedReason,
    },
    Ping {
        ping_id: String,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        sent_at: Timestamp,
    },
    ReauthRequired {
        nonce: String,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        expires_at: Timestamp,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum DataBodyWire {
    Account {
        channel_id: String,
        payload: Box<AccountSubscribeFrame>,
    },
    Events {
        channel_id: String,
        payload: Box<CommittedEventSubscribeFrame>,
    },
    Signal {
        channel_id: String,
        payload: Box<arkret_wire::SignalEnvelope>,
        delivery_authority: Box<crate::SignalDeliveryAuthority>,
    },
}

// The presence of channel_id selects the channel variant.
#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum ControlBodyWire {
    Channel {
        channel_id: String,
        payload: WebSocketChannelControlPayload,
    },
    Connection {
        payload: WebSocketConnectionDrainPayload,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum ErrorBodyWire {
    Channel {
        channel_id: String,
        error: WebSocketTransportError,
    },
    Connection {
        error: WebSocketTransportError,
    },
}

impl TryFrom<WebSocketServerFrame> for ServerFrameWire {
    type Error = &'static str;
    fn try_from(frame: WebSocketServerFrame) -> std::result::Result<Self, &'static str> {
        Ok(match frame {
            WebSocketServerFrame::Challenge {
                connection_id,
                nonce,
                expires_at,
            } => Self::Challenge {
                connection_id,
                nonce,
                expires_at,
            },
            WebSocketServerFrame::Welcome {
                limits,
                authentication_expires_at,
            } => Self::Welcome {
                limits,
                authentication_expires_at,
            },
            WebSocketServerFrame::Opened { channel_id } => Self::Opened { channel_id },
            WebSocketServerFrame::Data {
                channel_id,
                payload,
            } => Self::Data(match payload {
                WebSocketDataPayload::Account(payload) => DataBodyWire::Account {
                    channel_id,
                    payload,
                },
                WebSocketDataPayload::Events(payload) => DataBodyWire::Events {
                    channel_id,
                    payload,
                },
                WebSocketDataPayload::Signal(frame) => {
                    let SignalStreamFrame::Signal {
                        envelope,
                        delivery_authority,
                    } = *frame
                    else {
                        return Err("signal control cannot be sent as data");
                    };
                    DataBodyWire::Signal {
                        channel_id,
                        payload: Box::new(envelope),
                        delivery_authority: Box::new(delivery_authority),
                    }
                }
            }),
            WebSocketServerFrame::ChannelControl {
                channel_id,
                payload,
            } => Self::Control(ControlBodyWire::Channel {
                channel_id,
                payload,
            }),
            WebSocketServerFrame::ConnectionControl { payload } => {
                Self::Control(ControlBodyWire::Connection { payload })
            }
            WebSocketServerFrame::ChannelError { channel_id, error } => {
                Self::Error(ErrorBodyWire::Channel { channel_id, error })
            }
            WebSocketServerFrame::ConnectionError { error } => {
                Self::Error(ErrorBodyWire::Connection { error })
            }
            WebSocketServerFrame::Closed { channel_id, reason } => {
                Self::Closed { channel_id, reason }
            }
            WebSocketServerFrame::Ping { ping_id, sent_at } => Self::Ping { ping_id, sent_at },
            WebSocketServerFrame::ReauthRequired { nonce, expires_at } => {
                Self::ReauthRequired { nonce, expires_at }
            }
        })
    }
}

impl From<ServerFrameWire> for WebSocketServerFrame {
    fn from(wire: ServerFrameWire) -> Self {
        match wire {
            ServerFrameWire::Challenge {
                connection_id,
                nonce,
                expires_at,
            } => Self::Challenge {
                connection_id,
                nonce,
                expires_at,
            },
            ServerFrameWire::Welcome {
                limits,
                authentication_expires_at,
            } => Self::Welcome {
                limits,
                authentication_expires_at,
            },
            ServerFrameWire::Opened { channel_id } => Self::Opened { channel_id },
            ServerFrameWire::Data(data) => match data {
                DataBodyWire::Account {
                    channel_id,
                    payload,
                } => Self::Data {
                    channel_id,
                    payload: WebSocketDataPayload::Account(payload),
                },
                DataBodyWire::Events {
                    channel_id,
                    payload,
                } => Self::Data {
                    channel_id,
                    payload: WebSocketDataPayload::Events(payload),
                },
                DataBodyWire::Signal {
                    channel_id,
                    payload,
                    delivery_authority,
                } => Self::Data {
                    channel_id,
                    payload: WebSocketDataPayload::Signal(Box::new(SignalStreamFrame::signal(
                        *payload,
                        *delivery_authority,
                    ))),
                },
            },
            ServerFrameWire::Control(ControlBodyWire::Channel {
                channel_id,
                payload,
            }) => Self::ChannelControl {
                channel_id,
                payload,
            },
            ServerFrameWire::Control(ControlBodyWire::Connection { payload }) => {
                Self::ConnectionControl { payload }
            }
            ServerFrameWire::Error(ErrorBodyWire::Channel { channel_id, error }) => {
                Self::ChannelError { channel_id, error }
            }
            ServerFrameWire::Error(ErrorBodyWire::Connection { error }) => {
                Self::ConnectionError { error }
            }
            ServerFrameWire::Closed { channel_id, reason } => Self::Closed { channel_id, reason },
            ServerFrameWire::Ping { ping_id, sent_at } => Self::Ping { ping_id, sent_at },
            ServerFrameWire::ReauthRequired { nonce, expires_at } => {
                Self::ReauthRequired { nonce, expires_at }
            }
        }
    }
}

impl Serialize for WebSocketServerFrame {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        ServerFrameWire::try_from(self.clone())
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WebSocketServerFrame {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        ServerFrameWire::deserialize(deserializer).map(Self::from)
    }
}

impl WebSocketServerFrame {
    /// The channel this frame addresses, when it addresses one.
    pub fn channel_id(&self) -> Option<&str> {
        match self {
            Self::Opened { channel_id, .. }
            | Self::Data { channel_id, .. }
            | Self::ChannelControl { channel_id, .. }
            | Self::ChannelError { channel_id, .. }
            | Self::Closed { channel_id, .. } => Some(channel_id),
            _ => None,
        }
    }

    /// The scope a `control` / `error` frame declares.
    pub const fn frame_scope(&self) -> Option<WebSocketFrameScope> {
        match self {
            Self::ChannelControl { .. } | Self::ChannelError { .. } => {
                Some(WebSocketFrameScope::Channel)
            }
            Self::ConnectionControl { .. } | Self::ConnectionError { .. } => {
                Some(WebSocketFrameScope::Connection)
            }
            _ => None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(channel_id) = self.channel_id() {
            validate_websocket_channel_id(channel_id)?;
        }
        match self {
            Self::Challenge {
                connection_id,
                nonce,
                ..
            } => {
                validate_websocket_opaque_id(connection_id, "connection_id")?;
                validate_websocket_opaque_id(nonce, "nonce")?;
            }
            Self::ReauthRequired { nonce, .. } => validate_websocket_opaque_id(nonce, "nonce")?,
            Self::Welcome { limits, .. } => limits.validate()?,
            Self::Data { payload, .. } => payload.validate()?,
            Self::ChannelControl { payload, .. } => payload.validate()?,
            Self::ConnectionControl { payload, .. } => payload.validate()?,
            Self::ChannelError { error, .. } | Self::ConnectionError { error, .. } => {
                error.validate()?;
            }
            Self::Ping { ping_id, .. } => validate_websocket_ping_id(ping_id)?,
            Self::Opened { .. } | Self::Closed { .. } => {}
        }
        Ok(())
    }
}

/// One frame the client may send.
// Variant order is the `client_frame` `oneOf` order of
// `websocket-frame.schema.json`.
//
// Decoding goes through `ClientFrameWire` below rather than a `Deserialize`
// derive: `open` selects its `parameters` shape from the sibling
// `operation_id`, and an untagged decode of the parameters alone would resolve
// an empty object to the account shape and make the Signal channel unopenable.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WebSocketClientFrame {
    Authenticate {
        connection_id: String,
        session_grant: String,
        dpop_proof: String,
    },
    Open {
        channel_id: String,
        operation_id: WebSocketOperationId,
        parameters: WebSocketOpenParameters,
    },
    Close {
        channel_id: String,
        #[serde(rename = "reason_code")]
        reason: WebSocketCloseReason,
    },
    Pong {
        ping_id: String,
    },
}

/// Deserialization mirror for [`WebSocketClientFrame`].
///
/// `open` holds its `parameters` undecoded so the sibling `operation_id` can
/// select the shape; every other variant mirrors the public one field for
/// field.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ClientFrameWire {
    Authenticate {
        connection_id: String,
        session_grant: String,
        dpop_proof: String,
    },
    Open {
        channel_id: String,
        operation_id: WebSocketOperationId,
        parameters: serde_json::Value,
    },
    Close {
        channel_id: String,
        #[serde(rename = "reason_code")]
        reason: WebSocketCloseReason,
    },
    Pong {
        ping_id: String,
    },
}

impl<'de> Deserialize<'de> for WebSocketClientFrame {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Ok(match ClientFrameWire::deserialize(deserializer)? {
            ClientFrameWire::Authenticate {
                connection_id,
                session_grant,
                dpop_proof,
            } => Self::Authenticate {
                connection_id,
                session_grant,
                dpop_proof,
            },
            ClientFrameWire::Open {
                channel_id,
                operation_id,
                parameters,
            } => Self::Open {
                channel_id,
                operation_id,
                parameters: WebSocketOpenParameters::from_value_for(operation_id, parameters)
                    .map_err(serde::de::Error::custom)?,
            },
            ClientFrameWire::Close { channel_id, reason } => Self::Close { channel_id, reason },
            ClientFrameWire::Pong { ping_id } => Self::Pong { ping_id },
        })
    }
}

impl WebSocketClientFrame {
    pub fn channel_id(&self) -> Option<&str> {
        match self {
            Self::Open { channel_id, .. } | Self::Close { channel_id, .. } => Some(channel_id),
            _ => None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(channel_id) = self.channel_id() {
            validate_websocket_channel_id(channel_id)?;
        }
        match self {
            Self::Authenticate {
                connection_id,
                session_grant,
                dpop_proof,
            } => {
                validate_websocket_opaque_id(connection_id, "connection_id")?;
                validate_websocket_session_grant(session_grant)?;
                validate_compact_jws(dpop_proof)?;
            }
            Self::Open {
                operation_id,
                parameters,
                ..
            } => parameters.validate_for(*operation_id)?,
            Self::Close { .. } => {}
            Self::Pong { ping_id } => validate_websocket_ping_id(ping_id)?,
        }
        Ok(())
    }
}

/// Minimum and maximum compact-JWS length the frame schema admits.
pub const WEBSOCKET_MIN_PROOF_CHARS: usize = 32;
/// Upper bound on a DPoP proof carried in an `authenticate` frame.
pub const WEBSOCKET_MAX_PROOF_CHARS: usize = 16_384;

fn validate_compact_jws(value: &str) -> Result<()> {
    let parts = value.split('.').collect::<Vec<_>>();
    let base64url = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    if parts.len() != 3
        || !parts.iter().all(|segment| base64url(segment))
        || !(WEBSOCKET_MIN_PROOF_CHARS..=WEBSOCKET_MAX_PROOF_CHARS).contains(&value.len())
    {
        return Err(protocol_error(
            "websocket dpop_proof must be a bounded compact JWS",
        ));
    }
    Ok(())
}

/// Where one connection stands in the binding's handshake.
///
/// The order is fixed and one-way: a socket cannot open a channel before it is
/// authenticated, and a drained connection never returns to `Ready`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WebSocketConnectionPhase {
    /// Opened; the server has not yet issued its challenge.
    AwaitingChallenge,
    /// Challenged; the client has not yet authenticated.
    AwaitingAuthentication,
    /// Authenticated and welcomed; channels may be opened.
    Ready,
    /// The server is draining; existing channels finish, none may open.
    Draining,
    /// Closed. Terminal.
    Closed,
}

/// One multiplexed channel of a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSocketChannel {
    pub channel_id: String,
    pub operation_id: WebSocketOperationId,
    /// Last cursor this channel delivered, for the rails that have one.
    ///
    /// It is the channel's own resume token, never a connection-wide or
    /// Realm-wide position: two channels on one socket resume independently.
    pub resume_cursor: Option<String>,
    pub closed: bool,
}

/// Local view of one WebSocket connection's protocol state.
///
/// This is the client-side half of the binding: it accepts the server frames
/// in the order the profile allows and refuses the ones it does not, so an
/// out-of-order or cross-channel frame is a typed error instead of corrupt
/// local state.
#[derive(Clone, Debug)]
pub struct WebSocketConnectionState {
    phase: WebSocketConnectionPhase,
    connection_id: Option<String>,
    limits: Option<WebSocketConnectionLimits>,
    channels: Vec<WebSocketChannel>,
}

impl Default for WebSocketConnectionState {
    fn default() -> Self {
        Self::new()
    }
}

impl WebSocketConnectionState {
    pub const fn new() -> Self {
        Self {
            phase: WebSocketConnectionPhase::AwaitingChallenge,
            connection_id: None,
            limits: None,
            channels: Vec::new(),
        }
    }

    pub const fn phase(&self) -> WebSocketConnectionPhase {
        self.phase
    }

    pub fn connection_id(&self) -> Option<&str> {
        self.connection_id.as_deref()
    }

    pub const fn limits(&self) -> Option<&WebSocketConnectionLimits> {
        self.limits.as_ref()
    }

    pub fn channel(&self, channel_id: &str) -> Option<&WebSocketChannel> {
        self.channels
            .iter()
            .find(|channel| channel.channel_id == channel_id)
    }

    pub fn open_channels(&self) -> impl Iterator<Item = &WebSocketChannel> {
        self.channels.iter().filter(|channel| !channel.closed)
    }

    /// Record one client frame the local side is about to send.
    pub fn observe_client(&mut self, frame: &WebSocketClientFrame) -> Result<()> {
        frame.validate()?;
        match frame {
            WebSocketClientFrame::Authenticate { connection_id, .. } => {
                if self.phase != WebSocketConnectionPhase::AwaitingAuthentication {
                    return Err(protocol_error(
                        "authenticate is only valid after a challenge",
                    ));
                }
                if self.connection_id.as_deref() != Some(connection_id.as_str()) {
                    return Err(protocol_error(
                        "authenticate names a different connection_id than the challenge",
                    ));
                }
            }
            WebSocketClientFrame::Open {
                channel_id,
                operation_id,
                ..
            } => {
                if self.phase != WebSocketConnectionPhase::Ready {
                    return Err(protocol_error(
                        "channels may only be opened on a ready connection",
                    ));
                }
                if self.channel(channel_id).is_some() {
                    return Err(protocol_error("channel_id is already in use"));
                }
                if let Some(limits) = &self.limits
                    && self.open_channels().count() >= limits.max_channel_count as usize
                {
                    return Err(protocol_error(
                        "opening this channel would exceed max_channel_count",
                    ));
                }
                self.channels.push(WebSocketChannel {
                    channel_id: channel_id.clone(),
                    operation_id: *operation_id,
                    resume_cursor: None,
                    closed: false,
                });
            }
            WebSocketClientFrame::Close { channel_id, .. } => {
                self.require_open_channel(channel_id)?;
            }
            WebSocketClientFrame::Pong { .. } => {}
        }
        Ok(())
    }

    /// Record one server frame the local side just received.
    pub fn observe_server(&mut self, frame: &WebSocketServerFrame) -> Result<()> {
        frame.validate()?;
        match frame {
            WebSocketServerFrame::Challenge { connection_id, .. } => {
                if self.phase != WebSocketConnectionPhase::AwaitingChallenge {
                    return Err(protocol_error("challenge arrived out of order"));
                }
                self.connection_id = Some(connection_id.clone());
                self.phase = WebSocketConnectionPhase::AwaitingAuthentication;
            }
            WebSocketServerFrame::Welcome { limits, .. } => {
                if self.phase != WebSocketConnectionPhase::AwaitingAuthentication {
                    return Err(protocol_error("welcome arrived out of order"));
                }
                self.limits = Some(*limits);
                self.phase = WebSocketConnectionPhase::Ready;
            }
            WebSocketServerFrame::Opened { channel_id } => {
                self.require_open_channel_mut(channel_id)?;
            }
            WebSocketServerFrame::Data {
                channel_id,
                payload,
            } => {
                let cursor = data_payload_cursor(payload);
                let channel = self.require_open_channel_mut(channel_id)?;
                if data_payload_operation(payload) != channel.operation_id {
                    return Err(protocol_error(
                        "data payload does not match channel operation",
                    ));
                }
                if let Some(cursor) = cursor {
                    channel.resume_cursor = Some(cursor);
                }
            }
            WebSocketServerFrame::ChannelControl {
                channel_id,
                payload,
                ..
            } => {
                let cursor = channel_control_cursor(payload);
                let terminal = payload.is_terminal();
                let channel = self.require_open_channel_mut(channel_id)?;
                if channel_control_operation(payload)
                    .is_some_and(|operation| operation != channel.operation_id)
                {
                    return Err(protocol_error(
                        "control payload does not match channel operation",
                    ));
                }
                if let Some(cursor) = cursor {
                    channel.resume_cursor = Some(cursor);
                }
                if terminal {
                    channel.closed = true;
                }
            }
            WebSocketServerFrame::ConnectionControl { .. } => {
                if self.phase == WebSocketConnectionPhase::Closed {
                    return Err(protocol_error("drain arrived after close"));
                }
                self.phase = WebSocketConnectionPhase::Draining;
            }
            WebSocketServerFrame::ChannelError { channel_id, .. } => {
                self.require_open_channel_mut(channel_id)?.closed = true;
            }
            WebSocketServerFrame::ConnectionError { .. } => {
                self.phase = WebSocketConnectionPhase::Closed;
                for channel in &mut self.channels {
                    channel.closed = true;
                }
            }
            WebSocketServerFrame::Closed { channel_id, .. } => {
                self.require_channel_mut(channel_id)?.closed = true;
            }
            WebSocketServerFrame::Ping { .. } => {}
            WebSocketServerFrame::ReauthRequired { .. } => {
                if self.phase != WebSocketConnectionPhase::Ready {
                    return Err(protocol_error("reauth_required arrived out of order"));
                }
                self.phase = WebSocketConnectionPhase::AwaitingAuthentication;
            }
        }
        Ok(())
    }

    fn require_channel_mut(&mut self, channel_id: &str) -> Result<&mut WebSocketChannel> {
        self.channels
            .iter_mut()
            .find(|channel| channel.channel_id == channel_id)
            .ok_or_else(|| protocol_error("frame names a channel this connection never opened"))
    }

    fn require_open_channel_mut(&mut self, channel_id: &str) -> Result<&mut WebSocketChannel> {
        let channel = self.require_channel_mut(channel_id)?;
        if channel.closed {
            return Err(protocol_error("frame arrived on a closed channel"));
        }
        Ok(channel)
    }

    fn require_open_channel(&self, channel_id: &str) -> Result<&WebSocketChannel> {
        let channel = self
            .channel(channel_id)
            .ok_or_else(|| protocol_error("frame names a channel this connection never opened"))?;
        if channel.closed {
            return Err(protocol_error("frame arrived on a closed channel"));
        }
        Ok(channel)
    }
}

fn data_payload_cursor(payload: &WebSocketDataPayload) -> Option<String> {
    match payload {
        WebSocketDataPayload::Account(frame) => frame.cursor.clone(),
        WebSocketDataPayload::Events(_) => None,
        WebSocketDataPayload::Signal(_) => None,
    }
}

fn data_payload_operation(payload: &WebSocketDataPayload) -> WebSocketOperationId {
    match payload {
        WebSocketDataPayload::Account(_) => WebSocketOperationId::AccountStreamSubscribe,
        WebSocketDataPayload::Events(_) => WebSocketOperationId::CommittedEventStreamSubscribe,
        WebSocketDataPayload::Signal(_) => WebSocketOperationId::SignalStreamSubscribe,
    }
}

fn channel_control_operation(
    payload: &WebSocketChannelControlPayload,
) -> Option<WebSocketOperationId> {
    match payload {
        WebSocketChannelControlPayload::Heartbeat(_) => None,
        WebSocketChannelControlPayload::Account(_) => {
            Some(WebSocketOperationId::AccountStreamSubscribe)
        }
        WebSocketChannelControlPayload::Events(_) => {
            Some(WebSocketOperationId::CommittedEventStreamSubscribe)
        }
        WebSocketChannelControlPayload::Signal(_) => {
            Some(WebSocketOperationId::SignalStreamSubscribe)
        }
    }
}

fn channel_control_cursor(payload: &WebSocketChannelControlPayload) -> Option<String> {
    match payload {
        WebSocketChannelControlPayload::Heartbeat(_) => None,
        WebSocketChannelControlPayload::Account(frame) => frame.cursor.clone(),
        WebSocketChannelControlPayload::Events(frame) => frame.cursor.clone(),
        WebSocketChannelControlPayload::Signal(_) => None,
    }
}

/// Cursor for one channel of one connection, so a caller can resume every rail
/// independently after a drain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSocketChannelResume {
    pub channel_id: String,
    pub operation_id: WebSocketOperationId,
    pub resume_cursor: Option<String>,
}

impl WebSocketConnectionState {
    /// Snapshot every live channel's own resume position.
    ///
    /// The result is a *list*, never one value: the socket carried several
    /// independent rails and collapsing them to a single position would lose
    /// exactly the independence the protocol relies on.
    pub fn resume_plan(&self) -> Vec<WebSocketChannelResume> {
        self.open_channels()
            .map(|channel| WebSocketChannelResume {
                channel_id: channel.channel_id.clone(),
                operation_id: channel.operation_id,
                resume_cursor: channel.resume_cursor.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn shared_controls_use_the_opened_channel_schema() {
        let ingress = WebSocketFrameIngress::new(262_144, None);
        for kind in ["checkpoint", "catchup_complete"] {
            let bytes=serde_json::to_vec(&serde_json::json!({"kind":"control","channel_id":"events","payload":{"kind":kind,"cursor":"ak:cursor:b3BhcXVlLXJlc3VtZQ"}})).unwrap();
            let frame = ingress
                .decode_server_frame_for_channels(&bytes, |_| {
                    Some(WebSocketOperationId::CommittedEventStreamSubscribe)
                })
                .unwrap();
            assert!(matches!(
                frame,
                WebSocketServerFrame::ChannelControl {
                    payload: WebSocketChannelControlPayload::Events(_),
                    ..
                }
            ));
            assert!(
                ingress
                    .decode_server_frame_for_channels(&bytes, |_| Some(
                        WebSocketOperationId::SignalStreamSubscribe
                    ))
                    .is_err()
            );
        }
        for &operation in WebSocketOperationId::ALL {
            let frame = ingress
                .decode_server_frame_for_channels(
                    br#"{"kind":"control","channel_id":"known","payload":{"kind":"unauthorized"}}"#,
                    |_| Some(operation),
                )
                .unwrap();
            match (operation, frame) {
                (
                    WebSocketOperationId::AccountStreamSubscribe,
                    WebSocketServerFrame::ChannelControl {
                        payload: WebSocketChannelControlPayload::Account(_),
                        ..
                    },
                )
                | (
                    WebSocketOperationId::CommittedEventStreamSubscribe,
                    WebSocketServerFrame::ChannelControl {
                        payload: WebSocketChannelControlPayload::Events(_),
                        ..
                    },
                )
                | (
                    WebSocketOperationId::SignalStreamSubscribe,
                    WebSocketServerFrame::ChannelControl {
                        payload: WebSocketChannelControlPayload::Signal(_),
                        ..
                    },
                ) => {}
                _ => panic!("control was assigned by union order"),
            }
        }
        assert!(ingress.decode_server_frame_for_channels(br#"{"kind":"control","channel_id":"known","payload":{"kind":"checkpoint","cursor":"opaque-resume","cursor":"duplicate"}}"#, |_|Some(WebSocketOperationId::CommittedEventStreamSubscribe)).is_err());
    }

    #[test]
    fn server_ingress_checks_selectors_before_parameters() {
        let ingress = WebSocketFrameIngress::new(262_144, None);
        for (frame, code) in [
            (
                serde_json::json!({"kind":"open","channel_id":"events-1","parameters":null}),
                arkret_wire::ErrorCode::OperationSelectorRequired,
            ),
            (
                serde_json::json!({"kind":"open","channel_id":"events-1","operation_id":"ak.self.committed_event.stream.unregistered.v1","parameters":null}),
                arkret_wire::ErrorCode::UnsupportedOperationVersion,
            ),
            (
                serde_json::json!({"kind":"open","channel_id":"events-1","operation_id":"ak.self.signal.command.send.v1","parameters":{"invalid":true}}),
                arkret_wire::ErrorCode::UnsupportedOperationVersion,
            ),
        ] {
            let WebSocketClientIngress::SelectorRefused { channel_id, error } = ingress
                .decode_server_ingress(&serde_json::to_vec(&frame).unwrap())
                .unwrap()
            else {
                panic!("selector refusal must precede parameter decoding");
            };
            assert_eq!(channel_id, "events-1");
            assert_eq!(error.code, code);
        }
        for frame in [
            serde_json::json!({"kind":"open","channel_id":"events-1","operation_id":"events","parameters":{}}),
            serde_json::json!({"kind":"open","channel_id":"events-1","unknown":true}),
            serde_json::json!({"kind":"open","channel_id":"events-1","operation_id":"ak.self.signal.stream.subscribe.v1","parameters":{"after":"ak:cursor:b2xk"}}),
        ] {
            assert_eq!(
                ingress
                    .decode_server_ingress(&serde_json::to_vec(&frame).unwrap())
                    .unwrap_err()
                    .close_code,
                Some(WebSocketCloseCode::ProtocolError)
            );
        }
        assert!(matches!(ingress.decode_server_ingress(br#"{"kind":"open","channel_id":"signal-1","operation_id":"ak.self.signal.stream.subscribe.v1","parameters":{}}"#).unwrap(),WebSocketClientIngress::Frame(WebSocketClientFrame::Open {parameters:WebSocketOpenParameters::Signal(_),..})));
        assert_eq!(
            ingress
                .decode_server_ingress(br#"{"kind":"open","channel_id":"a","channel_id":"b"}"#)
                .unwrap_err()
                .close_code,
            Some(WebSocketCloseCode::ProtocolError)
        );
        assert_eq!(
            WebSocketFrameIngress::new(1024, None)
                .decode_server_ingress(&vec![b' '; 1025])
                .unwrap_err()
                .close_code,
            Some(WebSocketCloseCode::MessageTooBig)
        );
    }

    use serde_json::json;

    use super::*;

    fn limits() -> WebSocketConnectionLimits {
        WebSocketConnectionLimits {
            max_frame_bytes: 65_536,
            max_channel_count: 2,
            max_connection_pending_bytes: 1_048_576,
            max_channel_pending_bytes: 262_144,
            max_connection_pending_frame_count: 256,
            max_channel_pending_frame_count: 64,
            heartbeat_interval_ms: 30_000,
        }
    }

    fn instant() -> Timestamp {
        Timestamp::from_utc_calendar(2026, 9, 16, 12, 0, 0).unwrap()
    }

    fn connection_id() -> String {
        "conn-00000000000000000001".to_owned()
    }

    fn nonce() -> String {
        "nonce-0000000000000000001".to_owned()
    }

    fn challenge() -> WebSocketServerFrame {
        WebSocketServerFrame::Challenge {
            connection_id: connection_id(),
            nonce: nonce(),
            expires_at: instant(),
        }
    }

    fn welcome() -> WebSocketServerFrame {
        WebSocketServerFrame::Welcome {
            limits: limits(),
            authentication_expires_at: instant(),
        }
    }

    fn events_open(channel: &str) -> WebSocketClientFrame {
        WebSocketClientFrame::Open {
            channel_id: channel.to_owned(),
            operation_id: WebSocketOperationId::CommittedEventStreamSubscribe,
            parameters: WebSocketOpenParameters::Events(WebSocketEventsOpenParameters {
                stream_refs: Some(vec![StreamRef::Realm {
                    realm_id: arkret_wire::RealmId::new(
                        "ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs",
                    )
                    .unwrap(),
                }]),
                actor_ids: None,
                after: None,
                catchup: None,
                include_authority_signatures: None,
            }),
        }
    }

    fn ready() -> WebSocketConnectionState {
        let mut state = WebSocketConnectionState::new();
        state.observe_server(&challenge()).unwrap();
        state.observe_server(&welcome()).unwrap();
        state
    }

    #[test]
    fn welcome_before_challenge_is_refused() {
        let mut state = WebSocketConnectionState::new();
        assert!(state.observe_server(&welcome()).is_err());
    }

    #[test]
    fn challenge_then_welcome_reaches_ready_and_records_limits() {
        let state = ready();
        assert_eq!(state.phase(), WebSocketConnectionPhase::Ready);
        assert_eq!(state.limits(), Some(&limits()));
        assert_eq!(state.connection_id(), Some(connection_id().as_str()));
    }

    #[test]
    fn channels_cannot_be_opened_before_ready() {
        let mut state = WebSocketConnectionState::new();
        state.observe_server(&challenge()).unwrap();
        assert!(state.observe_client(&events_open("c1")).is_err());
    }

    #[test]
    fn max_channels_is_enforced_locally() {
        let mut state = ready();
        state.observe_client(&events_open("c1")).unwrap();
        state.observe_client(&events_open("c2")).unwrap();
        assert!(
            state
                .observe_client(&events_open("c3"))
                .unwrap_err()
                .to_string()
                .contains("max_channel_count")
        );
    }

    #[test]
    fn a_frame_for_an_unopened_channel_is_refused() {
        let mut state = ready();
        let frame = WebSocketServerFrame::Opened {
            channel_id: "c9".to_owned(),
        };
        assert!(
            state
                .observe_server(&frame)
                .unwrap_err()
                .to_string()
                .contains("never opened")
        );
    }

    #[test]
    fn open_parameters_must_match_the_channel_operation() {
        let frame = WebSocketClientFrame::Open {
            channel_id: "c1".to_owned(),
            operation_id: WebSocketOperationId::SignalStreamSubscribe,
            parameters: WebSocketOpenParameters::Events(WebSocketEventsOpenParameters::default()),
        };
        assert!(frame.validate().is_err());
    }

    #[test]
    fn signal_open_parameters_are_a_closed_empty_object() {
        let value = json!({});
        let parameters: WebSocketSignalOpenParameters =
            serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(parameters).unwrap(), value);
        assert!(
            serde_json::from_value::<WebSocketSignalOpenParameters>(json!({"after": "x"})).is_err()
        );
    }

    #[test]
    fn an_empty_parameters_object_follows_its_operation_id() {
        // `{}` is legal for both the Signal channel and the account channel, so
        // the shape the frame decodes to must come from `operation_id` alone.
        for (operation_id, expected) in [
            (
                "ak.self.signal.stream.subscribe.v1",
                WebSocketOpenParameters::Signal(WebSocketSignalOpenParameters {}),
            ),
            (
                "ak.self.account.stream.subscribe.v1",
                WebSocketOpenParameters::Account(WebSocketAccountOpenParameters::default()),
            ),
        ] {
            let value = json!({
                "kind": "open",
                "channel_id": "channel-1",
                "operation_id": operation_id,
                "parameters": {},
            });
            let frame: WebSocketClientFrame = serde_json::from_value(value.clone()).unwrap();
            let WebSocketClientFrame::Open { parameters, .. } = &frame else {
                panic!("expected an open frame");
            };
            assert_eq!(parameters, &expected);
            frame.validate().unwrap();
            assert_eq!(serde_json::to_value(&frame).unwrap(), value);
        }
    }

    #[test]
    fn open_parameters_of_the_wrong_shape_are_rejected_at_decode() {
        // An events selector offered to the Signal channel must not survive as
        // some other channel's parameters.
        let error = serde_json::from_value::<WebSocketClientFrame>(json!({
            "kind": "open",
            "channel_id": "channel-1",
            "operation_id": "ak.self.signal.stream.subscribe.v1",
            "parameters": {"stream_refs": []},
        }))
        .expect_err("the Signal channel takes no members");
        assert!(error.to_string().contains("stream_refs"), "{error}");
    }

    #[test]
    fn events_channel_requires_a_selector() {
        assert!(WebSocketEventsOpenParameters::default().validate().is_err());
    }

    #[test]
    fn a_drain_moves_the_connection_out_of_ready_but_keeps_per_channel_cursors() {
        let mut state = ready();
        state.observe_client(&events_open("c1")).unwrap();
        state
            .observe_server(&WebSocketServerFrame::Opened {
                channel_id: "c1".to_owned(),
            })
            .unwrap();
        state
            .observe_server(&WebSocketServerFrame::ChannelControl {
                channel_id: "c1".to_owned(),
                payload: WebSocketChannelControlPayload::Events(Box::new(
                    CommittedEventSubscribeFrame {
                        stream_heads: None,
                        kind: CommittedEventSubscribeFrameKind::Checkpoint,
                        stream_ref: None,
                        cursor: Some("ak:cursor:abc".to_owned()),
                        payload: None,
                        reconnect_after_ms: None,
                    },
                )),
            })
            .unwrap();
        state
            .observe_server(&WebSocketServerFrame::ConnectionControl {
                payload: WebSocketConnectionDrainPayload {
                    kind: WebSocketDrainMarker::Drain,
                    reconnect_after_ms: 2_000,
                    close_at: instant(),
                    reason: Some("rotation".to_owned()),
                },
            })
            .unwrap();
        assert_eq!(state.phase(), WebSocketConnectionPhase::Draining);
        let plan = state.resume_plan();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].resume_cursor.as_deref(), Some("ak:cursor:abc"));
    }

    #[test]
    fn a_control_payload_may_not_be_a_positional_frame() {
        let decoded: WebSocketChannelControlPayload =
            serde_json::from_str(r#"{"kind":"heartbeat"}"#).unwrap();
        assert!(matches!(
            decoded,
            WebSocketChannelControlPayload::Heartbeat(_)
        ));

        let payload =
            WebSocketChannelControlPayload::Events(Box::new(CommittedEventSubscribeFrame {
                stream_heads: None,
                kind: CommittedEventSubscribeFrameKind::Heartbeat,
                stream_ref: None,
                cursor: None,
                payload: None,
                reconnect_after_ms: None,
            }));
        payload.validate().unwrap();

        let signal = WebSocketChannelControlPayload::Signal(Box::new(SignalStreamFrame::Heartbeat));
        signal.validate().unwrap();
    }

    #[test]
    fn drain_reason_and_delay_are_bounded() {
        let mut payload = WebSocketConnectionDrainPayload {
            kind: WebSocketDrainMarker::Drain,
            reconnect_after_ms: 2_000,
            close_at: instant(),
            reason: Some("a".repeat(129)),
        };
        assert!(payload.validate().is_err());
        payload.reason = None;
        payload.reconnect_after_ms = 300_001;
        assert!(payload.validate().is_err());
    }

    #[test]
    fn welcome_limits_are_range_checked() {
        let mut over = limits();
        over.max_channel_count = 257;
        assert!(over.validate().is_err());
        let mut under = limits();
        under.heartbeat_interval_ms = 999;
        assert!(under.validate().is_err());
    }

    #[test]
    fn server_frame_kind_tags_match_the_schema() {
        let value = serde_json::to_value(challenge()).unwrap();
        assert_eq!(value["kind"], json!("challenge"));
        let control = serde_json::to_value(WebSocketServerFrame::ConnectionControl {
            payload: WebSocketConnectionDrainPayload {
                kind: WebSocketDrainMarker::Drain,
                reconnect_after_ms: 0,
                close_at: instant(),
                reason: None,
            },
        })
        .unwrap();
        assert_eq!(control["kind"], json!("control"));
        assert!(control.get("frame_scope").is_none());
        assert_eq!(control["payload"]["kind"], json!("drain"));
    }

    /// Channel scope is indicated by channel_id alone.
    #[test]
    fn a_shared_kind_tag_is_disambiguated_by_channel_id() {
        let frame = WebSocketServerFrame::ConnectionControl {
            payload: WebSocketConnectionDrainPayload {
                kind: WebSocketDrainMarker::Drain,
                reconnect_after_ms: 0,
                close_at: instant(),
                reason: None,
            },
        };
        let encoded = serde_json::to_value(&frame).unwrap();
        let decoded: WebSocketServerFrame = serde_json::from_value(encoded.clone()).unwrap();
        assert!(matches!(
            decoded,
            WebSocketServerFrame::ConnectionControl { .. }
        ));
        assert_eq!(serde_json::to_value(&decoded).unwrap(), encoded);
    }

    #[test]
    fn client_frame_kind_tags_match_the_schema() {
        let value = serde_json::to_value(WebSocketClientFrame::Pong {
            ping_id: "ping-0000000000001".to_owned(),
        })
        .unwrap();
        assert_eq!(value["kind"], json!("pong"));
        let open = serde_json::to_value(events_open("c1")).unwrap();
        assert_eq!(open["kind"], json!("open"));
        assert_eq!(
            open["operation_id"],
            json!("ak.self.committed_event.stream.subscribe.v1")
        );
    }

    #[test]
    fn ingress_enforces_bytes_before_json_and_rejects_duplicate_members() {
        let ingress = WebSocketFrameIngress::new(1024, Some(2048));
        assert_eq!(
            ingress.reject_binary_message().close_code,
            Some(WebSocketCloseCode::ProtocolError)
        );
        assert_eq!(
            ingress
                .decode_client_frame(&vec![b' '; 1025])
                .unwrap_err()
                .close_code,
            Some(WebSocketCloseCode::MessageTooBig)
        );
        let duplicate =
            br#"{"kind":"pong","ping_id":"ping-0000000000001","ping_id":"ping-0000000000002"}"#;
        assert_eq!(
            ingress
                .decode_client_frame(duplicate)
                .unwrap_err()
                .close_code,
            Some(WebSocketCloseCode::ProtocolError)
        );
        let parsed = ingress
            .decode_client_frame(br#"{"kind":"pong","ping_id":"ping-0000000000001"}"#)
            .unwrap();
        assert!(matches!(parsed, WebSocketClientFrame::Pong { .. }));
    }

    #[test]
    fn a_channel_rejects_control_payload_from_another_operation() {
        let mut state = ready();
        state
            .observe_client(&WebSocketClientFrame::Open {
                channel_id: "signal-1".to_owned(),
                operation_id: WebSocketOperationId::SignalStreamSubscribe,
                parameters: WebSocketOpenParameters::Signal(Default::default()),
            })
            .unwrap();
        let frame = WebSocketServerFrame::ChannelControl {
            channel_id: "signal-1".to_owned(),
            payload: WebSocketChannelControlPayload::Events(Box::new(
                CommittedEventSubscribeFrame {
                    stream_heads: None,
                    kind: CommittedEventSubscribeFrameKind::Checkpoint,
                    stream_ref: None,
                    cursor: Some("ak:cursor:ZXZlbnRzLWN1cnNvci0wMDAx".to_owned()),
                    payload: None,
                    reconnect_after_ms: None,
                },
            )),
        };
        assert!(
            state
                .observe_server(&frame)
                .unwrap_err()
                .to_string()
                .contains("channel operation")
        );
        assert!(!state.channel("signal-1").unwrap().closed);

        let heartbeat =
            br#"{"channel_id":"signal-1","kind":"control","payload":{"kind":"heartbeat"}}"#;
        let parsed = WebSocketFrameIngress::new(4096, None)
            .decode_server_frame(heartbeat)
            .unwrap();
        state.observe_server(&parsed).unwrap();

        let wire =
            br#"{"channel_id":"signal-1","kind":"control","payload":{"kind":"resync_required"}}"#;
        let parsed = WebSocketFrameIngress::new(4096, None)
            .decode_server_frame(wire)
            .unwrap();
        assert!(state.observe_server(&parsed).is_err());

        let unopened = br#"{"channel_id":"never-opened","kind":"data","payload":{"cursor":"ak:cursor:YWNjountY3Vyc29yLTAwMDE","kind":"delta"}}"#;
        let parsed = WebSocketFrameIngress::new(4096, None)
            .decode_server_frame(unopened)
            .unwrap();
        assert!(state.observe_server(&parsed).is_err());
    }

    #[test]
    fn fallback_and_consumer_switch_follow_closed_budgets() {
        let mut policy = WebSocketReconnectPolicy::new();
        for _ in 0..2 {
            assert!(matches!(
                policy.on_close(WebSocketCloseCode::ServiceRestart, None),
                WebSocketTransportAction::RetryWebSocket { .. }
            ));
        }
        assert_eq!(
            policy.on_close(WebSocketCloseCode::ServiceRestart, None),
            WebSocketTransportAction::FallbackHttp
        );
        assert_eq!(
            WebSocketReconnectPolicy::new()
                .on_handshake_failure(WebSocketUpgradeFailure::ProxyBlocked),
            WebSocketTransportAction::FallbackHttp
        );
        let mut policy = WebSocketReconnectPolicy::new();
        assert!(matches!(
            policy.on_close(WebSocketCloseCode::PolicyViolation, None),
            WebSocketTransportAction::RetryWebSocket { .. }
        ));
        assert_eq!(
            policy.on_close(WebSocketCloseCode::PolicyViolation, None),
            WebSocketTransportAction::FallbackHttp
        );

        let mut owner = WebSocketConsumerTransition::new();
        owner.start(WebSocketConsumerOwner::WebSocket).unwrap();
        assert!(owner.switch_to(WebSocketConsumerOwner::Http).is_err());
        owner.stop();
        assert!(owner.switch_to(WebSocketConsumerOwner::Http).is_err());
        owner.persist_cursors();
        owner.switch_to(WebSocketConsumerOwner::Http).unwrap();
        assert_eq!(owner.owner(), Some(WebSocketConsumerOwner::Http));
    }
}
