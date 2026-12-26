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
//! rail expresses a Realm-global position, and `channel_key` is a per-connection
//! multiplexing handle with no protocol meaning outside the socket.

use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_wire::cursor::validate_stream_cursor;
use arkret_wire::websocket_binding::{
    WEBSOCKET_HARD_MAX_FRAME_BYTES, WebSocketChannelErrorCode, WebSocketCloseCode,
    validate_websocket_channel_key, validate_websocket_opaque_id, validate_websocket_ping_nonce,
    validate_websocket_session_grant,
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

/// The server reserves the key before resolving the operation, capacity
/// and parameters. Only envelope violations close the physical connection.
#[derive(Clone, Debug)]
pub enum WebSocketClientIngress {
    Frame(WebSocketClientFrame),
    Open(WebSocketOpenEnvelope),
}

#[derive(Clone, Debug)]
pub struct WebSocketOpenEnvelope {
    pub channel_key: String,
    selector: Option<String>,
    parameters: Option<serde_json::Value>,
}

impl WebSocketOpenEnvelope {
    /// Reserve the key for the connection lifetime, including on refusal.
    /// A pending open counts against capacity before any cursor or authority read.
    pub fn admit(
        self,
        used: &mut BTreeSet<String>,
        draining: bool,
        advertised: impl FnOnce(WebSocketOperationId) -> bool,
        at_capacity: impl FnOnce(WebSocketOperationId) -> bool,
    ) -> std::result::Result<
        (WebSocketOperationId, WebSocketOpenParameters),
        WebSocketChannelErrorCode,
    > {
        if !used.insert(self.channel_key.clone()) {
            return Err(WebSocketChannelErrorCode::ChannelKeyReused);
        }
        if draining {
            return Err(arkret_wire::ErrorCode::TemporarilyUnavailable.into());
        }
        let operation = self.operation()?;
        if !advertised(operation) {
            return Err(WebSocketChannelErrorCode::UnsupportedOperationVersion);
        }
        if at_capacity(operation) {
            return Err(arkret_wire::ErrorCode::RateLimited.into());
        }
        Ok((operation, self.into_parameters()?))
    }

    pub fn operation(
        &self,
    ) -> std::result::Result<WebSocketOperationId, WebSocketChannelErrorCode> {
        let selector = self
            .selector
            .as_deref()
            .ok_or(WebSocketChannelErrorCode::OperationSelectorRequired)?;
        WebSocketOperationId::from_wire(selector)
            .ok_or(WebSocketChannelErrorCode::UnsupportedOperationVersion)
    }

    pub fn into_parameters(
        self,
    ) -> std::result::Result<WebSocketOpenParameters, WebSocketChannelErrorCode> {
        let operation = self.operation()?;
        let invalid = WebSocketChannelErrorCode::ParamInvalid;
        let value = self.parameters.ok_or(invalid)?;
        if value
            .as_object()
            .is_none_or(|object| object.values().any(serde_json::Value::is_null))
        {
            return Err(invalid);
        }
        let parameters =
            WebSocketOpenParameters::from_value_for(operation, value).map_err(|_| invalid)?;
        match &parameters {
            WebSocketOpenParameters::Account(p) => p.validate_structure().map_err(|_| invalid)?,
            WebSocketOpenParameters::Events(p) => p.validate_structure().map_err(|_| invalid)?,
            WebSocketOpenParameters::Signal(_) => {}
        }
        parameters
            .validate_for(operation)
            .map_err(|_| WebSocketChannelErrorCode::CursorInvalid)?;
        Ok(parameters)
    }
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
        let mut value: serde_json::Value = self.decode(bytes)?;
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
                    "kind" | "channel_key" | "operation" | "parameters"
                )
            }) {
                return Err(protocol("open has an unknown field"));
            }
            let channel_key = object
                .get("channel_key")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| protocol("open requires channel_key"))?;
            validate_websocket_channel_key(channel_key)
                .map_err(|_| protocol("invalid channel_key"))?;
            let selector = object
                .get("operation")
                .map(|v| {
                    v.as_str()
                        .filter(|s| {
                            (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
                        })
                        .map(str::to_owned)
                        .ok_or_else(|| protocol("invalid operation selector"))
                })
                .transpose()?;
            if object.get("parameters").is_some_and(|v| !v.is_object()) {
                return Err(protocol("open parameters must be an object"));
            }
            return Ok(WebSocketClientIngress::Open(WebSocketOpenEnvelope {
                channel_key: channel_key.to_owned(),
                selector,
                parameters: value.get_mut("parameters").map(serde_json::Value::take),
            }));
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
        if let Some(operation) = frame.channel_key().and_then(operation_for) {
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

use arkret_canonical::string_marker;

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
    pub wait_for: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_list_parameters: Option<RealmListParameters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "filter_replaced")]
    pub replace_filter: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_authority_signatures: Option<bool>,
}

impl WebSocketAccountOpenParameters {
    pub fn validate(&self) -> Result<()> {
        self.validate_structure()?;
        if let Some(after) = &self.after {
            validate_stream_cursor(after, "account open after")?;
        }
        if let Some(wait_for) = &self.wait_for {
            validate_stream_cursor(wait_for, "account open wait_for")?;
        }
        Ok(())
    }

    fn validate_structure(&self) -> Result<()> {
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
        self.validate_structure()?;
        if let Some(after) = &self.after {
            validate_stream_cursor(after, "events open after")?;
        }
        Ok(())
    }

    fn validate_structure(&self) -> Result<()> {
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

/// The `parameters` member, selected by the channel's `operation`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WebSocketOpenParameters {
    Account(WebSocketAccountOpenParameters),
    Events(WebSocketEventsOpenParameters),
    Signal(WebSocketSignalOpenParameters),
}

impl WebSocketOpenParameters {
    /// Decode the `parameters` member of an `open` frame under the shape its
    /// sibling `operation` selects.
    ///
    /// The three shapes overlap on the wire -- `{}` satisfies the Signal shape
    /// and equally the all-optional branch of the account shape -- so the
    /// operation is the only discriminator, exactly as
    /// `websocket-frame.schema.json` pins one `operation` const per `open`
    /// branch.
    pub fn from_value_for(
        operation: WebSocketOperationId,
        value: serde_json::Value,
    ) -> serde_json::Result<Self> {
        Ok(match operation {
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
    pub fn validate_for(&self, operation: WebSocketOperationId) -> Result<()> {
        match (self, operation) {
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
// `websocket-frame.schema.json#/$defs/welcome` after `connection_nonce`.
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

#[cfg(test)]
mod tests;

mod frames;
pub use frames::*;
