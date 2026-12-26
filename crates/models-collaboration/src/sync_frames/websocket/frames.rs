use super::*;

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
        connection_nonce: String,
        nonce: String,
        expires_at: Timestamp,
    },
    Welcome {
        limits: WebSocketConnectionLimits,
        authentication_expires_at: Timestamp,
    },
    Opened {
        channel_key: String,
    },
    Data {
        channel_key: String,
        payload: WebSocketDataPayload,
    },
    ChannelControl {
        channel_key: String,
        payload: WebSocketChannelControlPayload,
    },
    ConnectionControl {
        payload: WebSocketConnectionDrainPayload,
    },
    ChannelError {
        channel_key: String,
        error: WebSocketTransportError<WebSocketChannelErrorCode>,
    },
    ConnectionError {
        error: WebSocketTransportError,
    },
    Closed {
        channel_key: String,
        reason: WebSocketClosedReason,
    },
    Ping {
        ping_nonce: String,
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
pub(super) enum ServerFrameWire {
    Challenge {
        connection_nonce: String,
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
        channel_key: String,
    },
    Data(DataBodyWire),
    Control(ControlBodyWire),
    Error(ErrorBodyWire),
    Closed {
        channel_key: String,
        #[serde(rename = "reason_code")]
        reason: WebSocketClosedReason,
    },
    Ping {
        ping_nonce: String,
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
pub(super) enum DataBodyWire {
    Account {
        channel_key: String,
        payload: Box<AccountSubscribeFrame>,
    },
    Events {
        channel_key: String,
        payload: Box<CommittedEventSubscribeFrame>,
    },
    Signal {
        channel_key: String,
        payload: Box<arkret_wire::SignalEnvelope>,
        delivery_authority: Box<crate::SignalDeliveryAuthority>,
    },
}

// The presence of channel_key selects the channel variant.
#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum ControlBodyWire {
    Channel {
        channel_key: String,
        payload: WebSocketChannelControlPayload,
    },
    Connection {
        payload: WebSocketConnectionDrainPayload,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum ErrorBodyWire {
    Channel {
        channel_key: String,
        error: WebSocketTransportError<WebSocketChannelErrorCode>,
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
                connection_nonce,
                nonce,
                expires_at,
            } => Self::Challenge {
                connection_nonce,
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
            WebSocketServerFrame::Opened { channel_key } => Self::Opened { channel_key },
            WebSocketServerFrame::Data {
                channel_key,
                payload,
            } => Self::Data(match payload {
                WebSocketDataPayload::Account(payload) => DataBodyWire::Account {
                    channel_key,
                    payload,
                },
                WebSocketDataPayload::Events(payload) => DataBodyWire::Events {
                    channel_key,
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
                        channel_key,
                        payload: Box::new(envelope),
                        delivery_authority: Box::new(delivery_authority),
                    }
                }
            }),
            WebSocketServerFrame::ChannelControl {
                channel_key,
                payload,
            } => Self::Control(ControlBodyWire::Channel {
                channel_key,
                payload,
            }),
            WebSocketServerFrame::ConnectionControl { payload } => {
                Self::Control(ControlBodyWire::Connection { payload })
            }
            WebSocketServerFrame::ChannelError { channel_key, error } => {
                Self::Error(ErrorBodyWire::Channel { channel_key, error })
            }
            WebSocketServerFrame::ConnectionError { error } => {
                Self::Error(ErrorBodyWire::Connection { error })
            }
            WebSocketServerFrame::Closed {
                channel_key,
                reason,
            } => Self::Closed {
                channel_key,
                reason,
            },
            WebSocketServerFrame::Ping {
                ping_nonce,
                sent_at,
            } => Self::Ping {
                ping_nonce,
                sent_at,
            },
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
                connection_nonce,
                nonce,
                expires_at,
            } => Self::Challenge {
                connection_nonce,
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
            ServerFrameWire::Opened { channel_key } => Self::Opened { channel_key },
            ServerFrameWire::Data(data) => match data {
                DataBodyWire::Account {
                    channel_key,
                    payload,
                } => Self::Data {
                    channel_key,
                    payload: WebSocketDataPayload::Account(payload),
                },
                DataBodyWire::Events {
                    channel_key,
                    payload,
                } => Self::Data {
                    channel_key,
                    payload: WebSocketDataPayload::Events(payload),
                },
                DataBodyWire::Signal {
                    channel_key,
                    payload,
                    delivery_authority,
                } => Self::Data {
                    channel_key,
                    payload: WebSocketDataPayload::Signal(Box::new(SignalStreamFrame::signal(
                        *payload,
                        *delivery_authority,
                    ))),
                },
            },
            ServerFrameWire::Control(ControlBodyWire::Channel {
                channel_key,
                payload,
            }) => Self::ChannelControl {
                channel_key,
                payload,
            },
            ServerFrameWire::Control(ControlBodyWire::Connection { payload }) => {
                Self::ConnectionControl { payload }
            }
            ServerFrameWire::Error(ErrorBodyWire::Channel { channel_key, error }) => {
                Self::ChannelError { channel_key, error }
            }
            ServerFrameWire::Error(ErrorBodyWire::Connection { error }) => {
                Self::ConnectionError { error }
            }
            ServerFrameWire::Closed {
                channel_key,
                reason,
            } => Self::Closed {
                channel_key,
                reason,
            },
            ServerFrameWire::Ping {
                ping_nonce,
                sent_at,
            } => Self::Ping {
                ping_nonce,
                sent_at,
            },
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
    pub fn channel_key(&self) -> Option<&str> {
        match self {
            Self::Opened { channel_key, .. }
            | Self::Data { channel_key, .. }
            | Self::ChannelControl { channel_key, .. }
            | Self::ChannelError { channel_key, .. }
            | Self::Closed { channel_key, .. } => Some(channel_key),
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
        if let Some(channel_key) = self.channel_key() {
            validate_websocket_channel_key(channel_key)?;
        }
        match self {
            Self::Challenge {
                connection_nonce,
                nonce,
                ..
            } => {
                validate_websocket_opaque_id(connection_nonce, "connection_nonce")?;
                validate_websocket_opaque_id(nonce, "nonce")?;
            }
            Self::ReauthRequired { nonce, .. } => validate_websocket_opaque_id(nonce, "nonce")?,
            Self::Welcome { limits, .. } => limits.validate()?,
            Self::Data { payload, .. } => payload.validate()?,
            Self::ChannelControl { payload, .. } => payload.validate()?,
            Self::ConnectionControl { payload, .. } => payload.validate()?,
            Self::ChannelError { error, .. } => error.validate()?,
            Self::ConnectionError { error } => error.validate()?,
            Self::Ping { ping_nonce, .. } => validate_websocket_ping_nonce(ping_nonce)?,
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
// `operation`, and an untagged decode of the parameters alone would resolve
// an empty object to the account shape and make the Signal channel unopenable.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WebSocketClientFrame {
    Authenticate {
        connection_nonce: String,
        session_grant: String,
        dpop_proof: String,
    },
    Open {
        channel_key: String,
        operation: WebSocketOperationId,
        parameters: WebSocketOpenParameters,
    },
    Close {
        channel_key: String,
        #[serde(rename = "reason_code")]
        reason: WebSocketCloseReason,
    },
    Pong {
        ping_nonce: String,
    },
}

/// Deserialization mirror for [`WebSocketClientFrame`].
///
/// `open` holds its `parameters` undecoded so the sibling `operation` can
/// select the shape; every other variant mirrors the public one field for
/// field.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum ClientFrameWire {
    Authenticate {
        connection_nonce: String,
        session_grant: String,
        dpop_proof: String,
    },
    Open {
        channel_key: String,
        operation: WebSocketOperationId,
        parameters: serde_json::Value,
    },
    Close {
        channel_key: String,
        #[serde(rename = "reason_code")]
        reason: WebSocketCloseReason,
    },
    Pong {
        ping_nonce: String,
    },
}

impl<'de> Deserialize<'de> for WebSocketClientFrame {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Ok(match ClientFrameWire::deserialize(deserializer)? {
            ClientFrameWire::Authenticate {
                connection_nonce,
                session_grant,
                dpop_proof,
            } => Self::Authenticate {
                connection_nonce,
                session_grant,
                dpop_proof,
            },
            ClientFrameWire::Open {
                channel_key,
                operation,
                parameters,
            } => Self::Open {
                channel_key,
                operation,
                parameters: WebSocketOpenParameters::from_value_for(operation, parameters)
                    .map_err(serde::de::Error::custom)?,
            },
            ClientFrameWire::Close {
                channel_key,
                reason,
            } => Self::Close {
                channel_key,
                reason,
            },
            ClientFrameWire::Pong { ping_nonce } => Self::Pong { ping_nonce },
        })
    }
}

impl WebSocketClientFrame {
    pub fn channel_key(&self) -> Option<&str> {
        match self {
            Self::Open { channel_key, .. } | Self::Close { channel_key, .. } => Some(channel_key),
            _ => None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(channel_key) = self.channel_key() {
            validate_websocket_channel_key(channel_key)?;
        }
        match self {
            Self::Authenticate {
                connection_nonce,
                session_grant,
                dpop_proof,
            } => {
                validate_websocket_opaque_id(connection_nonce, "connection_nonce")?;
                validate_websocket_session_grant(session_grant)?;
                validate_compact_jws(dpop_proof)?;
            }
            Self::Open {
                operation,
                parameters,
                ..
            } => parameters.validate_for(*operation)?,
            Self::Close { .. } => {}
            Self::Pong { ping_nonce } => validate_websocket_ping_nonce(ping_nonce)?,
        }
        Ok(())
    }
}

/// Minimum and maximum compact-JWS length the frame schema admits.
pub const WEBSOCKET_MIN_PROOF_CHARS: usize = 32;

/// Upper bound on a DPoP proof carried in an `authenticate` frame.
pub const WEBSOCKET_MAX_PROOF_CHARS: usize = 16_384;

pub(super) fn validate_compact_jws(value: &str) -> Result<()> {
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
    pub channel_key: String,
    pub operation: WebSocketOperationId,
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
    pub(super) phase: WebSocketConnectionPhase,
    pub(super) connection_nonce: Option<String>,
    pub(super) limits: Option<WebSocketConnectionLimits>,
    pub(super) channels: Vec<WebSocketChannel>,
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
            connection_nonce: None,
            limits: None,
            channels: Vec::new(),
        }
    }

    pub const fn phase(&self) -> WebSocketConnectionPhase {
        self.phase
    }

    pub fn connection_nonce(&self) -> Option<&str> {
        self.connection_nonce.as_deref()
    }

    pub const fn limits(&self) -> Option<&WebSocketConnectionLimits> {
        self.limits.as_ref()
    }

    pub fn channel(&self, channel_key: &str) -> Option<&WebSocketChannel> {
        self.channels
            .iter()
            .find(|channel| channel.channel_key == channel_key)
    }

    pub fn open_channels(&self) -> impl Iterator<Item = &WebSocketChannel> {
        self.channels.iter().filter(|channel| !channel.closed)
    }

    /// Record one client frame the local side is about to send.
    pub fn observe_client(&mut self, frame: &WebSocketClientFrame) -> Result<()> {
        frame.validate()?;
        match frame {
            WebSocketClientFrame::Authenticate {
                connection_nonce, ..
            } => {
                if self.phase != WebSocketConnectionPhase::AwaitingAuthentication {
                    return Err(protocol_error(
                        "authenticate is only valid after a challenge",
                    ));
                }
                if self.connection_nonce.as_deref() != Some(connection_nonce.as_str()) {
                    return Err(protocol_error(
                        "authenticate names a different connection_nonce than the challenge",
                    ));
                }
            }
            WebSocketClientFrame::Open {
                channel_key,
                operation,
                ..
            } => {
                if self.phase != WebSocketConnectionPhase::Ready {
                    return Err(protocol_error(
                        "channels may only be opened on a ready connection",
                    ));
                }
                if self.channel(channel_key).is_some() {
                    return Err(protocol_error("channel_key is already in use"));
                }
                if let Some(limits) = &self.limits
                    && self.open_channels().count() >= limits.max_channel_count as usize
                {
                    return Err(protocol_error(
                        "opening this channel would exceed max_channel_count",
                    ));
                }
                self.channels.push(WebSocketChannel {
                    channel_key: channel_key.clone(),
                    operation: *operation,
                    resume_cursor: None,
                    closed: false,
                });
            }
            WebSocketClientFrame::Close { channel_key, .. } => {
                self.require_open_channel(channel_key)?;
            }
            WebSocketClientFrame::Pong { .. } => {}
        }
        Ok(())
    }

    /// Record one server frame the local side just received.
    pub fn observe_server(&mut self, frame: &WebSocketServerFrame) -> Result<()> {
        frame.validate()?;
        match frame {
            WebSocketServerFrame::Challenge {
                connection_nonce, ..
            } => {
                if self.phase != WebSocketConnectionPhase::AwaitingChallenge {
                    return Err(protocol_error("challenge arrived out of order"));
                }
                self.connection_nonce = Some(connection_nonce.clone());
                self.phase = WebSocketConnectionPhase::AwaitingAuthentication;
            }
            WebSocketServerFrame::Welcome { limits, .. } => {
                if self.phase != WebSocketConnectionPhase::AwaitingAuthentication {
                    return Err(protocol_error("welcome arrived out of order"));
                }
                self.limits = Some(*limits);
                self.phase = WebSocketConnectionPhase::Ready;
            }
            WebSocketServerFrame::Opened { channel_key } => {
                self.require_open_channel_mut(channel_key)?;
            }
            WebSocketServerFrame::Data {
                channel_key,
                payload,
            } => {
                let cursor = data_payload_cursor(payload);
                let channel = self.require_open_channel_mut(channel_key)?;
                if data_payload_operation(payload) != channel.operation {
                    return Err(protocol_error(
                        "data payload does not match channel operation",
                    ));
                }
                if let Some(cursor) = cursor {
                    channel.resume_cursor = Some(cursor);
                }
            }
            WebSocketServerFrame::ChannelControl {
                channel_key,
                payload,
                ..
            } => {
                let cursor = channel_control_cursor(payload);
                let terminal = payload.is_terminal();
                let channel = self.require_open_channel_mut(channel_key)?;
                if channel_control_operation(payload)
                    .is_some_and(|operation| operation != channel.operation)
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
            WebSocketServerFrame::ChannelError { channel_key, error } => {
                if error.code == WebSocketChannelErrorCode::ChannelKeyReused {
                    self.require_channel_mut(channel_key)?;
                } else {
                    self.require_open_channel_mut(channel_key)?.closed = true;
                }
            }
            WebSocketServerFrame::ConnectionError { .. } => {
                self.phase = WebSocketConnectionPhase::Closed;
                for channel in &mut self.channels {
                    channel.closed = true;
                }
            }
            WebSocketServerFrame::Closed { channel_key, .. } => {
                self.require_channel_mut(channel_key)?.closed = true;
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

    pub(super) fn require_channel_mut(
        &mut self,
        channel_key: &str,
    ) -> Result<&mut WebSocketChannel> {
        self.channels
            .iter_mut()
            .find(|channel| channel.channel_key == channel_key)
            .ok_or_else(|| protocol_error("frame names a channel this connection never opened"))
    }

    pub(super) fn require_open_channel_mut(
        &mut self,
        channel_key: &str,
    ) -> Result<&mut WebSocketChannel> {
        let channel = self.require_channel_mut(channel_key)?;
        if channel.closed {
            return Err(protocol_error("frame arrived on a closed channel"));
        }
        Ok(channel)
    }

    pub(super) fn require_open_channel(&self, channel_key: &str) -> Result<&WebSocketChannel> {
        let channel = self
            .channel(channel_key)
            .ok_or_else(|| protocol_error("frame names a channel this connection never opened"))?;
        if channel.closed {
            return Err(protocol_error("frame arrived on a closed channel"));
        }
        Ok(channel)
    }
}

pub(super) fn data_payload_cursor(payload: &WebSocketDataPayload) -> Option<String> {
    match payload {
        WebSocketDataPayload::Account(frame) => frame.cursor.clone(),
        WebSocketDataPayload::Events(_) => None,
        WebSocketDataPayload::Signal(_) => None,
    }
}

pub(super) fn data_payload_operation(payload: &WebSocketDataPayload) -> WebSocketOperationId {
    match payload {
        WebSocketDataPayload::Account(_) => WebSocketOperationId::AccountStreamSubscribe,
        WebSocketDataPayload::Events(_) => WebSocketOperationId::CommittedEventStreamSubscribe,
        WebSocketDataPayload::Signal(_) => WebSocketOperationId::SignalStreamSubscribe,
    }
}

pub(super) fn channel_control_operation(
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

pub(super) fn channel_control_cursor(payload: &WebSocketChannelControlPayload) -> Option<String> {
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
    pub channel_key: String,
    pub operation: WebSocketOperationId,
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
                channel_key: channel.channel_key.clone(),
                operation: channel.operation,
                resume_cursor: channel.resume_cursor.clone(),
            })
            .collect()
    }
}
