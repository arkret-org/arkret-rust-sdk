//! Closed media backend identifier shared with Realm media policy payloads.

use serde::{Deserialize, Serialize};

/// Mirrors the wire enum `settings.media_service.foci[].focus_kind`. The registry is
/// closed, so successful deserialization *is* the known-backend check: an
/// unrecognized label fails to deserialize rather than surviving as a
/// catch-all variant, and receivers MUST fail closed with
/// [`ReasonCode::UNKNOWN_FOCUS_TYPE`](arkret_wire::ReasonCode::UNKNOWN_FOCUS_TYPE).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum MediaBackendKind {
    Livekit,
    Mediasoup,
    Janus,
    ArkretNative,
    MoqRelay,
}
