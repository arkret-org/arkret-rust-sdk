//! Closed plaintext carried by encrypted `ak.call.signal` envelopes.

use arkret_wire::{ActorId, CallId, EndpointId, NonEmptyString, Result, WireError, canonical};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallSignalPlaintextKind {
    #[serde(rename = "ak.call.signal")]
    CallSignal,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallSignalKind {
    Invite,
    Offer,
    Answer,
    Candidate,
    Reject,
    Hangup,
    Renegotiate,
    MuteState,
    MediaState,
    Speaking,
    FocusJoin,
    FocusLeave,
    Moderation,
    Error,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionDescriptionType {
    Offer,
    Answer,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionDescription {
    #[serde(rename = "type")]
    pub sdp_type: SessionDescriptionType,
    pub sdp: String,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallMediaSelection {
    #[serde(rename = "audio_enabled")]
    pub audio: bool,
    #[serde(rename = "video_enabled")]
    pub video: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "screen_share_enabled")]
    pub screen: Option<bool>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallInviteSignalData {
    pub lifetime_ms: u64,
    pub media: CallMediaSelection,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallOfferSignalData {
    pub offer: SessionDescription,
    pub media: CallMediaSelection,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallAnswerSignalData {
    pub answer: SessionDescription,
    pub accepted_media: CallMediaSelection,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IceCandidate {
    pub candidate: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub sdp_mid: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub sdp_m_line_index: Option<u32>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallCandidateSignalData {
    pub candidates: Vec<IceCandidate>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallEndSignalData {
    pub reason: NonEmptyString,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallHangupSignalData {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub reason: Option<NonEmptyString>,
}

fn valid_signal_code(code: &str) -> bool {
    code.len() <= 64
        && code.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && code
            .bytes()
            .all(|part| part.is_ascii_lowercase() || part.is_ascii_digit() || part == b'_')
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenegotiationReason {
    AddTrack,
    RemoveTrack,
    CodecChange,
    #[serde(rename = "ice_restart_requested")]
    IceRestart,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRenegotiateSignalData {
    #[serde(rename = "reason_code")]
    pub reason: RenegotiationReason,
    #[serde(rename = "ice_restart_requested")]
    pub ice_restart: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub offer: Option<SessionDescription>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub answer: Option<SessionDescription>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub media: Option<CallMediaSelection>,
}

impl CallRenegotiateSignalData {
    pub fn validate(&self) -> Result<()> {
        if self.offer.is_some() == self.answer.is_some() {
            return Err(WireError::Protocol(
                "renegotiate data requires exactly one of offer or answer".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MuteChangedBy {
    #[serde(rename = "self")]
    SelfActor,
    Moderator,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallMuteStateSignalData {
    pub audio_muted: bool,
    pub video_muted: bool,
    #[serde(rename = "by")]
    pub changed_by: MuteChangedBy,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_actor_id: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_endpoint: Option<EndpointId>,
}

impl CallMuteStateSignalData {
    pub fn validate(&self) -> Result<()> {
        if self.changed_by == MuteChangedBy::Moderator {
            return Err(WireError::Protocol(
                "unsupported_feature: moderator force-mute is deferred in v1".to_owned(),
            ));
        }
        if self.target_actor_id.is_some() || self.target_endpoint.is_some() {
            return Err(WireError::Protocol(
                "self mute forbids target_actor_id and target_endpoint".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenMediaState {
    pub enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub source_id: Option<NonEmptyString>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "audio_enabled")]
    pub with_audio: Option<bool>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallMediaStateSignalData {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub screen: Option<ScreenMediaState>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallSpeakingSignalData {
    pub speaking: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub audio_level: Option<f64>,
}

impl CallSpeakingSignalData {
    pub fn validate(&self) -> Result<()> {
        if self
            .audio_level
            .is_some_and(|level| !(0.0..=1.0).contains(&level))
        {
            return Err(WireError::Protocol(
                "speaking audio_level must be within 0.0..=1.0".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallFocusSignalData {
    pub focus_handle: NonEmptyString,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallModerationAction {
    Kick,
    Ban,
    EndForAll,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallModerationSignalData {
    pub action: CallModerationAction,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_actor_id: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_endpoint: Option<EndpointId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub reason: Option<NonEmptyString>,
}

impl CallModerationSignalData {
    pub fn validate(&self) -> Result<()> {
        let valid_target = match self.action {
            CallModerationAction::Kick => {
                self.target_actor_id.is_some() && self.target_endpoint.is_some()
            }
            CallModerationAction::Ban => {
                self.target_actor_id.is_some() && self.target_endpoint.is_none()
            }
            CallModerationAction::EndForAll => {
                self.target_actor_id.is_none() && self.target_endpoint.is_none()
            }
        };
        if !valid_target {
            return Err(WireError::Protocol(
                "kick/ban moderation requires its target; end_for_all forbids a target".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallErrorSignalData {
    pub code: NonEmptyString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub message: Option<String>,
}

/// Closed binding between `signal_kind` and the corresponding `data` shape.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "signal_kind", content = "data", rename_all = "snake_case")]
pub enum CallSignalData {
    Invite(CallInviteSignalData),
    Offer(CallOfferSignalData),
    Answer(CallAnswerSignalData),
    Candidate(CallCandidateSignalData),
    Reject(CallEndSignalData),
    Hangup(CallHangupSignalData),
    Renegotiate(CallRenegotiateSignalData),
    MuteState(CallMuteStateSignalData),
    MediaState(CallMediaStateSignalData),
    Speaking(CallSpeakingSignalData),
    FocusJoin(CallFocusSignalData),
    FocusLeave(CallFocusSignalData),
    Moderation(CallModerationSignalData),
    Error(CallErrorSignalData),
}

impl CallSignalData {
    pub const fn kind(&self) -> CallSignalKind {
        match self {
            Self::Invite(_) => CallSignalKind::Invite,
            Self::Offer(_) => CallSignalKind::Offer,
            Self::Answer(_) => CallSignalKind::Answer,
            Self::Candidate(_) => CallSignalKind::Candidate,
            Self::Reject(_) => CallSignalKind::Reject,
            Self::Hangup(_) => CallSignalKind::Hangup,
            Self::Renegotiate(_) => CallSignalKind::Renegotiate,
            Self::MuteState(_) => CallSignalKind::MuteState,
            Self::MediaState(_) => CallSignalKind::MediaState,
            Self::Speaking(_) => CallSignalKind::Speaking,
            Self::FocusJoin(_) => CallSignalKind::FocusJoin,
            Self::FocusLeave(_) => CallSignalKind::FocusLeave,
            Self::Moderation(_) => CallSignalKind::Moderation,
            Self::Error(_) => CallSignalKind::Error,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let valid_sdp = |data: &SessionDescription, kind: SessionDescriptionType| {
            data.sdp_type == kind && !data.sdp.is_empty()
        };
        let matches_contract = match self {
            Self::Invite(data) => (1..=120_000).contains(&data.lifetime_ms),
            Self::Offer(data) => valid_sdp(&data.offer, SessionDescriptionType::Offer),
            Self::Answer(data) => valid_sdp(&data.answer, SessionDescriptionType::Answer),
            Self::Candidate(data) => data.candidates.iter().all(|candidate| {
                !candidate.candidate.is_empty()
                    && candidate
                        .sdp_mid
                        .as_ref()
                        .is_none_or(|value| !value.is_empty())
            }),
            Self::Reject(data) => valid_signal_code(data.reason.as_str()),
            Self::Hangup(data) => data
                .reason
                .as_ref()
                .is_none_or(|reason| valid_signal_code(reason.as_str())),
            Self::Renegotiate(data) => {
                data.validate()?;
                data.offer
                    .as_ref()
                    .is_none_or(|offer| valid_sdp(offer, SessionDescriptionType::Offer))
                    && data
                        .answer
                        .as_ref()
                        .is_none_or(|answer| valid_sdp(answer, SessionDescriptionType::Answer))
            }
            Self::MuteState(data) => return data.validate(),
            Self::Speaking(data) => return data.validate(),
            Self::Moderation(data) => return data.validate(),
            Self::MediaState(data) => data
                .screen
                .as_ref()
                .and_then(|screen| screen.source_id.as_ref())
                .is_none_or(|source| !source.as_str().starts_with("ak:")),
            Self::Error(data) => {
                valid_signal_code(data.code.as_str())
                    && data
                        .message
                        .as_ref()
                        .is_none_or(|message| (1..=256).contains(&message.chars().count()))
            }
            Self::FocusJoin(data) | Self::FocusLeave(data) => {
                let id = data.focus_handle.as_str();
                !id.starts_with("ak:") && id.chars().count() <= 256
            }
        };
        if matches_contract {
            Ok(())
        } else {
            Err(WireError::Protocol(
                "call signal data violates its v1 contract".to_owned(),
            ))
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CallSignalPlaintext {
    pub kind: CallSignalPlaintextKind,
    /// Signal-rail dedupe component, third member of the
    /// `(sender_actor_id, sender_endpoint.device_id, scope_ref, payload_sequence)` triple
    /// (`sync/signal.md` §1.1).
    ///
    /// It coexists with [`Self::sequence`] and neither may be omitted: `sequence` is the
    /// per-call anti-rollback sequence monotonic over
    /// `(realm_id, call_id, actor_id, device_id)`, while this one is monotonic
    /// per sender device and signed scope across every Signal the device sends.
    /// Substituting one for the other degrades the receiver dedupe triple.
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub payload_sequence: u64,
    pub call_id: CallId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub sequence: u64,
    #[serde(flatten)]
    pub signal: CallSignalData,
}

#[derive(Deserialize)]
struct CallSignalPlaintextWire {
    kind: CallSignalPlaintextKind,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    payload_sequence: u64,
    call_id: CallId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    sequence: u64,
    #[serde(flatten)]
    signal: CallSignalData,
}

impl<'de> Deserialize<'de> for CallSignalPlaintext {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("call signal plaintext must be an object"))?;
        const FIELDS: [&str; 6] = [
            "kind",
            "payload_sequence",
            "call_id",
            "signal_kind",
            "sequence",
            "data",
        ];
        if object.len() != FIELDS.len()
            || object.keys().any(|field| !FIELDS.contains(&field.as_str()))
        {
            return Err(serde::de::Error::custom(
                "call signal plaintext contains an unknown field",
            ));
        }
        let wire: CallSignalPlaintextWire =
            serde_json::from_value(value).map_err(serde::de::Error::custom)?;
        let CallSignalPlaintextWire {
            kind: CallSignalPlaintextKind::CallSignal,
            payload_sequence,
            call_id,
            sequence,
            signal,
        } = wire;
        Self::new(payload_sequence, call_id, sequence, signal).map_err(serde::de::Error::custom)
    }
}

impl CallSignalPlaintext {
    pub fn new(
        payload_sequence: u64,
        call_id: CallId,
        sequence: u64,
        signal: CallSignalData,
    ) -> Result<Self> {
        signal.validate()?;
        Ok(Self {
            kind: CallSignalPlaintextKind::CallSignal,
            payload_sequence,
            call_id,
            sequence,
            signal,
        })
    }

    pub fn from_plaintext(bytes: &[u8]) -> Result<Self> {
        let plaintext: Self = canonical::from_canonical_json_slice(bytes)?;
        plaintext.signal.validate()?;
        Ok(plaintext)
    }

    pub fn canonical_plaintext(&self) -> Result<Vec<u8>> {
        self.signal.validate()?;
        canonical::canonical_json_bytes(self)
            .map_err(|error| WireError::Protocol(format!("call signal plaintext: {error}")))
    }

    pub const fn signal_kind(&self) -> CallSignalKind {
        self.signal.kind()
    }
}

#[cfg(test)]
mod v1_mute_tests {
    use super::*;

    #[test]
    fn call_signal_hangup_is_opaque_and_ack_is_not_registered() {
        for (kind, data, valid) in [
            ("hangup", serde_json::json!({}), true),
            ("hangup", serde_json::json!({"reason":"user_left"}), true),
            ("hangup", serde_json::json!({"reason":null}), false),
            (
                "hangup",
                serde_json::json!({"reason":"left the room"}),
                false,
            ),
            ("hangup", serde_json::json!({"remaining":0}), false),
            ("reject", serde_json::json!({}), false),
            ("ack", serde_json::json!({}), false),
        ] {
            let result = serde_json::from_value::<CallSignalData>(
                serde_json::json!({"signal_kind":kind,"data":data}),
            );
            assert_eq!(
                result.is_ok_and(|signal| signal.validate().is_ok()),
                valid,
                "{kind}: {data}"
            );
        }
    }

    #[test]
    fn renegotiation_and_screen_state_use_normative_data_fields() {
        let renegotiate = serde_json::json!({
            "signal_kind": "renegotiate",
            "data": {"reason_code": "ice_restart_requested", "ice_restart_requested": true,
                     "offer": {"type": "offer", "sdp": "sdp"}}
        });
        let screen = serde_json::json!({
            "signal_kind": "media_state",
            "data": {"screen": {"enabled": true, "audio_enabled": false}}
        });
        for value in [renegotiate, screen] {
            let decoded: CallSignalData = serde_json::from_value(value.clone()).unwrap();
            decoded.validate().unwrap();
            assert_eq!(serde_json::to_value(decoded).unwrap(), value);
        }
        assert!(
            serde_json::from_value::<ScreenMediaState>(
                serde_json::json!({"enabled": true, "with_audio": false})
            )
            .is_err()
        );
    }

    #[test]
    fn moderator_force_mute_is_rejected_while_self_mute_remains_valid() {
        let mut mute = CallMuteStateSignalData {
            audio_muted: true,
            video_muted: false,
            changed_by: MuteChangedBy::SelfActor,
            target_actor_id: None,
            target_endpoint: None,
        };
        assert!(mute.validate().is_ok());
        mute.changed_by = MuteChangedBy::Moderator;
        assert!(
            mute.validate()
                .unwrap_err()
                .to_string()
                .contains("unsupported_feature")
        );
    }
}
