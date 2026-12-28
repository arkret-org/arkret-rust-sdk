//! Call-state and call-participant payloads.

use arkret_canonical::Timestamp;
use arkret_models_crypto::EncryptedAttachmentKeyRef;
use arkret_wire::{ActorId, CurrentRevision, DidCoreId, ExporterLabelId, SchemaId};
use serde::{Deserialize, Serialize};

use crate::internal_prelude::*;

impl ParticipantBinding {
    /// schema id for the participant_binding signing envelope.
    pub const SCHEMA: &'static str = arkret_wire::DomainSeparationId::MEDIA_PARTICIPANT_BINDING_V1;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallParticipantMedia {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "audio_enabled")]
    pub audio: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "video_enabled")]
    pub video: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "screen_share_enabled")]
    pub screen: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallAnswerInvitation {
    pub invitation_digest: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

impl CallAnswerInvitation {
    pub fn from_invitation(
        invitation: &crate::call_invitation::CallInvitationEnvelope,
    ) -> Result<Self> {
        Ok(Self {
            invitation_digest: crate::call_invitation::canonical_request_digest(invitation)?,
            expires_at: invitation.expires_at,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "CallParticipantWire")]
pub struct CallParticipant {
    pub actor_id: ActorId,
    pub endpoint: EndpointId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub joined_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub foci_preferred: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub participant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub participant_binding: Option<ParticipantBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub media: Option<CallParticipantMedia>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_wire::deserialize_optional_focus_identifier")]
    pub focus_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub answer_invitation: Option<CallAnswerInvitation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallParticipantWire {
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    answer_invitation: Option<CallAnswerInvitation>,
    actor_id: ActorId,
    endpoint: EndpointId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    joined_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    foci_preferred: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    participant_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    participant_binding: Option<ParticipantBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    media: Option<CallParticipantMedia>,
    #[serde(
        default,
        deserialize_with = "arkret_wire::deserialize_optional_focus_identifier"
    )]
    focus_handle: Option<String>,
}

impl TryFrom<CallParticipantWire> for CallParticipant {
    type Error = &'static str;

    fn try_from(value: CallParticipantWire) -> std::result::Result<Self, Self::Error> {
        let participant = Self {
            answer_invitation: value.answer_invitation,
            actor_id: value.actor_id,
            endpoint: value.endpoint,
            joined_at: value.joined_at,
            foci_preferred: value.foci_preferred,
            participant_id: value.participant_id,
            participant_binding: value.participant_binding,
            media: value.media,
            focus_handle: value.focus_handle,
        };
        participant.validate_binding_carrier()?;
        Ok(participant)
    }
}

impl CallParticipant {
    pub fn validate_binding_carrier(&self) -> std::result::Result<(), &'static str> {
        if let Some(binding) = &self.answer_invitation {
            let digest = binding
                .invitation_digest
                .strip_prefix("sha256:")
                .unwrap_or("");
            if self.participant_binding.is_some()
                || digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || !self.signed_media().is_ok_and(|m| m.is_nonempty())
            {
                return Err("invalid P2P answer invitation binding or media range");
            }
        }
        if let Some(focus) = &self.focus_handle {
            validate_bounded_non_typed_identifier(focus, 64)?;
        }
        if self.participant_binding.is_some() {
            self.signed_media()
                .map_err(|_| "participant binding requires the complete issued media range")?;
        }

        if self
            .joined_at
            .is_some_and(|at| at.as_millisecond().rem_euclid(300_000) != 0)
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        let present = [
            self.participant_id.is_some(),
            self.participant_binding.is_some(),
            self.focus_handle.is_some(),
        ];
        if present.iter().any(|present| *present) && !present.iter().all(|present| *present) {
            return Err(
                "SFU roster entry requires participant_id, participant_binding and focus_handle together",
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallParticipantRemovalAction {
    Kick,
    Ban,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallParticipantRemoval {
    pub actor_id: ActorId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<EndpointId>,
    pub action: CallParticipantRemovalAction,
    pub removed_by: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub removed_at: Timestamp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
// Tagged wire union; boxing a variant changes the public constructor shape
// without changing the JSON.
#[allow(clippy::large_enum_variant)]
pub enum CallRosterDelta {
    Join {
        participant: CallParticipant,
    },
    Leave {
        actor_id: ActorId,
        endpoint: EndpointId,
        /// Exact source Commit ID of the complete roster value the producer read.
        expected_commit_id: StreamCommitId,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        end_if_empty: Option<bool>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum CallModerationDelta {
    RemoveParticipant {
        removal: CallParticipantRemoval,
    },
    RestoreParticipant {
        actor_id: ActorId,
        restored_by: DidCoreId,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        restored_at: Timestamp,
        /// Exact source Commit ID of the complete moderation axis the producer read.
        expected_commit_id: StreamCommitId,
    },
    StopTrack {
        actor_id: ActorId,
        endpoint: EndpointId,
        track_id: String,
        media: CallModeratedTrackMedia,
    },
}

/// The unique byte-exact capture segment leaf, shared with current selectors.
pub use arkret_wire::CallRecordingId;

/// Closed failure-code subset used by recording, transcription and artifact
/// deletion (`call-state.md`). These are 200-OK / Event payload domain failure
/// codes, distinct from HTTP Problem `ReasonCode` values (`0806`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CallCaptureFailureReasonCode(String);

impl CallCaptureFailureReasonCode {
    pub const MEDIA_NEGOTIATION_TIMEOUT: &'static str = "media_negotiation_timeout";
    pub const PERMISSION_DENIED: &'static str = "permission_denied";
    pub const BACKEND_UNAVAILABLE: &'static str = "backend_unavailable";
    pub const MEDIA_SOURCE_UNAVAILABLE: &'static str = "media_source_unavailable";
    pub const STORAGE_FAILED: &'static str = "storage_failed";
    pub const POLICY_REVOKED: &'static str = "policy_revoked";
    pub const INTEGRITY_FAILED: &'static str = "integrity_failed";

    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !call_capture_failure_reason_code_is_valid(&value) {
            return schema_violation("invalid call capture failure_reason_code");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Serialize for CallCaptureFailureReasonCode {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CallCaptureFailureReasonCode {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordingMode {
    #[serde(rename = "audio")]
    AudioOnly,
    #[serde(rename = "audio_video")]
    AudioVideo,
}

pub use arkret_models_crypto::RecordingCaptureKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VisibleCaptureNotice;

impl Serialize for VisibleCaptureNotice {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bool(true)
    }
}

impl<'de> Deserialize<'de> for VisibleCaptureNotice {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if bool::deserialize(deserializer)? {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom("visible_notice must be true"))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CaptureProducer {
    MediaService {
        service_id: DidCoreId,
    },
    ParticipantEndpoint {
        actor_id: ActorId,
        endpoint: EndpointId,
    },
}

impl CaptureProducer {
    /// Direct and project Realms share the same wire scope. The admitting
    /// Station distinguishes them against the authorized founding original.
    fn validate_initiator(&self, scope: &ScopeRef, grant: Option<&GrantId>) -> Result<()> {
        scope.validate_chat()?;
        if matches!(self, Self::MediaService { .. }) && grant.is_none() {
            return schema_violation("capture grant does not match its producer and parent scope");
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum CaptureOrigin {
    MediaService {
        #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
        focus_handle: String,
        media_service_id: DidCoreId,
    },
    ParticipantEndpoint {
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        epoch_id: u64,
        producer_actor_id: ActorId,
        producer_endpoint: EndpointId,
    },
}
impl CaptureOrigin {
    pub fn producer(&self) -> CaptureProducer {
        match self {
            Self::MediaService {
                media_service_id, ..
            } => CaptureProducer::MediaService {
                service_id: media_service_id.clone(),
            },
            Self::ParticipantEndpoint {
                producer_actor_id,
                producer_endpoint,
                ..
            } => CaptureProducer::ParticipantEndpoint {
                actor_id: producer_actor_id.clone(),
                endpoint: producer_endpoint.clone(),
            },
        }
    }
    pub fn validate_for_scope(&self, scope: &ScopeRef) -> Result<()> {
        scope.validate_chat()?;
        match self {
            Self::MediaService { focus_handle, .. } if scope.as_realm_scope().is_some() => {
                validate_bounded_non_typed_identifier(focus_handle, 256)
                    .map_err(|e| WireError::Protocol(format!("invalid focus_handle: {e}")))
            }
            Self::ParticipantEndpoint {
                producer_actor_id, ..
            } if producer_actor_id.as_account_id().is_some() => producer_actor_id.validate(),
            _ => schema_violation("capture producer unavailable for this scope"),
        }
    }
}

/// Typed payload for `ak.call.recording.start`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CallRecordingStartPayloadWire")]
pub struct CallRecordingStartPayload {
    pub call_id: CallId,
    pub recording_id: CallRecordingId,
    pub capture_producer: CaptureProducer,
    pub capture_kind: RecordingCaptureKind,
    #[serde(rename = "recording_media_kind")]
    pub mode: RecordingMode,
    pub visible_notice: VisibleCaptureNotice,
    pub capture_metadata: RecordingStartMetadata,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallRecordingStartPayloadWire {
    call_id: CallId,
    recording_id: CallRecordingId,
    capture_producer: CaptureProducer,
    capture_kind: RecordingCaptureKind,
    #[serde(rename = "recording_media_kind")]
    mode: RecordingMode,
    visible_notice: VisibleCaptureNotice,
    capture_metadata: RecordingStartMetadata,
}

impl TryFrom<CallRecordingStartPayloadWire> for CallRecordingStartPayload {
    type Error = &'static str;

    fn try_from(value: CallRecordingStartPayloadWire) -> std::result::Result<Self, Self::Error> {
        let payload = Self {
            call_id: value.call_id,
            recording_id: value.recording_id,
            capture_producer: value.capture_producer,
            capture_kind: value.capture_kind,
            mode: value.mode,
            visible_notice: value.visible_notice,
            capture_metadata: value.capture_metadata,
        };
        payload.validate()?;
        Ok(payload)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordingStartMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_ref: Option<EncryptedAttachmentKeyRef>,
    pub retention: CallRecordingRetention,
}

impl<'de> Deserialize<'de> for RecordingStartMetadata {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(
                default,
                deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
            )]
            key_ref: Option<EncryptedAttachmentKeyRef>,
            retention: CallRecordingRetention,
        }

        let wire = Wire::deserialize(deserializer)?;
        if wire.retention.consent_confirmed != Some(true) {
            return Err(serde::de::Error::custom(
                "recording start retention.consent_confirmed must be true",
            ));
        }
        Ok(Self {
            key_ref: wire.key_ref,
            retention: wire.retention,
        })
    }
}

impl CallRecordingStartPayload {
    /// Construct a signed Start candidate only after both caller decisions.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        call_id: CallId,
        recording_id: CallRecordingId,
        capture_producer: CaptureProducer,
        capture_kind: RecordingCaptureKind,
        mode: RecordingMode,
        key_ref: Option<EncryptedAttachmentKeyRef>,
        visible_notice: bool,
        consent_confirmed: bool,
    ) -> std::result::Result<Self, &'static str> {
        if !visible_notice || !consent_confirmed {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        let payload = Self {
            call_id,
            recording_id,
            capture_producer,
            capture_kind,
            mode,
            visible_notice: VisibleCaptureNotice,
            capture_metadata: RecordingStartMetadata {
                key_ref,
                retention: CallRecordingRetention {
                    retention_expires_at: None,
                    deletion_trigger: None,
                    audit_lock: None,
                    consent_confirmed: Some(consent_confirmed),
                },
            },
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn validate(&self) -> std::result::Result<(), &'static str> {
        if self.capture_metadata.retention.consent_confirmed != Some(true) {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        if self.capture_metadata.key_ref.is_none() {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        Ok(())
    }
}

#[cfg(test)]
mod call_current_tests;

include!("generated/call_contracts.rs");

#[cfg(test)]
mod answer_invitation_tests {
    use serde_json::json;

    use super::*;
    use crate::call_invitation::CallInvitationEnvelope;

    #[test]
    fn exact_inviter_proof_and_holder_are_bound_by_the_answering_event() {
        let account = json!({"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:home.example"});
        let wire = json!({
            "inviter_actor_id": {"kind":"account","account_id":account},
            "holder_account_id": {"principal_id":"ak:did_core:web:bob.example","station_id":"ak:did_core:web:away.example"},
            "scope_ref":{"kind":"realm","realm_id":"ak:realm:AXhKITzz2LgqYwjEx7_O3gNJ1DFsB6563X_fKZ-Lqk1X"},
            "call_id":"ak:call:Ab5NM2EJKVnWjstBk6Hh6Q97zhPVFnxnEPiW4EnnDZji",
            "media":{"audio_enabled":true,"video_enabled":true,"screen_share_enabled":false},
            "envelope_digest":format!("sha256:{}", "1".repeat(64)), "expires_at":"2026-11-29T00:01:00.000Z",
            "proof":{"verification_method":"did:web:alice.example#device","signature":"fixture-inviter-signature"}
        });
        for rejected in [
            json!({"kind":"sidecar","realm_id":wire["scope_ref"]["realm_id"],"sidecar_id":format!("ak:sidecar:{}", "A".repeat(44))}),
            json!({"kind":"realm_control","realm_id":wire["scope_ref"]["realm_id"]}),
            json!({"kind":"realm_genesis"}),
        ] {
            let mut input = wire.clone();
            input["scope_ref"] = rejected;
            assert!(serde_json::from_value::<CallInvitationEnvelope>(input).is_err());
        }
        let mut invitation: CallInvitationEnvelope = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(&invitation).unwrap(), wire);
        let mut invalid = invitation.clone();
        invalid.scope_ref = ScopeRef::RealmGenesis;
        assert!(serde_json::to_value(&invalid).is_err());
        let binding = CallAnswerInvitation::from_invitation(&invitation).unwrap();
        assert_eq!(binding.expires_at, invitation.expires_at);
        assert_eq!(
            binding.invitation_digest,
            "sha256:205814bf2c656017d61a1c53e8fab564cfea6e4f1f7e59b9362ec3f2c46d7306"
        );
        assert_ne!(binding.invitation_digest, invitation.envelope_digest);
        invitation.proof.signature.push('2');
        assert_ne!(
            binding,
            CallAnswerInvitation::from_invitation(&invitation).unwrap()
        );
        invitation.proof.signature.pop();
        invitation.holder_account_id = serde_json::from_value(account).unwrap();
        assert_ne!(
            binding,
            CallAnswerInvitation::from_invitation(&invitation).unwrap()
        );
    }
}

mod recording;
pub use recording::*;
mod transcript;
pub use transcript::*;
mod validation;
pub use validation::*;
