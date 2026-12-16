//! Call-state and call-participant payloads.

use arkret_models_crypto::EncryptedAttachmentKeyRef;
use arkret_wire::{ActorId, CurrentRevision, DidCoreId, ExporterLabelId, SchemaId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::internal_prelude::*;

impl ParticipantBinding {
    /// AKP-0010 — schema id for the participant_binding signing envelope.
    pub const SCHEMA: &'static str = "ak.media.participant_binding.v1";
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallParticipantMedia {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    #[serde(rename = "audio_enabled")]
    pub audio: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    #[serde(rename = "video_enabled")]
    pub video: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    #[serde(rename = "screen_share_enabled")]
    pub screen: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallAnswerInvitation {
    pub invitation_digest: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_invitation: Option<CallAnswerInvitation>,
    pub actor_id: ActorId,
    pub endpoint: EndpointId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub joined_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foci_preferred: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participant_binding: Option<ParticipantBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<CallParticipantMedia>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_wire::deserialize_optional_focus_identifier")]
    pub focus_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallParticipantWire {
    #[serde(
        default,
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    answer_invitation: Option<CallAnswerInvitation>,
    actor_id: ActorId,
    endpoint: EndpointId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    joined_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    foci_preferred: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    participant_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    participant_binding: Option<ParticipantBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    media: Option<CallParticipantMedia>,
    #[serde(
        default,
        deserialize_with = "arkret_wire::deserialize_optional_focus_identifier"
    )]
    focus_id: Option<String>,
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
            focus_id: value.focus_id,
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
        if let Some(focus) = &self.focus_id {
            validate_bounded_non_typed_identifier(focus, 64)?;
        }
        if self.participant_binding.is_some() {
            self.signed_media()
                .map_err(|_| "participant binding requires the complete issued media range")?;
        }

        if self
            .joined_at
            .is_some_and(|at| at.timestamp_millis().rem_euclid(300_000) != 0)
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        let present = [
            self.participant_id.is_some(),
            self.participant_binding.is_some(),
            self.focus_id.is_some(),
        ];
        if present.iter().any(|present| *present) && !present.iter().all(|present| *present) {
            return Err(
                "SFU roster entry requires participant_id, participant_binding and focus_id together",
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
    pub removed_at: DateTime<Utc>,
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
        restored_at: DateTime<Utc>,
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
/// deletion. Registered values are stored as the generated [`ReasonCode`];
/// only the schema's `x_...` extension form may remain unknown.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CallCaptureFailureReasonCode(ReasonCode);

impl CallCaptureFailureReasonCode {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !call_capture_failure_reason_code_is_valid(&value) {
            return schema_violation("invalid call capture failure_reason_code");
        }
        Ok(Self(ReasonCode::from_wire(&value)))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn reason_code(&self) -> &ReasonCode {
        &self.0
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
        focus_id: String,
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
            Self::MediaService { focus_id, .. } if scope.as_realm_scope().is_some() => {
                validate_bounded_non_typed_identifier(focus_id, 256)
                    .map_err(|e| WireError::Protocol(format!("invalid focus_id: {e}")))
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
    pub fn validate(&self) -> std::result::Result<(), &'static str> {
        if self.capture_metadata.retention.consent_confirmed != Some(true) {
            return Err(ReasonCode::RECORDING_CONSENT_REQUIRED);
        }
        if self.capture_metadata.key_ref.is_none() {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallRecordingEncryptionAlgorithm {
    MlsExporterAeadXchacha20poly1305Stream,
}

impl CallRecordingEncryptionAlgorithm {
    pub const fn as_str(self) -> &'static str {
        "mls_exporter_aead_xchacha20poly1305_stream"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallRecordingDeletionTrigger {
    RetentionExpiry,
    Manual,
    RealmPolicy,
    ParticipantErasure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallRecordingDeletionStatus {
    Pending,
    Completed,
    BlockedByLegalHold,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallRecordingEncryptionContext {
    pub scope_ref: ScopeRef,
    pub call_id: CallId,
    #[serde(flatten)]
    pub origin: CaptureOrigin,
    pub recording_id: CallRecordingId,
    pub recording_start_event_id: EventId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRecordingEncryption {
    pub encryption_algorithm: CallRecordingEncryptionAlgorithm,
    #[serde(deserialize_with = "deserialize_recording_exporter_label")]
    pub exporter_label: String,
    pub context: CallRecordingEncryptionContext,
    pub key_ref: EncryptedAttachmentKeyRef,
    #[serde(deserialize_with = "deserialize_recording_nonce_prefix")]
    pub nonce_prefix: Base64UrlString,
    #[serde(deserialize_with = "deserialize_recording_segment_bytes")]
    pub segment_bytes: u32,
}

fn deserialize_recording_exporter_label<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(d)?;
    if value != ExporterLabelId::RTC_RECORDING_KEY_V1 {
        return Err(serde::de::Error::custom(
            "recording exporter label mismatch",
        ));
    }
    Ok(value)
}

fn deserialize_recording_nonce_prefix<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Base64UrlString, D::Error> {
    let value = Base64UrlString::deserialize(d)?;
    validate_recording_nonce_prefix(&value).map_err(serde::de::Error::custom)?;
    Ok(value)
}

fn deserialize_recording_segment_bytes<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<u32, D::Error> {
    let value = u32::deserialize(d)?;
    if !(arkret_models_crypto::MIN_SEGMENT_SIZE..=arkret_models_crypto::MAX_SEGMENT_SIZE)
        .contains(&value)
    {
        return Err(serde::de::Error::custom(
            "recording segment_bytes outside STREAM bounds",
        ));
    }
    Ok(value)
}

pub fn validate_recording_nonce_prefix(value: &Base64UrlString) -> Result<[u8; 19]> {
    let bytes = arkret_canonical::base64url_decode(value.as_str())
        .map_err(|e| WireError::Protocol(e.to_string()))?;
    if arkret_canonical::base64url_encode(&bytes) != value.as_str() {
        return Err(WireError::Protocol(
            "recording nonce_prefix is not canonical".into(),
        ));
    }
    bytes
        .try_into()
        .map_err(|_| WireError::Protocol("recording nonce_prefix must encode 19 octets".into()))
}

pub fn validate_recording_media_type(value: &str) -> Result<()> {
    let valid_token = |token: &str| {
        !token.is_empty()
            && token.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'+' | b'-')
            })
    };
    if !value
        .split_once('/')
        .is_some_and(|(kind, subtype)| valid_token(kind) && valid_token(subtype))
    {
        return schema_violation(
            "recording media_type must be the registered lower-case MIME token",
        );
    }
    Ok(())
}

/// Invert stored ciphertext B=P+16*max(1,ceil(P/L)) before allocating.
/// These two derived coordinates are local values, never wire mirrors.
pub fn recording_stream_geometry(ciphertext_bytes: u64, segment_bytes: u32) -> Result<(u64, u32)> {
    use arkret_models_crypto::{MAX_SEGMENT_COUNT, MAX_SEGMENT_SIZE, MIN_SEGMENT_SIZE};
    if !(MIN_SEGMENT_SIZE..=MAX_SEGMENT_SIZE).contains(&segment_bytes) || ciphertext_bytes < 16 {
        return schema_violation("invalid recording ciphertext or segment length");
    }
    let width = u64::from(segment_bytes) + 16;
    let count = ciphertext_bytes.div_ceil(width);
    if count > u64::from(MAX_SEGMENT_COUNT) {
        return schema_violation("recording segment count exceeds STREAM bounds");
    }
    let plaintext = ciphertext_bytes
        .checked_sub(
            count
                .checked_mul(16)
                .ok_or_else(|| WireError::Protocol("recording tag length overflow".into()))?,
        )
        .ok_or_else(|| WireError::Protocol("recording ciphertext length gap".into()))?;
    if plaintext.div_ceil(u64::from(segment_bytes)).max(1) != count {
        return schema_violation("noncanonical recording ciphertext length gap");
    }
    Ok((plaintext, count as u32))
}

impl CallRecordingEncryption {
    pub fn validate(&self) -> Result<()> {
        if self.exporter_label != ExporterLabelId::RTC_RECORDING_KEY_V1 {
            return schema_violation("recording exporter label mismatch");
        }
        validate_recording_nonce_prefix(&self.nonce_prefix)?;
        recording_stream_geometry(16, self.segment_bytes)?;
        self.context
            .origin
            .validate_for_scope(&self.context.scope_ref)?;
        self.key_ref.group_state_ref.event_id()?;
        Ok(())
    }

    pub fn validate_start_binding(
        &self,
        start_id: &EventId,
        start: &CallRecordingStartPayload,
    ) -> Result<()> {
        start
            .validate()
            .map_err(|e| WireError::Protocol(e.into()))?;
        self.validate()?;
        if start.capture_kind != RecordingCaptureKind::Recording
            || start.capture_metadata.key_ref.as_ref() != Some(&self.key_ref)
            || self.context.recording_start_event_id != *start_id
            || self.context.call_id != start.call_id
            || self.context.recording_id != start.recording_id
            || self.context.origin.producer() != start.capture_producer
        {
            return schema_violation("recording encryption differs from original signed Start");
        }
        Ok(())
    }
}

impl CallTranscriptEncryption {
    pub fn validate(&self) -> Result<()> {
        if self.exporter_label != ExporterLabelId::RTC_TRANSCRIPT_KEY_V1 {
            return schema_violation("transcript exporter label mismatch");
        }
        validate_recording_nonce_prefix(&self.nonce_prefix)?;
        recording_stream_geometry(16, self.segment_bytes)?;
        self.context
            .origin
            .validate_for_scope(&self.context.scope_ref)?;
        self.key_ref.group_state_ref.event_id()?;
        Ok(())
    }

    pub fn validate_start_binding(
        &self,
        start_id: &EventId,
        start: &CallRecordingStartPayload,
    ) -> Result<()> {
        start
            .validate()
            .map_err(|e| WireError::Protocol(e.into()))?;
        self.validate()?;
        if start.capture_kind != RecordingCaptureKind::Transcript
            || start.capture_metadata.key_ref.as_ref() != Some(&self.key_ref)
            || self.context.transcript_start_event_id != *start_id
            || self.context.call_id != start.call_id
            || self.context.recording_id != start.recording_id
            || self.context.origin.producer() != start.capture_producer
        {
            return schema_violation("transcript encryption differs from original signed Start");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRecordingRetention {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub retention_expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deletion_trigger: Option<CallRecordingDeletionTrigger>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "audit_locked")]
    pub audit_lock: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_confirmed: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRecordingDeletionAudit {
    pub trigger: CallRecordingDeletionTrigger,
    pub status: CallRecordingDeletionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_event_id: Option<EventId>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub requested_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub completed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erasure_receipt_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_hold_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason_code: Option<CallCaptureFailureReasonCode>,
}

impl CallRecordingArtifact {
    pub const SCHEMA: &'static str = SchemaId::CALL_RECORDING_ARTIFACT_V1;
    pub fn validate(&self) -> Result<()> {
        self.produced_by.validate_initiator(
            &self.scope_ref,
            self.recording_initiator_capability_ref.as_ref(),
        )?;
        if self.schema != SchemaId::CALL_RECORDING_ARTIFACT_V1 {
            return schema_violation(format!(
                "call recording artifact schema must be {schemaid_call_recording_artifact_v1}",
                schemaid_call_recording_artifact_v1 = SchemaId::CALL_RECORDING_ARTIFACT_V1
            ));
        }
        self.encryption.validate()?;
        recording_stream_geometry(self.size_bytes, self.encryption.segment_bytes)?;
        if !self.blob_ref.as_str().starts_with("ak:blob:") {
            return recording_artifact_pipeline_bypassed(
                "recording artifact blob_ref must be a Arkret blob reference",
            );
        }
        validate_recording_media_type(&self.media_type)?;
        if self.encryption.exporter_label != ExporterLabelId::RTC_RECORDING_KEY_V1 {
            return recording_artifact_pipeline_bypassed(format!(
                "recording artifact exporter_label must be {exporterlabelid_rtc_recording_key_v1}",
                exporterlabelid_rtc_recording_key_v1 = ExporterLabelId::RTC_RECORDING_KEY_V1
            ));
        }
        if self.encryption.context.scope_ref != self.scope_ref
            || self.encryption.context.call_id != self.call_id
            || self.encryption.context.recording_id != self.recording_id
            || self.encryption.context.recording_start_event_id != self.recording_start_event_id
        {
            return schema_violation(
                "recording artifact encryption.context must bind scope_ref/call_id/recording_id/recording_start_event_id",
            );
        }
        self.encryption
            .context
            .origin
            .validate_for_scope(&self.scope_ref)?;
        if self.encryption.context.origin.producer() != self.produced_by {
            return schema_violation(
                "recording artifact production source differs from encryption context",
            );
        }
        if self.retention_policy_id.is_none() && self.retention.retention_expires_at.is_none() {
            return schema_violation(
                "recording artifact requires retention_policy_id or retention.retention_expires_at",
            );
        }
        if let Some(audit) = &self.deletion_audit {
            validate_recording_deletion_audit(&self.retention, audit)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRecordingMetadata {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub key_ref: Option<EncryptedAttachmentKeyRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub content_digest: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub duration_ms: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub media_type: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub retention_policy_id: Option<PolicyId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub retention: Option<CallRecordingRetention>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub recording_start_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub artifact: Option<CallRecordingArtifact>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub failure_reason_code: Option<CallCaptureFailureReasonCode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub failure_message: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub recording_stop_event_id: Option<EventId>,
}

impl CallRecordingMetadata {
    #[must_use]
    pub fn ready(artifact: CallRecordingArtifact) -> Self {
        Self {
            artifact: Some(artifact),
            ..Self::default()
        }
    }

    pub fn validate_ready_artifact(
        &self,
        call_id: &CallId,
        recording_id: &CallRecordingId,
    ) -> std::result::Result<(), &'static str> {
        let Some(artifact) = &self.artifact else {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        };
        if self.key_ref.is_some()
            || self.content_digest.is_some()
            || self.duration_ms.is_some()
            || self.media_type.is_some()
            || self.retention_policy_id.is_some()
            || self.retention.is_some()
            || self.recording_start_event_id.is_some()
            || self.recording_stop_event_id.is_some()
            || self.failure_reason_code.is_some()
            || self.failure_message.is_some()
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        if let Err(error) = artifact.validate() {
            let message = error.to_string();
            if message.contains(ReasonCode::RECORDING_ARTIFACT_PIPELINE_BYPASSED) {
                return Err(ReasonCode::RECORDING_ARTIFACT_PIPELINE_BYPASSED);
            }
            if message.contains(ReasonCode::LEGAL_HOLD_ACTIVE) {
                return Err(ReasonCode::LEGAL_HOLD_ACTIVE);
            }
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        if &artifact.call_id != call_id || &artifact.recording_id != recording_id {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallTranscriptEncryptionContext {
    pub scope_ref: ScopeRef,
    pub call_id: CallId,
    #[serde(flatten)]
    pub origin: CaptureOrigin,
    pub recording_id: CallRecordingId,
    pub transcript_start_event_id: EventId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTranscriptEncryption {
    pub encryption_algorithm: CallRecordingEncryptionAlgorithm,
    #[serde(deserialize_with = "deserialize_transcript_exporter_label")]
    pub exporter_label: String,
    pub context: CallTranscriptEncryptionContext,
    pub key_ref: EncryptedAttachmentKeyRef,
    #[serde(deserialize_with = "deserialize_recording_nonce_prefix")]
    pub nonce_prefix: Base64UrlString,
    #[serde(deserialize_with = "deserialize_recording_segment_bytes")]
    pub segment_bytes: u32,
}

fn deserialize_transcript_exporter_label<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(d)?;
    if value != ExporterLabelId::RTC_TRANSCRIPT_KEY_V1 {
        return Err(serde::de::Error::custom(
            "transcript exporter label mismatch",
        ));
    }
    Ok(value)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTranscriptArtifact {
    pub schema: String,
    pub scope_ref: ScopeRef,
    pub call_id: CallId,
    pub recording_id: CallRecordingId,
    pub transcript_start_event_id: EventId,
    pub blob_ref: BlobRef,
    pub size_bytes: u64,
    pub media_type: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub language: Option<String>,
    pub encryption: CallTranscriptEncryption,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub retention_policy_id: Option<PolicyId>,
    pub retention: CallRecordingRetention,
    pub produced_by: CaptureProducer,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "transcript_initiator_capability_grant_id")]
    pub transcript_initiator_capability_ref: Option<GrantId>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub deletion_audit: Option<CallRecordingDeletionAudit>,
}

impl CallTranscriptArtifact {
    pub const SCHEMA: &'static str = SchemaId::CALL_TRANSCRIPT_ARTIFACT_V1;

    pub fn validate(&self) -> Result<()> {
        self.produced_by.validate_initiator(
            &self.scope_ref,
            self.transcript_initiator_capability_ref.as_ref(),
        )?;
        let enc = &self.encryption;
        let c = &enc.context;
        if self.schema != Self::SCHEMA
            || enc.exporter_label != ExporterLabelId::RTC_TRANSCRIPT_KEY_V1
            || c.scope_ref != self.scope_ref
            || c.call_id != self.call_id
            || c.recording_id != self.recording_id
            || c.transcript_start_event_id != self.transcript_start_event_id
            || c.origin.producer() != self.produced_by
            || !self.blob_ref.as_str().starts_with("ak:blob:")
            || self
                .language
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.chars().count() > 128)
            || (self.retention_policy_id.is_none() && self.retention.retention_expires_at.is_none())
        {
            return schema_violation(
                "transcript artifact must bind its exact Call, Start, exporter and ciphertext",
            );
        }
        c.origin.validate_for_scope(&c.scope_ref)?;
        validate_recording_media_type(&self.media_type)?;
        validate_recording_nonce_prefix(&enc.nonce_prefix)?;
        recording_stream_geometry(self.size_bytes, enc.segment_bytes)?;
        enc.key_ref.group_state_ref.event_id()?;
        if let Some(audit) = &self.deletion_audit {
            validate_recording_deletion_audit(&self.retention, audit)?;
        }
        Ok(())
    }
}

// Transition metadata is checked against the exact outcome; pending current adds only the original
// key and retention.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTranscriptMetadata {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub artifact: Option<CallTranscriptArtifact>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub key_ref: Option<EncryptedAttachmentKeyRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub retention: Option<CallRecordingRetention>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub transcript_start_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub transcript_stop_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub failure_reason_code: Option<CallCaptureFailureReasonCode>,
}

impl CallTranscriptMetadata {
    fn validate_for_status(
        &self,
        status: CallCaptureResultStatus,
    ) -> std::result::Result<(), &'static str> {
        let legal = match status {
            CallCaptureResultStatus::Ready => {
                if let Some(artifact) = self.artifact.as_ref() {
                    artifact
                        .validate()
                        .map_err(|_| ErrorCode::SCHEMA_VIOLATION)?;
                }
                self.artifact.is_some()
                    && self.key_ref.is_none()
                    && self.retention.is_none()
                    && self.transcript_start_event_id.is_none()
                    && self.transcript_stop_event_id.is_none()
                    && self.failure_reason_code.is_none()
            }
            CallCaptureResultStatus::Pending => {
                self.artifact.is_none()
                    && self.key_ref.is_some()
                    && self
                        .retention
                        .as_ref()
                        .is_some_and(|v| v.consent_confirmed == Some(true))
                    && self.transcript_start_event_id.is_some()
                    && self.transcript_stop_event_id.is_none()
                    && self.failure_reason_code.is_none()
            }
            CallCaptureResultStatus::Failed => {
                self.artifact.is_none()
                    && self.key_ref.is_none()
                    && self.retention.is_none()
                    && self.transcript_start_event_id.is_some()
                    && self.transcript_stop_event_id.is_some()
                    && self.failure_reason_code.is_some()
            }
        };
        if legal {
            Ok(())
        } else {
            Err(ErrorCode::SCHEMA_VIOLATION)
        }
    }
}

impl CallRecordingMetadata {
    fn validate_failed_result(&self) -> std::result::Result<(), &'static str> {
        if self.recording_start_event_id.is_none()
            || self.recording_stop_event_id.is_none()
            || self.failure_reason_code.is_none()
            || self.key_ref.is_some()
            || self.artifact.is_some()
            || self.retention.is_some()
            || self.retention_policy_id.is_some()
            || self.content_digest.is_some()
            || self.duration_ms.is_some()
            || self.media_type.is_some()
            || self.failure_message.is_some()
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        Ok(())
    }
}

impl CallRecordingArtifactCurrentValue {
    pub fn validate(
        &self,
        call_id: &CallId,
        recording_id: &CallRecordingId,
    ) -> std::result::Result<(), &'static str> {
        match self.status {
            CallCaptureResultStatus::Ready => {
                self.details.validate_ready_artifact(call_id, recording_id)
            }
            CallCaptureResultStatus::Pending => {
                if self.details.key_ref.is_none()
                    || self.details.recording_start_event_id.is_none()
                    || self.details.artifact.is_some()
                    || self.details.recording_stop_event_id.is_some()
                    || self.details.failure_reason_code.is_some()
                    || self
                        .details
                        .retention
                        .as_ref()
                        .is_none_or(|retention| retention.consent_confirmed != Some(true))
                    || self.details.content_digest.is_some()
                    || self.details.duration_ms.is_some()
                    || self.details.media_type.is_some()
                    || self.details.retention_policy_id.is_some()
                    || self.details.failure_message.is_some()
                {
                    return Err(ErrorCode::SCHEMA_VIOLATION);
                }
                Ok(())
            }
            CallCaptureResultStatus::Failed => self.details.validate_failed_result(),
        }
    }
}

impl CallTranscriptArtifactCurrentValue {
    pub fn validate(&self) -> std::result::Result<(), &'static str> {
        self.details.validate_for_status(self.status)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallLifecycleState {
    Ringing,
    Connecting,
    Active,
    Ended,
    Missed,
    Failed,
    Cancelled,
}

/// Closed set of states that can be written by an actual Call initiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallInitialState {
    Ringing,
    Connecting,
}

impl From<CallInitialState> for CallLifecycleState {
    fn from(state: CallInitialState) -> Self {
        match state {
            CallInitialState::Ringing => Self::Ringing,
            CallInitialState::Connecting => Self::Connecting,
        }
    }
}

/// Genesis payload for `ak.call.create`. The CallId derives from the
/// accepted EventId. Calendar scheduling is never carried by this Event.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallCreatePayload {
    pub initial_state: CallInitialState,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallStateTransition {
    pub from: CallLifecycleState,
    pub to: CallLifecycleState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub failure_reason_code: Option<CallCaptureFailureReasonCode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub timeout_basis: Option<CallTimeoutBasis>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTimeoutBasis {
    pub expected_commit_id: StreamCommitId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub expected_roster_commit_id: Option<StreamCommitId>,
}

/// The lifecycle current includes the accepted creation's null predecessor;
/// subsequent Event deltas still require a non-null `from` state.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallStateCurrentValue {
    #[serde(deserialize_with = "deserialize_call_current_from")]
    pub from: Option<CallLifecycleState>,
    pub to: CallLifecycleState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason_code: Option<CallCaptureFailureReasonCode>,
}

fn deserialize_call_current_from<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<CallLifecycleState>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<CallLifecycleState>::deserialize(deserializer)
}

impl From<&CallStateTransition> for CallStateCurrentValue {
    fn from(transition: &CallStateTransition) -> Self {
        Self {
            from: Some(transition.from),
            to: transition.to,
            failure_reason_code: transition.failure_reason_code.clone(),
        }
    }
}

impl CallStateCurrentValue {
    pub fn validate(&self) -> std::result::Result<(), &'static str> {
        if self.from.is_none()
            && !matches!(
                self.to,
                CallLifecycleState::Ringing | CallLifecycleState::Connecting
            )
        {
            return Err(ReasonCode::CALL_STATE_TRANSITION_INVALID);
        }
        if (self.to == CallLifecycleState::Failed) != self.failure_reason_code.is_some() {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallMode {
    P2p,
    Mesh,
    Sfu,
    Mcu,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallFocus {
    pub mode: CallMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_focus: Option<NonEmptyString>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallRecordingState {
    Recording,
    Stopped,
    Ready,
    Failed,
}

/// Native governance proof for a segment whose original Stop deadline has elapsed.
/// The independent artifact predecessor remains on the transition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureTimeoutBasis {
    pub stopped_state_commit_id: StreamCommitId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRecordingTransition {
    pub recording_id: CallRecordingId,
    pub from: CallRecordingState,
    pub to: CallRecordingState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub expected_commit_id: Option<StreamCommitId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub capture_metadata: Option<CallRecordingMetadata>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub timeout_basis: Option<CaptureTimeoutBasis>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallTranscriptState {
    Transcribing,
    Stopped,
    Ready,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTranscriptTransition {
    pub recording_id: CallRecordingId,
    pub from: CallTranscriptState,
    pub to: CallTranscriptState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub expected_commit_id: Option<StreamCommitId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub capture_metadata: Option<CallTranscriptMetadata>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub timeout_basis: Option<CaptureTimeoutBasis>,
}

impl CallStatePayload {
    /// Used after payload validation to bind every transition in a signed service event.
    pub fn matches_service_role(&self, assigned_media: bool, generation: u64) -> bool {
        if self.focus.is_some() || self.roster_delta.is_some() || self.moderation_delta.is_some() {
            return false;
        }
        if let Some(state) = &self.state_transition {
            return !assigned_media
                && state
                    .timeout_basis
                    .as_ref()
                    .is_some_and(|basis| basis.governance_generation == generation);
        }
        let permitted = |stopped: bool,
                         timeout: Option<&CaptureTimeoutBasis>,
                         reason: Option<&CallCaptureFailureReasonCode>| {
            if assigned_media {
                !stopped && timeout.is_none()
            } else if let Some(basis) = timeout {
                basis.governance_generation == generation
            } else {
                stopped || reason.is_some_and(|code| code.as_str() == ReasonCode::POLICY_REVOKED)
            }
        };
        self.recording_transition.as_ref().is_none_or(|t| {
            permitted(
                t.to == CallRecordingState::Stopped,
                t.timeout_basis.as_ref(),
                t.capture_metadata
                    .as_ref()
                    .and_then(|m| m.failure_reason_code.as_ref()),
            )
        }) && self.transcript_transition.as_ref().is_none_or(|t| {
            permitted(
                t.to == CallTranscriptState::Stopped,
                t.timeout_basis.as_ref(),
                t.capture_metadata
                    .as_ref()
                    .and_then(|m| m.failure_reason_code.as_ref()),
            )
        })
    }

    pub fn validate(&self) -> std::result::Result<(), &'static str> {
        if self.state_transition.as_ref().is_some_and(|t| {
            (t.to == CallLifecycleState::Failed) != t.failure_reason_code.is_some()
        }) {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        if let Some(transition) = self.state_transition.as_ref()
            && let Some(basis) = transition.timeout_basis.as_ref()
        {
            use CallLifecycleState::*;
            if !matches!(
                (transition.from, transition.to),
                (Ringing, Missed) | (Connecting, Failed) | (Active, Ended)
            ) || (transition.from == Active) != basis.expected_roster_commit_id.is_some()
                || (transition.from == Connecting
                    && transition
                        .failure_reason_code
                        .as_ref()
                        .map(CallCaptureFailureReasonCode::as_str)
                        != Some("media_negotiation_timeout"))
                || self.focus.is_some()
                || self.roster_delta.is_some()
                || self.moderation_delta.is_some()
                || self.recording_transition.is_some()
                || self.transcript_transition.is_some()
            {
                return Err(ErrorCode::SCHEMA_VIOLATION);
            }
        }
        if self.state_transition.is_none()
            && self.focus.is_none()
            && self.recording_transition.is_none()
            && self.transcript_transition.is_none()
            && self.roster_delta.is_none()
            && self.moderation_delta.is_none()
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        if let Some(CallModerationDelta::StopTrack { track_id, .. }) = &self.moderation_delta
            && (track_id.is_empty()
                || track_id.len() > 128
                || track_id.starts_with("ak:")
                || !track_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte)))
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        if let Some(CallModerationDelta::RemoveParticipant { removal }) = &self.moderation_delta {
            let valid_subject = match removal.action {
                CallParticipantRemovalAction::Kick => removal.endpoint.is_some(),
                CallParticipantRemovalAction::Ban => removal.endpoint.is_none(),
            };
            if !valid_subject {
                return Err(ErrorCode::SCHEMA_VIOLATION);
            }
        }
        if let Some(CallRosterDelta::Join { participant }) = &self.roster_delta {
            participant.validate_binding_carrier()?;
        }
        self.validate_recording_result_artifact()?;
        self.validate_transcript_result_storage()
    }

    pub fn validate_recording_result_artifact(&self) -> std::result::Result<(), &'static str> {
        let Some(transition) = &self.recording_transition else {
            return Ok(());
        };
        if transition.to == CallRecordingState::Recording {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        let expected_from = if transition.to == CallRecordingState::Stopped {
            CallRecordingState::Recording
        } else {
            CallRecordingState::Stopped
        };
        if transition.from != expected_from {
            return Err(ReasonCode::CALL_STATE_TRANSITION_INVALID);
        }
        if transition.expected_commit_id.is_some() == (transition.to == CallRecordingState::Stopped)
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        if transition.timeout_basis.is_some()
            && (transition.to != CallRecordingState::Failed
                || transition
                    .capture_metadata
                    .as_ref()
                    .and_then(|metadata| metadata.failure_reason_code.as_ref())
                    .map(CallCaptureFailureReasonCode::as_str)
                    != Some(ReasonCode::MEDIA_SOURCE_UNAVAILABLE))
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        match transition.to {
            CallRecordingState::Ready => transition
                .capture_metadata
                .as_ref()
                .ok_or(ErrorCode::SCHEMA_VIOLATION)?
                .validate_ready_artifact(&self.call_id, &transition.recording_id),
            CallRecordingState::Failed => transition
                .capture_metadata
                .as_ref()
                .ok_or(ErrorCode::SCHEMA_VIOLATION)?
                .validate_failed_result(),
            CallRecordingState::Stopped if transition.capture_metadata.is_none() => Ok(()),
            _ => Err(ErrorCode::SCHEMA_VIOLATION),
        }
    }

    pub fn validate_transcript_result_storage(&self) -> std::result::Result<(), &'static str> {
        let Some(transition) = &self.transcript_transition else {
            return Ok(());
        };
        if transition.to == CallTranscriptState::Transcribing {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        let expected_from = if transition.to == CallTranscriptState::Stopped {
            CallTranscriptState::Transcribing
        } else {
            CallTranscriptState::Stopped
        };
        if transition.from != expected_from {
            return Err(ReasonCode::CALL_STATE_TRANSITION_INVALID);
        }
        if transition.expected_commit_id.is_some()
            == (transition.to == CallTranscriptState::Stopped)
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        if transition.timeout_basis.is_some()
            && (transition.to != CallTranscriptState::Failed
                || transition
                    .capture_metadata
                    .as_ref()
                    .and_then(|metadata| metadata.failure_reason_code.as_ref())
                    .map(CallCaptureFailureReasonCode::as_str)
                    != Some(ReasonCode::MEDIA_SOURCE_UNAVAILABLE))
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
        }
        match transition.to {
            CallTranscriptState::Ready => {
                let metadata = transition
                    .capture_metadata
                    .as_ref()
                    .ok_or(ErrorCode::SCHEMA_VIOLATION)?;
                metadata.validate_for_status(CallCaptureResultStatus::Ready)?;
                let artifact = metadata
                    .artifact
                    .as_ref()
                    .ok_or(ErrorCode::SCHEMA_VIOLATION)?;
                if artifact.call_id != self.call_id
                    || artifact.recording_id != transition.recording_id
                {
                    return Err(ErrorCode::SCHEMA_VIOLATION);
                }
                Ok(())
            }
            CallTranscriptState::Failed => transition
                .capture_metadata
                .as_ref()
                .ok_or(ErrorCode::SCHEMA_VIOLATION)?
                .validate_for_status(CallCaptureResultStatus::Failed),
            CallTranscriptState::Stopped if transition.capture_metadata.is_none() => Ok(()),
            _ => Err(ErrorCode::SCHEMA_VIOLATION),
        }
    }
}

fn validate_recording_deletion_audit(
    retention: &CallRecordingRetention,
    audit: &CallRecordingDeletionAudit,
) -> Result<()> {
    if retention.audit_lock == Some(true) && audit.status == CallRecordingDeletionStatus::Completed
    {
        return Err(WireError::Protocol(
            "legal_hold_active: recording deletion cannot complete under audit_lock".to_owned(),
        ));
    }
    let Some(deletion_trigger) = retention.deletion_trigger else {
        return schema_violation("recording deletion_audit requires retention.deletion_trigger");
    };
    if audit.trigger != deletion_trigger {
        return schema_violation(
            "recording deletion_audit.trigger must match retention.deletion_trigger",
        );
    }
    if audit.status == CallRecordingDeletionStatus::Completed
        && audit
            .erasure_receipt_ref
            .as_deref()
            .is_none_or(str::is_empty)
    {
        return schema_violation("completed recording deletion_audit requires erasure_receipt_ref");
    }
    if audit.status == CallRecordingDeletionStatus::BlockedByLegalHold
        && audit.legal_hold_ref.as_deref().is_none_or(str::is_empty)
    {
        return Err(WireError::Protocol(
            "legal_hold_active: blocked recording deletion requires legal_hold_ref".to_owned(),
        ));
    }
    Ok(())
}

fn call_capture_failure_reason_code_is_valid(value: &str) -> bool {
    matches!(
        value,
        ReasonCode::MEDIA_NEGOTIATION_TIMEOUT
            | ReasonCode::PERMISSION_DENIED
            | ReasonCode::BACKEND_UNAVAILABLE
            | ReasonCode::MEDIA_SOURCE_UNAVAILABLE
            | ReasonCode::STORAGE_FAILED
            | ReasonCode::POLICY_REVOKED
            | ReasonCode::CONSENT_WITHDRAWN
            | ReasonCode::INTEGRITY_FAILED
    ) || value.strip_prefix("x_").is_some_and(|extension| {
        (1..=62).contains(&extension.len())
            && extension
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    })
}

fn schema_violation<T>(message: impl Into<String>) -> Result<T> {
    Err(WireError::Protocol(format!(
        "schema_violation: {}",
        message.into()
    )))
}

fn recording_artifact_pipeline_bypassed(message: impl Into<String>) -> Result<()> {
    Err(WireError::Protocol(format!(
        "recording_artifact_pipeline_bypassed: {}",
        message.into()
    )))
}

#[cfg(test)]
mod call_current_tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn signed_call_timeout_basis_is_not_materialized_in_public_current() {
        let transition = CallStateTransition {
            from: CallLifecycleState::Active,
            to: CallLifecycleState::Ended,
            failure_reason_code: None,
            timeout_basis: Some(CallTimeoutBasis {
                expected_commit_id: StreamCommitId::from_digest([4; 32]),
                governance_generation: 7,
                expected_roster_commit_id: Some(StreamCommitId::from_digest([5; 32])),
            }),
        };
        let event = serde_json::to_value(&transition).unwrap();
        assert_eq!(event["timeout_basis"]["governance_generation"], "7");
        let current = CallStateCurrentValue::from(&transition);
        assert!(current.validate().is_ok());
        assert_eq!(
            serde_json::to_value(current).unwrap(),
            serde_json::json!({"from":"active","to":"ended"}),
        );
    }

    #[test]
    fn call_genesis_has_two_initial_states_and_no_calendar_fields() {
        for (wire, state) in [
            ("ringing", CallLifecycleState::Ringing),
            ("connecting", CallLifecycleState::Connecting),
        ] {
            let json = json!({"initial_state":wire});
            let payload: CallCreatePayload = serde_json::from_value(json.clone()).unwrap();
            assert_eq!(CallLifecycleState::from(payload.initial_state), state);
            assert_eq!(serde_json::to_value(payload).unwrap(), json);
        }
        for wire in [
            "scheduled",
            "active",
            "ended",
            "missed",
            "failed",
            "cancelled",
        ] {
            assert!(
                serde_json::from_value::<CallCreatePayload>(json!({"initial_state":wire})).is_err()
            );
        }
        assert!(serde_json::from_value::<CallCreatePayload>(
            json!({"initial_state":"ringing","schedule_binding":{"occurrence":"2026-12-03T10:00:00[Etc/UTC]"}})
        ).is_err());
        assert!(
            serde_json::from_value::<CallStateCurrentValue>(json!({"from":null,"to":"scheduled"}))
                .is_err()
        );
        assert!(
            serde_json::from_value::<CallStateTransition>(
                json!({"from":"scheduled","to":"missed"})
            )
            .is_err()
        );
    }

    #[test]
    fn call_current_creation_has_a_required_null_predecessor_only_for_initial_states() {
        for state in ["ringing", "connecting"] {
            let wire = json!({"from":null,"to":state});
            let current: CallStateCurrentValue = serde_json::from_value(wire.clone()).unwrap();
            current.validate().unwrap();
            assert_eq!(serde_json::to_value(current).unwrap(), wire);
        }
        for state in ["active", "ended", "missed", "failed", "cancelled"] {
            let current: CallStateCurrentValue =
                serde_json::from_value(json!({"from":null,"to":state})).unwrap();
            assert_eq!(
                current.validate(),
                Err(ReasonCode::CALL_STATE_TRANSITION_INVALID)
            );
        }
        assert!(serde_json::from_value::<CallStateCurrentValue>(json!({"to":"ringing"})).is_err());
        assert!(
            serde_json::from_value::<CallStateTransition>(json!({"from":null,"to":"ringing"}))
                .is_err()
        );
        assert!(
            serde_json::from_value::<CallStateCurrentValue>(
                json!({"from":null,"to":"ringing","call_id":"extra"})
            )
            .is_err()
        );
    }
}

include!("generated/call_contracts.rs");

/// Validate exact effective-entry provenance against the axis last source.
fn validate_call_sources<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a StreamCommit)>,
    last: (&str, &StreamCommit),
    stream: &StreamRef,
    revision: &CurrentRevision,
    write_index: usize,
) -> Result<()> {
    let validate = |tag: &str, commit: &StreamCommit| -> Result<()> {
        commit.validate_shape()?;
        commit.validate_content_address()?;
        if commit.stream_ref != *stream
            || tag != format!("{}:{}", commit.event_ref, write_index)
            || commit.stream_position > revision.stream_position
        {
            return schema_violation("Call source provenance differs from its exact axis");
        }
        Ok(())
    };
    validate(last.0, last.1)?;
    if last.1.commit_id != revision.commit_id || last.1.stream_position != revision.stream_position
    {
        return schema_violation("Call axis revision must equal its last source Commit");
    }
    let mut previous: Option<&str> = None;
    let mut positions = std::collections::BTreeSet::new();
    for (tag, commit) in entries {
        validate(tag, commit)?;
        if previous.is_some_and(|old| old >= tag)
            || !positions.insert(commit.stream_position)
            || (commit.stream_position == revision.stream_position
                && (tag != last.0
                    || serde_json::to_value(commit)? != serde_json::to_value(last.1)?))
        {
            return schema_violation("Call effective entries have conflicting provenance or order");
        }
        previous = Some(tag);
    }
    Ok(())
}

impl CallRosterCurrentValue {
    pub fn validate_sources(&self, stream: &StreamRef, revision: &CurrentRevision) -> Result<()> {
        validate_call_sources(
            self.entries
                .iter()
                .map(|a| (a.tag_id.as_str(), &a.source_commit)),
            (&self.last_source.tag_id, &self.last_source.source_commit),
            stream,
            revision,
            CALL_ROSTER_WRITE_INDEX,
        )?;
        self.validate_effective_entries()
    }
}
impl CallModerationCurrentValue {
    pub fn validate_sources(&self, stream: &StreamRef, revision: &CurrentRevision) -> Result<()> {
        validate_call_sources(
            self.entries
                .iter()
                .map(|a| (a.tag_id.as_str(), &a.source_commit)),
            (&self.last_source.tag_id, &self.last_source.source_commit),
            stream,
            revision,
            CALL_MODERATION_WRITE_INDEX,
        )?;
        self.validate_effective_entries()
    }
}

impl CallParticipant {
    pub fn signed_media(&self) -> Result<crate::call_invitation::CallInvitationMedia> {
        let media = self.media.as_ref().ok_or_else(|| {
            WireError::Protocol("signed participant requires media range".to_owned())
        })?;
        match (media.audio, media.video, media.screen) {
            (Some(audio), Some(video), Some(screen)) => {
                Ok(crate::call_invitation::CallInvitationMedia {
                    audio,
                    video,
                    screen,
                })
            }
            _ => schema_violation("signed participant media requires all three non-null flags"),
        }
    }
}

/// Validate and collect the sparse original Commits of complete Call axes.
/// They are signature inputs, never a contiguous replay window or a head.
pub fn call_current_source_commits(rows: &[CurrentState]) -> Result<Vec<StreamCommit>> {
    let mut commits = BTreeMap::new();
    for row in rows {
        let CurrentState::Value {
            selector,
            revision,
            value,
        } = row;
        let sources = match selector {
            CurrentSelector::CallRoster { .. } => {
                let roster: CallRosterCurrentValue = serde_json::from_value(value.clone())?;
                roster.validate_for_axis(&roster.last_source.source_commit.stream_ref, revision)?;
                roster
                    .entries
                    .into_iter()
                    .map(|entry| entry.source_commit)
                    .chain(std::iter::once(roster.last_source.source_commit))
                    .collect::<Vec<_>>()
            }
            CurrentSelector::CallModeration { .. } => {
                let moderation: CallModerationCurrentValue = serde_json::from_value(value.clone())?;
                moderation.validate_for_axis(
                    &moderation.last_source.source_commit.stream_ref,
                    revision,
                )?;
                moderation
                    .entries
                    .into_iter()
                    .map(|entry| entry.source_commit)
                    .chain(std::iter::once(moderation.last_source.source_commit))
                    .collect::<Vec<_>>()
            }
            _ => continue,
        };
        for commit in sources {
            let key = (commit.stream_ref.clone(), commit.stream_position);
            if let Some(old) = commits.insert(key, commit.clone())
                && old != commit
            {
                return schema_violation("Call axes disagree on one original Commit");
            }
        }
    }
    Ok(commits.into_values().collect())
}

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
