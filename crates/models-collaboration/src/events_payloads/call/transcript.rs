use super::*;

// Transition metadata is checked against the exact outcome; pending current adds only the original
// key and retention.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTranscriptMetadata {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub artifact: Option<CallTranscriptArtifact>,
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
    pub retention: Option<CallRecordingRetention>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub transcript_start_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub transcript_stop_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub failure_reason_code: Option<CallCaptureFailureReasonCode>,
}

impl CallTranscriptMetadata {
    pub(super) fn validate_for_status(
        &self,
        status: CallCaptureResultStatus,
    ) -> std::result::Result<(), &'static str> {
        let legal =
            match status {
                CallCaptureResultStatus::Ready => {
                    if let Some(artifact) = self.artifact.as_ref() {
                        artifact
                            .validate()
                            .map_err(|_| ErrorCode::SCHEMA_VIOLATION)?;
                        if artifact.deletion_audit.as_ref().is_some_and(|audit| {
                            audit.status == CallRecordingDeletionStatus::Completed
                        }) {
                            return Err(ErrorCode::SCHEMA_VIOLATION);
                        }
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
    pub(super) fn validate_failed_result(&self) -> std::result::Result<(), &'static str> {
        if self.recording_start_event_id.is_none()
            || self.recording_stop_event_id.is_none()
            || self.failure_reason_code.is_none()
            || self.key_ref.is_some()
            || self.artifact.is_some()
            || self.retention.is_some()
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
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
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
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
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

pub(super) fn deserialize_call_current_from<'de, D>(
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
    #[serde(rename = "call_topology_kind")]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallRecordingTransitionFrom {
    Recording,
    Stopped,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRecordingTransition {
    pub recording_id: CallRecordingId,
    pub from: CallRecordingTransitionFrom,
    pub to: CallRecordingState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub expected_commit_id: Option<StreamCommitId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub capture_metadata: Option<CallRecordingMetadata>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallTranscriptTransitionFrom {
    Transcribing,
    Stopped,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTranscriptTransition {
    pub recording_id: CallRecordingId,
    pub from: CallTranscriptTransitionFrom,
    pub to: CallTranscriptState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub expected_commit_id: Option<StreamCommitId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub capture_metadata: Option<CallTranscriptMetadata>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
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
        if let Some(CallRosterDelta::Leave {
            end_if_empty: Some(flag),
            ..
        }) = &self.roster_delta
            && (!*flag
                || self.state_transition.is_some()
                || self.focus.is_some()
                || self.recording_transition.is_some()
                || self.transcript_transition.is_some()
                || self.moderation_delta.is_some())
        {
            return Err(ErrorCode::SCHEMA_VIOLATION);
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
            CallRecordingTransitionFrom::Recording
        } else {
            CallRecordingTransitionFrom::Stopped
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
                    != Some(CallCaptureFailureReasonCode::MEDIA_SOURCE_UNAVAILABLE))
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
            CallTranscriptTransitionFrom::Transcribing
        } else {
            CallTranscriptTransitionFrom::Stopped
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
                    != Some(CallCaptureFailureReasonCode::MEDIA_SOURCE_UNAVAILABLE))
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
