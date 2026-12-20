use super::*;

pub(super) fn validate_recording_deletion_audit(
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

pub(super) fn call_capture_failure_reason_code_is_valid(value: &str) -> bool {
    matches!(
        value,
        CallCaptureFailureReasonCode::MEDIA_NEGOTIATION_TIMEOUT
            | CallCaptureFailureReasonCode::PERMISSION_DENIED
            | CallCaptureFailureReasonCode::BACKEND_UNAVAILABLE
            | CallCaptureFailureReasonCode::MEDIA_SOURCE_UNAVAILABLE
            | CallCaptureFailureReasonCode::STORAGE_FAILED
            | CallCaptureFailureReasonCode::POLICY_REVOKED
            | CallCaptureFailureReasonCode::CONSENT_WITHDRAWN
            | CallCaptureFailureReasonCode::INTEGRITY_FAILED
    ) || value.strip_prefix("x_").is_some_and(|extension| {
        (1..=62).contains(&extension.len())
            && extension
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    })
}

pub(super) fn schema_violation<T>(message: impl Into<String>) -> Result<T> {
    Err(WireError::Protocol(format!(
        "schema_violation: {}",
        message.into()
    )))
}

pub(super) fn recording_artifact_pipeline_bypassed(message: impl Into<String>) -> Result<()> {
    Err(WireError::Protocol(format!(
        "recording_artifact_pipeline_bypassed: {}",
        message.into()
    )))
}

/// Validate exact effective-entry provenance against the axis last source.
pub(super) fn validate_call_sources<'a>(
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
