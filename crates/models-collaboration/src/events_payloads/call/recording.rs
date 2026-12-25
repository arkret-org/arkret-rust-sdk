use super::*;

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
    pub key_commitment: arkret_wire::Hash,
    #[serde(deserialize_with = "deserialize_recording_nonce_prefix")]
    pub nonce_prefix: Base64UrlString,
    #[serde(deserialize_with = "deserialize_recording_segment_bytes")]
    pub segment_bytes: u32,
}

pub(super) fn deserialize_recording_exporter_label<'de, D: serde::Deserializer<'de>>(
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

pub(super) fn deserialize_recording_nonce_prefix<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Base64UrlString, D::Error> {
    let value = Base64UrlString::deserialize(d)?;
    validate_recording_nonce_prefix(&value).map_err(serde::de::Error::custom)?;
    Ok(value)
}

pub(super) fn deserialize_recording_segment_bytes<'de, D: serde::Deserializer<'de>>(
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
    if !arkret_identifiers::is_canonical_base64url_19(value.as_str()) {
        return Err(WireError::Protocol(
            "recording nonce_prefix must be canonical 19-byte Base64URL".into(),
        ));
    }
    let bytes = arkret_canonical::base64url_decode(value.as_str())
        .map_err(|e| WireError::Protocol(e.to_string()))?;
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
        if !self.key_commitment.as_str().starts_with("sha256:") {
            return schema_violation("capture key commitment must use SHA-256");
        }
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
        if !self.key_commitment.as_str().starts_with("sha256:") {
            return schema_violation("capture key commitment must use SHA-256");
        }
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
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub retention_expires_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub deletion_trigger: Option<CallRecordingDeletionTrigger>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "audit_locked")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub audit_lock: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub consent_confirmed: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRecordingDeletionAudit {
    pub trigger: CallRecordingDeletionTrigger,
    pub status: CallRecordingDeletionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub requested_by: Option<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub trigger_event_id: Option<EventId>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub requested_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub completed_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub erasure_receipt_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub legal_hold_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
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
            || self.retention.is_some()
            || self.recording_start_event_id.is_some()
            || self.recording_stop_event_id.is_some()
            || self.failure_reason_code.is_some()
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
        if artifact
            .deletion_audit
            .as_ref()
            .is_some_and(|audit| audit.status == CallRecordingDeletionStatus::Completed)
        {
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
    pub key_commitment: arkret_wire::Hash,
    #[serde(deserialize_with = "deserialize_recording_nonce_prefix")]
    pub nonce_prefix: Base64UrlString,
    #[serde(deserialize_with = "deserialize_recording_segment_bytes")]
    pub segment_bytes: u32,
}

pub(super) fn deserialize_transcript_exporter_label<'de, D: serde::Deserializer<'de>>(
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
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub language: Option<String>,
    pub encryption: CallTranscriptEncryption,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub deletion_audit: Option<CallRecordingDeletionAudit>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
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
