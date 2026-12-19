//! Moderation event payloads.

use arkret_canonical::Timestamp;
use arkret_wire::{DidCoreId, EventId, Hash, ObjectRef, StreamCommitId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModerationDecisionLiftPayload {
    pub target_ref: ObjectRef,
    #[serde(rename = "decision_event_id")]
    pub decision_ref: EventId,
    /// Typed revision of the moderation-target value the producer read. The
    /// compare is field-for-field.
    pub expected_commit_id: StreamCommitId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub effective_at: Option<Timestamp>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModerationDecisionPayload {
    pub target_ref: ObjectRef,
    pub decision: String,
    pub issuer_id: DidCoreId,
    pub request_canonical_digest: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub effective_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModerationReviewResolvePayload {
    pub target_ref: ObjectRef,
    pub resolution: ModerationReviewResolution,
    pub expected_commit_id: StreamCommitId,
    #[serde(rename = "decision_event_ids")]
    pub decision_refs: Vec<EventId>,
    pub issuer_id: DidCoreId,
    pub request_canonical_digest: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModerationReviewResolution {
    Allow,
    Quarantine,
    HardDeny,
}

impl ModerationReviewResolvePayload {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if self.decision_refs.is_empty()
            || self
                .decision_refs
                .windows(2)
                .any(|pair| pair[0].as_str() >= pair[1].as_str())
            || (self.resolution == ModerationReviewResolution::Allow
                && (self.action.is_some()
                    || self.reason.is_some()
                    || self.reason_code.is_some()
                    || self.expires_at.is_some()))
        {
            return Err(arkret_wire::WireError::Protocol(
                "invalid moderation review resolution".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod moderation_decision_payload_tests {
    use super::*;

    #[test]
    fn optional_nullable_expiry_matches_formal_payload() {
        let base = serde_json::json!({
            "target_ref": "ak:event:ASo6zC5lXw3GKOieKXlXJYfKoQKng4sYXtvdUAaE9WRB",
            "decision": "quarantine",
            "issuer_id": "ak:did_core:webvh:z6mkfixtureissuer",
            "request_canonical_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        });
        let absent: ModerationDecisionPayload = serde_json::from_value(base.clone()).unwrap();
        assert!(absent.expires_at.is_none());
        assert!(
            serde_json::to_value(&absent)
                .unwrap()
                .get("expires_at")
                .is_none()
        );

        let mut explicit_null = base.clone();
        explicit_null["expires_at"] = serde_json::Value::Null;
        let null_value: ModerationDecisionPayload = serde_json::from_value(explicit_null).unwrap();
        assert!(null_value.expires_at.is_none());

        let mut with_expiry = base;
        with_expiry["expires_at"] = serde_json::json!("2026-09-21T00:00:00.000Z");
        let dated: ModerationDecisionPayload = serde_json::from_value(with_expiry).unwrap();
        assert_eq!(
            serde_json::to_value(&dated).unwrap()["expires_at"],
            "2026-09-21T00:00:00.000Z"
        );
    }
}
