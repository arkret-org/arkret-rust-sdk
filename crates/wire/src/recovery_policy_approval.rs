use arkret_canonical::Timestamp;
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, WireError};
use crate::{
    AccountId, DeviceId, DidUrl, Event, EventId, EventKind, Hash, RealmId, SessionGrantRef,
};

pub const RECOVERY_POLICY_APPROVAL_MAX_AGE: SignedDuration = SignedDuration::from_secs(120);
pub const RECOVERY_POLICY_AUTHENTICATION_MAX_AGE: SignedDuration = SignedDuration::from_secs(300);

pub fn is_recovery_policy_event(event: &Event) -> bool {
    event.kind == EventKind::PolicySet
        && event
            .payload
            .get("value")
            .and_then(|value| value.get("schema"))
            .and_then(serde_json::Value::as_str)
            == Some(crate::SchemaId::RECOVERY_POLICY_V1)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicyApprovalRequestBody {
    pub realm_id: RealmId,
    pub event_id: EventId,
    pub event_digest: Hash,
}

impl RecoveryPolicyApprovalRequestBody {
    pub fn for_event(event: &Event) -> Result<Self> {
        if !is_recovery_policy_event(event) {
            return Err(WireError::Protocol(
                "approval requires a recovery-policy Event".into(),
            ));
        }
        Ok(Self {
            realm_id: event.require_realm_id()?,
            event_id: event.event_id.clone(),
            event_digest: Hash::new(arkret_canonical::canonical::canonical_sha256(event)?)?,
        })
    }

    pub fn validate(&self) -> Result<()> {
        if !self.event_digest.as_str().starts_with("sha256:") {
            return Err(WireError::Protocol(
                "approval Event digest must use SHA256".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicyApprovalCore {
    pub approval_nonce: Uuid,
    pub account_id: AccountId,
    pub session_grant_ref: SessionGrantRef,
    pub device_id: DeviceId,
    pub holder_jkt: String,
    pub target: RecoveryPolicyApprovalRequestBody,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub verification_method: DidUrl,
}

impl RecoveryPolicyApprovalCore {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.target.validate()?;
        let thumbprint = arkret_canonical::base64url::base64url_decode(&self.holder_jkt)?;
        if self.approval_nonce.get_version_num() != 7
            || self.approval_nonce.get_variant() != uuid::Variant::RFC4122
            || thumbprint.len() != 32
            || arkret_canonical::base64url::base64url_encode(&thumbprint) != self.holder_jkt
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > RECOVERY_POLICY_APPROVAL_MAX_AGE
        {
            return Err(WireError::Protocol(
                "invalid recovery-policy approval scope or validity".into(),
            ));
        }
        let mut bytes = arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_RECOVERY_POLICY_APPROVAL_SIGNATURE_V1.to_vec();
        bytes.extend(arkret_canonical::canonical::canonical_json_bytes(self)?);
        Ok(bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicyApproval {
    pub core: RecoveryPolicyApprovalCore,
    #[serde(with = "arkret_canonical::serde_helpers::signature_64")]
    pub signature: String,
}
