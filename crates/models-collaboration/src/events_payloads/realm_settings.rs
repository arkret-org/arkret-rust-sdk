//! Full, revision-guarded Realm settings. Lifecycle flags are a separate row.
use arkret_models_kernel::events_payloads::{
    JoinPolicyGate, RealmMediaServiceValue, RealmPolicyBundlePayload,
};
use arkret_models_kernel::governance::plaintext_visibility::PlaintextVisibleService;
use arkret_models_kernel::governance::realm_lifecycle::*;
use arkret_wire::{HistoryAccess, Result, SchemaId, StrandId, StreamCommitId, WireError};
use serde::{Deserialize, Serialize};

use super::{PreviewPolicyPayloadValue, ReadReceiptPolicyPayload};
use crate::objects::productivity::SearchPolicy;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSettings {
    pub join_rule: RealmJoinRuleValue,
    pub discoverability: RealmDiscoveryValue,
    pub history_access: HistoryAccess,
    #[serde(deserialize_with = "deserialize_realm_schema_refs")]
    pub schema_refs: Vec<SchemaId>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub default_strand_id: Option<StrandId>,
    pub preview_policy: PreviewPolicyPayloadValue,
    #[serde(
        deserialize_with = "deserialize_policy_write",
        serialize_with = "serialize_policy_write"
    )]
    pub asset_privacy_policy: RealmAssetPrivacyPolicyValue,
    pub read_receipt_policy: ReadReceiptPolicyPayload,
    pub search_policy: SearchPolicy,
    pub plaintext_visible_services: Vec<PlaintextVisibleService>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub media_service: Option<RealmMediaServiceValue>,
    pub policy_components: RealmPolicyBundlePayload,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSettingsUpdatePayload {
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub expected_commit_id: Option<StreamCommitId>,
    pub settings: RealmSettings,
}

impl RealmSettingsUpdatePayload {
    pub fn validate(&self) -> Result<()> {
        self.settings.search_policy.validate()?;
        self.settings.read_receipt_policy.validate()?;
        self.settings.policy_components.validate()?;
        if matches!(
            self.settings.join_rule,
            RealmJoinRuleValue::Restricted | RealmJoinRuleValue::KnockRestricted
        ) && !self
            .settings
            .policy_components
            .join_policy
            .as_ref()
            .is_some_and(|policy| {
                policy.gates.iter().any(|gate| {
                    matches!(
                        gate,
                        JoinPolicyGate::ClaimRequired { .. }
                            | JoinPolicyGate::ChallengeResponse { .. }
                            | JoinPolicyGate::ParentMembership { .. }
                    )
                })
            })
        {
            return Err(WireError::Protocol("join_rule_policy_mismatch".into()));
        }
        if let Some(service) = &self.settings.media_service {
            service.validate()?;
        }
        Ok(())
    }

    /// Evaluate all changed fields at the same locked revision.
    pub fn validate_transition(
        &self,
        current: Option<(&StreamCommitId, &RealmSettings)>,
        frozen: bool,
        mut authorize: impl FnMut(&str) -> bool,
    ) -> Result<()> {
        self.validate()?;
        if frozen {
            return Err(WireError::Protocol("realm_frozen".into()));
        }
        if self.expected_commit_id.as_ref() != current.map(|(id, _)| id) {
            return Err(WireError::Protocol("commit_revision_mismatch".into()));
        }
        let previous = current
            .map(|(_, row)| serde_json::to_value(row))
            .transpose()?;
        let next = serde_json::to_value(&self.settings)?;
        if previous.as_ref().map(|row| &row["policy_components"])
            != Some(&next["policy_components"])
        {
            let expected = current.map_or(1, |(_, row)| {
                row.policy_components.policy_revision.saturating_add(1)
            });
            let proposed = self.settings.policy_components.policy_revision;
            if proposed != expected {
                return Err(WireError::Protocol(
                    if proposed < expected {
                        "policy_revision_rollback"
                    } else {
                        "policy_revision_gap"
                    }
                    .into(),
                ));
            }
        }
        for (name, value) in next
            .as_object()
            .ok_or_else(|| WireError::Protocol("settings object required".into()))?
        {
            if previous.as_ref().and_then(|row| row.get(name)) == Some(value) {
                continue;
            }
            if !authorize(name) {
                return Err(WireError::Protocol("capability_denied".into()));
            }
            if name == "history_access"
                && previous
                    .as_ref()
                    .is_some_and(|row| row[name] == "since_join")
            {
                return Err(WireError::Protocol("history access cannot widen".into()));
            }
        }
        Ok(())
    }
}
