//! Exact reads carry the policy identifier in the selector. A state value
//! has neither an independent identifier nor a caller-controlled schema tag.
//! Reconstruct the complete domain document before evaluating authority.

use arkret_models_crypto::recovery_policy::{RecoveryPolicy, RecoveryPolicySignatureProof};
use arkret_models_kernel::governance::operation_wire::{
    ManagementReviewRequirement, Policy, PolicyRule, PolicySetValue,
};
use arkret_wire::{
    AccountId, ActorId, CurrentRevision, ManagementOperation, PolicyEffect, PolicyId, PolicyKind,
    RealmId, RecoveryMethod, SchemaId, TrustDomainId, XExtensionMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{CurrentPolicy, PolicyExactCurrentSelector};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentPolicyWire {
    pub selector: PolicyExactCurrentSelector,
    pub revision: CurrentRevision,
    pub value: ProjectedPolicy,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum ProjectedPolicy {
    Governance(Box<PolicyStateValue>),
    Recovery(Box<RecoveryPolicyStateValue>),
}

#[derive(Serialize, Deserialize)]
pub struct PolicyStateValue {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    pub policy_kind: PolicyKind,
    pub rules: Vec<PolicyRule>,
    pub default_effect: PolicyEffect,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub default_review_requirement: Option<ManagementReviewRequirement>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub default_operations: Option<Vec<ManagementOperation>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub priority: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub not_before: Option<DateTime<Utc>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_by: ActorId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub updated_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

#[derive(Serialize, Deserialize)]
pub struct RecoveryPolicyStateValue {
    pub account_id: AccountId,
    pub policy_revision: u64,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub supersedes_id: Option<PolicyId>,
    pub trust_domain: TrustDomainId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cooldown_ms: Option<u64>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub not_before: Option<DateTime<Utc>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub expires_at: Option<DateTime<Utc>>,
    pub signature_proof: RecoveryPolicySignatureProof,
    pub methods: Vec<RecoveryMethod>,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

impl Serialize for CurrentPolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if &self.selector.policy_id != self.value.policy_id() {
            return Err(serde::ser::Error::custom(
                "current policy document and selector disagree",
            ));
        }
        let value = match self.value.clone() {
            PolicySetValue::Governance(document) => {
                let Policy {
                    schema,
                    id: _,
                    realm_id,
                    policy_kind,
                    rules,
                    default_effect,
                    default_review_requirement,
                    default_operations,
                    priority,
                    not_before,
                    expires_at,
                    created_by,
                    created_at,
                    updated_by,
                    updated_at,
                    extra,
                } = *document;
                if schema != SchemaId::POLICY_V1 {
                    return Err(serde::ser::Error::custom(
                        "unexpected current policy schema",
                    ));
                }
                ProjectedPolicy::Governance(Box::new(PolicyStateValue {
                    realm_id,
                    policy_kind,
                    rules,
                    default_effect,
                    default_review_requirement,
                    default_operations,
                    priority,
                    not_before,
                    expires_at,
                    created_by,
                    created_at,
                    updated_by,
                    updated_at,
                    extra,
                }))
            }
            PolicySetValue::Recovery(document) => {
                let RecoveryPolicy {
                    schema,
                    policy_id: _,
                    account_id,
                    policy_revision,
                    supersedes_id,
                    trust_domain,
                    cooldown_ms,
                    issued_at,
                    not_before,
                    expires_at,
                    signature_proof,
                    methods,
                    extra,
                } = *document;
                if schema != SchemaId::RECOVERY_POLICY_V1 {
                    return Err(serde::ser::Error::custom(
                        "unexpected current policy schema",
                    ));
                }
                ProjectedPolicy::Recovery(Box::new(RecoveryPolicyStateValue {
                    account_id,
                    policy_revision,
                    supersedes_id,
                    trust_domain,
                    cooldown_ms,
                    issued_at,
                    not_before,
                    expires_at,
                    signature_proof,
                    methods,
                    extra,
                }))
            }
        };
        CurrentPolicyWire {
            selector: self.selector.clone(),
            revision: self.revision.clone(),
            value,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CurrentPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let CurrentPolicyWire {
            selector,
            revision,
            value,
        } = CurrentPolicyWire::deserialize(deserializer)?;
        let value = match value {
            ProjectedPolicy::Governance(current) => {
                let PolicyStateValue {
                    realm_id,
                    policy_kind,
                    rules,
                    default_effect,
                    default_review_requirement,
                    default_operations,
                    priority,
                    not_before,
                    expires_at,
                    created_by,
                    created_at,
                    updated_by,
                    updated_at,
                    extra,
                } = *current;
                PolicySetValue::Governance(Box::new(Policy {
                    schema: SchemaId::POLICY_V1.into(),
                    id: selector.policy_id.clone(),
                    realm_id,
                    policy_kind,
                    rules,
                    default_effect,
                    default_review_requirement,
                    default_operations,
                    priority,
                    not_before,
                    expires_at,
                    created_by,
                    created_at,
                    updated_by,
                    updated_at,
                    extra,
                }))
            }
            ProjectedPolicy::Recovery(current) => {
                let RecoveryPolicyStateValue {
                    account_id,
                    policy_revision,
                    supersedes_id,
                    trust_domain,
                    cooldown_ms,
                    issued_at,
                    not_before,
                    expires_at,
                    signature_proof,
                    methods,
                    extra,
                } = *current;
                PolicySetValue::Recovery(Box::new(RecoveryPolicy {
                    schema: SchemaId::RECOVERY_POLICY_V1.into(),
                    policy_id: selector.policy_id.clone(),
                    account_id,
                    policy_revision,
                    supersedes_id,
                    trust_domain,
                    cooldown_ms,
                    issued_at,
                    not_before,
                    expires_at,
                    signature_proof,
                    methods,
                    extra,
                }))
            }
        };
        Ok(Self {
            selector,
            revision,
            value,
        })
    }
}
