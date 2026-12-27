//! Durable governance wire records carried by operations: policy
//! documents and invite objects (`policy.schema.json` /
//! `invite.schema.json`).

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_models_crypto::recovery_policy::RecoveryPolicy;
use arkret_wire::{
    AccountId, ActorId, Hash, InviteId, InviteState, PolicyEffect, PolicyId, PolicyKind, RealmId,
    Result, SchemaId, StreamCommitId, WireError, XExtensionMap,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Policy {
    pub id: PolicyId,
    pub schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    pub policy_kind: PolicyKind,
    pub rules: Vec<PolicyRule>,
    pub default_effect: PolicyEffect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub default_review_requirement: Option<ManagementReviewRequirement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub default_operations: Option<Vec<ManagementOperation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub priority: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub not_before: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
    pub created_by: ActorId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub updated_by: Option<ActorId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

impl Policy {
    pub const SCHEMA: &'static str = SchemaId::POLICY_V1;

    pub fn validate(&self) -> Result<()> {
        if self.schema != Self::SCHEMA {
            return Err(WireError::Protocol(
                "policy schema must be ak.schema.policy.v1".to_owned(),
            ));
        }
        if self.rules.is_empty() {
            return Err(WireError::Protocol(
                "policy rules must contain at least one rule".to_owned(),
            ));
        }
        if matches!(self.policy_kind, PolicyKind::Agent | PolicyKind::Applet) {
            if self.realm_id.is_none() {
                return Err(WireError::Protocol("managed Policy needs Realm".into()));
            }
            if self.default_effect == PolicyEffect::RequireReview {
                self.default_review_requirement
                    .as_ref()
                    .ok_or_else(|| {
                        WireError::Protocol("missing default review requirement".into())
                    })?
                    .validate()?;
                let ops = self
                    .default_operations
                    .as_ref()
                    .ok_or_else(|| WireError::Protocol("missing default operations".into()))?;
                if ops.is_empty()
                    || ops.iter().enumerate().any(|(i, v)| ops[..i].contains(v))
                    || (self.policy_kind == PolicyKind::Agent
                        && ops.iter().any(|op| {
                            !matches!(op, ManagementOperation::Join | ManagementOperation::Publish)
                        }))
                {
                    return Err(WireError::Protocol(
                        "invalid default management operations".into(),
                    ));
                }
            } else if self.default_operations.is_some() || self.default_review_requirement.is_some()
            {
                return Err(WireError::Protocol(
                    "review default fields on non-review default".into(),
                ));
            }
        }
        let mut agent_groups = ReviewGroups::new();
        let mut applet_groups = ReviewGroups::new();
        for rule in &self.rules {
            rule.validate()?;
            if let Some(review) = &rule.review_requirement {
                let priority = rule.priority.unwrap_or_default();
                if let Some(operations) = &rule.agent_operations {
                    merge_review_group(&mut agent_groups, operations, priority, review)?;
                }
                if let Some(operations) = &rule.applet_operations {
                    merge_review_group(&mut applet_groups, operations, priority, review)?;
                }
            }
            if rule.kind == PolicyRuleKind::Applet && self.policy_kind != PolicyKind::Applet {
                return Err(WireError::Protocol(
                    "Applet rule in wrong Policy family".into(),
                ));
            }
            if rule.kind == PolicyRuleKind::Agent
                && (self.realm_id.is_none() || self.policy_kind != PolicyKind::Agent)
            {
                return Err(WireError::Protocol(
                    "Agent rules require an Agent Realm policy".into(),
                ));
            }
        }
        Ok(())
    }
}

// A single candidate selects one operation and one priority. Selectors
// deliberately do not partition this bound, even when apparently disjoint.
type ReviewGroups<'a, Op> = std::collections::HashMap<(Op, i64), Vec<&'a ActorId>>;

fn merge_review_group<'a, Op: Copy + Eq + std::hash::Hash>(
    groups: &mut ReviewGroups<'a, Op>,
    operations: &[Op],
    priority: i64,
    review: &'a ManagementReviewRequirement,
) -> Result<()> {
    for &operation in operations {
        let actors = groups.entry((operation, priority)).or_default();
        for actor in &review.approver_actor_ids {
            if actors.contains(&actor) {
                continue;
            }
            if actors.len() >= 8
                || actors
                    .iter()
                    .any(|existing| existing.signing_principal_id() == actor.signing_principal_id())
            {
                return Err(WireError::Protocol(
                    "invalid joint management review roster".into(),
                ));
            }
            actors.push(actor);
        }
    }
    Ok(())
}

/// Discriminator for a [`PolicyRule`] (mirrors `policy.schema.json`
/// `$defs.policy_rule.kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRuleKind {
    Agent,
    Applet,
    Action,
    Resource,
    Server,
    Actor,
    Temporal,
    RateLimit,
    Crypto,
    Moderation,
    Extension,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentPolicyTarget {
    All {},
    Controller { controller_account_id: AccountId },
    Agent { agent_account_id: AccountId },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentPolicyOperation {
    Join,
    Authorize,
    Execute,
    Read,
    Deliver,
    Publish,
    Serve,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementReviewRequirement {
    pub approver_actor_ids: Vec<ActorId>,
    pub min_approver_count: u64,
    pub max_age_ms: u64,
}
impl ManagementReviewRequirement {
    /// Resolve a signing principal within the effective rules of one Policy.
    /// Call separately for each signed Policy revision, even for the same DID.
    pub fn selected_approver<'a>(
        requirements: impl IntoIterator<Item = &'a Self>,
        principal: &arkret_wire::DidCoreId,
    ) -> Result<&'a ActorId> {
        let mut selected = None;
        for requirement in requirements {
            requirement.validate()?;
            for actor in &requirement.approver_actor_ids {
                if actor.signing_principal_id() == Some(principal)
                    && selected.replace(actor).is_some_and(|other| other != actor)
                {
                    return Err(WireError::Protocol("ambiguous management approver".into()));
                }
            }
        }
        selected.ok_or_else(|| WireError::Protocol("missing management approver".into()))
    }

    pub fn validate(&self) -> Result<()> {
        let mut principals = std::collections::BTreeSet::new();
        if !(1..=8).contains(&self.approver_actor_ids.len())
            || !(1..=self.approver_actor_ids.len() as u64).contains(&self.min_approver_count)
            || !(1_000..=86_400_000).contains(&self.max_age_ms)
            || self.approver_actor_ids.iter().any(|actor| {
                actor
                    .as_account_id()
                    .is_none_or(|account| !principals.insert(&account.principal_id))
            })
        {
            return Err(WireError::Protocol(
                "invalid management review requirement".into(),
            ));
        }
        Ok(())
    }
}
pub use arkret_wire::ManagementOperation;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletPolicyOperation {
    Install,
    CreateBot,
    MapGhost,
    Join,
    Authorize,
    Execute,
    Read,
    Deliver,
    Publish,
    Serve,
    Invoke,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AppletPolicyTarget {
    All {},
    Requester {
        actor_id: ActorId,
    },
    Applet {
        applet_id: arkret_wire::AppletId,
    },
    Installation {
        applet_id: arkret_wire::AppletId,
        service_id: arkret_wire::DidCoreId,
        effective_scope: arkret_wire::ScopeRef,
    },
    ManagedActor {
        actor_id: ActorId,
    },
}

// Missing fields default to None; an explicitly present null is not an object,
// array or string and must not silently become an omitted schema property.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyResourceKind {
    Realm,
    Strand,
    Space,
    Object,
    Service,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyServerKind {
    ServiceId,
    Domain,
    TrustDomain,
}

impl PolicyRule {
    /// Validate field grammars, unique nonempty selectors and kind requirements.
    pub fn validate(&self) -> Result<()> {
        use std::sync::LazyLock;
        static ACTION: LazyLock<regex::Regex> =
            LazyLock::new(|| regex::Regex::new(r"^ak\.[a-z0-9_]+(?:\.[a-z0-9_]+)*$").unwrap());
        static RULE_KEY: LazyLock<regex::Regex> =
            LazyLock::new(|| regex::Regex::new(r"^[a-z][a-z0-9_]{0,63}$").unwrap());
        static RESOURCE: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(
                r"^(ak:[a-z0-9_]+:[A-Za-z0-9._~=-]+(?::[A-Za-z0-9._~=-]+)*|did:[^\s]+)$",
            )
            .unwrap()
        });
        static SCHEMA: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(r"^ak\.schema\.[a-z0-9_]+(?:\.[a-z0-9_]+)*\.v[0-9]+$").unwrap()
        });
        static PROFILE: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(r"^ak\.profile\.[a-z0-9][a-z0-9_.-]*\.v[0-9]+$").unwrap()
        });
        static DOMAIN: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(
                r"^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
            )
            .unwrap()
        });
        fn require(valid: bool, field: &str) -> Result<()> {
            if valid {
                Ok(())
            } else {
                Err(WireError::Protocol(format!("invalid policy rule {field}")))
            }
        }
        fn unique_nonempty<T: PartialEq>(values: &[T]) -> bool {
            !values.is_empty()
                && values
                    .iter()
                    .enumerate()
                    .all(|(index, value)| !values[..index].contains(value))
        }
        require(RULE_KEY.is_match(&self.rule_key), "rule_key")?;
        if let Some(actions) = &self.actions {
            require(
                unique_nonempty(actions) && actions.iter().all(|value| ACTION.is_match(value)),
                "actions",
            )?;
        }
        if let Some(resources) = &self.resources {
            require(unique_nonempty(resources), "resources")?;
            for resource in resources {
                require(
                    resource
                        .resource_ref
                        .as_ref()
                        .is_none_or(|value| RESOURCE.is_match(value)),
                    "resource_ref",
                )?;
            }
        }
        if let Some(servers) = &self.servers {
            require(unique_nonempty(servers), "servers")?;
            for server in servers {
                require(
                    server
                        .domain
                        .as_ref()
                        .is_none_or(|value| value.len() <= 253 && DOMAIN.is_match(value)),
                    "domain",
                )?;
                require(
                    match server.kind {
                        PolicyServerKind::ServiceId => server.service_id.is_some(),
                        PolicyServerKind::Domain => server.domain.is_some(),
                        PolicyServerKind::TrustDomain => server.trust_domain.is_some(),
                    },
                    "server selector",
                )?;
            }
        }
        require(
            self.schema_ref
                .as_ref()
                .is_none_or(|value| SCHEMA.is_match(value)),
            "schema_ref",
        )?;
        require(
            self.profile_ref
                .as_ref()
                .is_none_or(|value| PROFILE.is_match(value)),
            "profile_ref",
        )?;
        require(
            match self.kind {
                PolicyRuleKind::Agent => {
                    self.agent_target.is_some()
                        && self
                            .agent_operations
                            .as_ref()
                            .is_some_and(|operations| unique_nonempty(operations))
                        && self.servers.is_none()
                        && self.conditions.is_none()
                        && self.parameters.is_none()
                        && self.schema_ref.is_none()
                        && self.profile_ref.is_none()
                }
                PolicyRuleKind::Applet => {
                    self.applet_target.is_some()
                        && self
                            .applet_operations
                            .as_ref()
                            .is_some_and(|v| unique_nonempty(v))
                        && self.agent_target.is_none()
                        && self.agent_operations.is_none()
                        && self.servers.is_none()
                        && self.conditions.is_none()
                        && self.parameters.is_none()
                        && self.schema_ref.is_none()
                        && self.profile_ref.is_none()
                }
                PolicyRuleKind::Action => self.actions.is_some(),
                PolicyRuleKind::Resource => self.resources.is_some(),
                PolicyRuleKind::Server => self.servers.is_some(),
                PolicyRuleKind::Extension => {
                    self.parameters.is_some()
                        && (self.schema_ref.is_some() || self.profile_ref.is_some())
                }
                _ => true,
            },
            "kind requirements",
        )?;
        if self.kind != PolicyRuleKind::Applet
            && (self.applet_target.is_some() || self.applet_operations.is_some())
        {
            return Err(WireError::Protocol(
                "Applet fields on non-Applet rule".into(),
            ));
        }
        if let Some(AppletPolicyTarget::ManagedActor { actor_id }) = &self.applet_target
            && !matches!(actor_id, ActorId::Account { .. })
        {
            return Err(WireError::Protocol(
                "managed actor selector must be an Account".into(),
            ));
        }
        let reviewable = match self.kind {
            PolicyRuleKind::Agent => self.agent_operations.as_ref().is_some_and(|v| {
                v.iter().all(|op| {
                    matches!(
                        op,
                        AgentPolicyOperation::Join | AgentPolicyOperation::Publish
                    )
                })
            }),
            PolicyRuleKind::Applet => self.applet_operations.as_ref().is_some_and(|v| {
                v.iter().all(|op| {
                    matches!(
                        op,
                        AppletPolicyOperation::Join
                            | AppletPolicyOperation::Publish
                            | AppletPolicyOperation::CreateBot
                            | AppletPolicyOperation::MapGhost
                    )
                })
            }),
            _ => false,
        };
        if self.effect == PolicyEffect::RequireReview
            && matches!(self.kind, PolicyRuleKind::Agent | PolicyRuleKind::Applet)
        {
            if !reviewable {
                return Err(WireError::Protocol("no registered review carrier".into()));
            }
            self.review_requirement
                .as_ref()
                .ok_or_else(|| WireError::Protocol("missing management review requirement".into()))?
                .validate()?;
        } else if self.review_requirement.is_some() {
            return Err(WireError::Protocol(
                "review requirement on non-review rule".into(),
            ));
        }
        require(
            self.kind == PolicyRuleKind::Agent
                || (self.agent_target.is_none() && self.agent_operations.is_none()),
            "Agent fields on non-Agent rule",
        )
    }
}

/// Invite object. Mirrors `invite.schema.json` (required: `id`, `schema`,
/// `realm_id`, `inviter`, `state`, `expires_at`, `created_at`).
///
/// There is deliberately no materialized join-rule snapshot: the admission
/// basis is the create Event's own authority-committed governance basis, reachable by retyping
/// the Invite id back to that Event (`governance-objects.md` §5.3). Private
/// delivery material never reaches this object either — only the
/// `introduction_evidence_digest` commitment.
#[derive(Clone, Debug, Serialize, Deserialize)]
/// Wire boundary: `invite.schema.json`.
pub struct Invite {
    pub id: InviteId,
    pub schema: String,
    pub realm_id: RealmId,
    pub inviter_account_id: AccountId,
    pub invitee_account_id: AccountId,
    /// Digest of the private invite delivery `introduction_evidence`. Raw
    /// locator tokens MUST NOT appear in durable Realm events.
    pub introduction_evidence_digest: Hash,
    pub state: InviteState,
    /// Required by `invite.schema.json` — every invite carries a hard expiry.
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    /// Reducer-derived actor that produced the most recent state update.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub updated_by: Option<ActorId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
    #[serde(default, flatten)]
    pub extensions: arkret_wire::XExtensionMap,
}

impl Invite {
    pub const SCHEMA: &'static str = SchemaId::INVITE_V1;
}

/// The two v1 Policy document families `ak.policy.set` can carry.
///
/// `event-payload.schema.json#/$defs/policy_set_state_payload` selects the
/// family directly from `value.schema`, and an unknown family fails schema
/// validation. The dispatch below is written against that member rather than
/// left to an untagged `oneOf`: [`Policy`] carries a flattened extension map,
/// so an untagged decoder would silently absorb a recovery policy into the
/// governance branch instead of rejecting it.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum PolicySetValue {
    Governance(Box<Policy>),
    Recovery(Box<RecoveryPolicy>),
}

impl PolicySetValue {
    /// The document's own policy identity, which the enclosing payload's
    /// `policy_id` subject must equal.
    #[must_use]
    pub fn policy_id(&self) -> &PolicyId {
        match self {
            Self::Governance(policy) => &policy.id,
            Self::Recovery(policy) => &policy.policy_id,
        }
    }

    #[must_use]
    pub fn schema(&self) -> &str {
        match self {
            Self::Governance(policy) => &policy.schema,
            Self::Recovery(policy) => &policy.schema,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Governance(policy) => policy.validate(),
            Self::Recovery(policy) => policy.validate_shape(),
        }
    }
}

impl<'de> Deserialize<'de> for PolicySetValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let schema = value
            .get("schema")
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::custom("policy value must carry a schema member"))?;
        match schema {
            SchemaId::POLICY_V1 => serde_json::from_value(value)
                .map(|policy| Self::Governance(Box::new(policy)))
                .map_err(serde::de::Error::custom),
            SchemaId::RECOVERY_POLICY_V1 => serde_json::from_value(value)
                .map(|policy| Self::Recovery(Box::new(policy)))
                .map_err(serde::de::Error::custom),
            other => Err(serde::de::Error::custom(format!(
                "policy value schema {other} is not a registered v1 Policy document family"
            ))),
        }
    }
}

// Counterpart for
// `event-payload.schema.json#/$defs/policy_set_state_payload`.
//
// `policy_id` is the stable subject of the Policy current state, so
// repeated `ak.policy.set` Events under the same `policy_id` converge on one
// document rather than accumulating versions. There is no cell head, basis or
// version member on the wire. Agent and Applet governance policies carry a required
// nullable `expected_commit_id` precondition; other policy families omit it.
// Field declaration order is byte-for-byte the properties order of
// event-payload.schema.json#/$defs/policy_set_state_payload.

impl PolicySetStatePayload {
    /// The payload subject and the document it carries are the same policy, so
    /// a payload that files one document under another subject is refused
    /// before it is authored.
    pub fn validate(&self) -> Result<()> {
        if self.policy_id != *self.value.policy_id() {
            return Err(WireError::Protocol(
                "policy set payload policy_id must equal the carried document policy id".to_owned(),
            ));
        }
        let agent_policy = matches!(
            &self.value,
            PolicySetValue::Governance(policy) if matches!(policy.policy_kind,PolicyKind::Agent|PolicyKind::Applet)
        );
        if self.expected_commit_id.is_some() != agent_policy {
            return Err(WireError::Protocol(
                "expected_commit_id is required only for Agent and Applet governance policies"
                    .into(),
            ));
        }
        if self.recovery_policy_certificate.is_some()
            && !matches!(self.value, PolicySetValue::Recovery(_))
        {
            return Err(WireError::Protocol(
                "recovery_policy_certificate is only valid for a recovery policy publication"
                    .into(),
            ));
        }
        self.value.validate()
    }
}

#[cfg(test)]
mod policy_set_state_tests {
    use serde_json::json;

    use super::*;

    const POLICY: &str = "ak:policy:0198ff00-0000-7000-8000-000000000001";
    const OTHER_POLICY: &str = "ak:policy:0198ff00-0000-7000-8000-000000000002";

    #[test]
    fn policy_root_rejects_unknown_authority_fields() {
        let mut value = governance_value()["value"].clone();
        value["unchecked_allow"] = json!(true);
        assert!(serde_json::from_value::<Policy>(value).is_err());
        let mut extension = governance_value()["value"].clone();
        extension["x_local_hint"] = json!(true);
        assert!(serde_json::from_value::<Policy>(extension).is_ok());
    }

    fn governance_value() -> Value {
        json!({
            "policy_id": POLICY,
            "value": {
                "schema": "ak.schema.policy.v1",
                "id": POLICY,
                "policy_kind": "access",
                "rules": [{
                    "rule_key": "allow_members",
                    "kind": "action",
                    "effect": "allow",
                    "actions": ["ak.message.create"]
                }],
                "default_effect": "deny",
                "created_by": {
                    "kind": "account",
                    "account_id": {
                        "principal_id": "ak:did_core:webvh:z6mkowner",
                        "station_id": "ak:did_core:web:station.example"
                    }
                },
                "created_at": "2026-09-16T00:00:00.000Z"
            }
        })
    }

    fn recovery_value() -> Value {
        json!({
            "policy_id": POLICY,
            "value": {
                "schema": "ak.schema.recovery_policy.v1",
                "policy_id": POLICY,
                "account_id": {
                    "principal_id": "ak:did_core:webvh:z6mkholder",
                    "station_id": "ak:did_core:web:station.example"
                },
                "policy_revision": 1,
                "supersedes_id": null,
                "trust_domain": "ak:trust_domain:station.example",
                "issued_at": "2026-09-16T00:00:00.000Z",
                "signature_proof": {
                    "verification_method": "did:web:station.example#key-1",
                    "signature_algorithm": "Ed25519",
                    "signature": "c2lnbmF0dXJl"
                },
                "methods": []
            }
        })
    }

    #[test]
    fn the_governance_family_round_trips() {
        let payload: PolicySetStatePayload = serde_json::from_value(governance_value()).unwrap();
        assert!(matches!(payload.value, PolicySetValue::Governance(_)));
        assert_eq!(payload.value.schema(), SchemaId::POLICY_V1);
        payload.validate().unwrap();
        assert_eq!(serde_json::to_value(&payload).unwrap(), governance_value());
    }

    #[test]
    fn rule_key_validation_matches_the_original_policy_schema() {
        let schema: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../arkret/spec/v1/artifacts/schemas/policy.schema.json"
        )))
        .unwrap();
        let pattern = schema["$defs"]["policy_rule"]["properties"]["rule_key"]["pattern"]
            .as_str()
            .unwrap();
        let registered = regex::Regex::new(pattern).unwrap();
        for id in [
            "a".to_owned(),
            "allow_members_0".to_owned(),
            "a".repeat(64),
            "a".repeat(65),
            String::new(),
            "_rule".to_owned(),
            "Rule".to_owned(),
            "rule-with-hyphens".to_owned(),
            " rule".to_owned(),
            "rule ".to_owned(),
            "rule\n".to_owned(),
            "rul\u{00e9}".to_owned(),
        ] {
            let mut value = governance_value();
            value["value"]["rules"][0]["rule_key"] = json!(id);
            let payload: PolicySetStatePayload = serde_json::from_value(value).unwrap();
            assert_eq!(
                payload.validate().is_ok(),
                registered.is_match(&id),
                "{id:?}"
            );
        }
    }

    #[test]
    fn repeated_rule_labels_remain_legal_without_a_registered_uniqueness_rule() {
        let mut value = governance_value();
        let repeated = value["value"]["rules"][0].clone();
        value["value"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(repeated);
        let payload: PolicySetStatePayload = serde_json::from_value(value).unwrap();
        payload.validate().unwrap();
    }

    #[test]
    fn agent_policy_cas_preserves_null_and_exact_revision() {
        let mut value = governance_value();
        value["value"]["policy_kind"] = json!("agent");
        value["value"]["realm_id"] = json!("ak:realm:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4");
        value["value"]["rules"] = json!([{
            "rule_key": "deny_join", "kind": "agent", "effect": "deny",
            "agent_target": {"kind": "all"}, "agent_operations": ["join"]
        }]);
        let missing: PolicySetStatePayload = serde_json::from_value(value.clone()).unwrap();
        assert!(missing.validate().is_err());
        for revision in [
            Value::Null,
            json!("ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4"),
        ] {
            value["expected_commit_id"] = revision;
            let payload: PolicySetStatePayload = serde_json::from_value(value.clone()).unwrap();
            payload.validate().unwrap();
            assert!(payload.expected_commit_id.is_some());
            assert_eq!(serde_json::to_value(payload).unwrap(), value);
        }
    }

    #[test]
    fn non_agent_policy_families_reject_cas() {
        for mut value in [governance_value(), recovery_value()] {
            value["expected_commit_id"] = Value::Null;
            let payload: PolicySetStatePayload = serde_json::from_value(value).unwrap();
            assert!(payload.validate().is_err());
        }
    }

    #[test]
    fn the_recovery_family_round_trips() {
        let payload: PolicySetStatePayload = serde_json::from_value(recovery_value()).unwrap();
        assert!(matches!(payload.value, PolicySetValue::Recovery(_)));
        assert_eq!(payload.value.schema(), SchemaId::RECOVERY_POLICY_V1);
        payload.validate().unwrap();
        assert_eq!(serde_json::to_value(&payload).unwrap(), recovery_value());
    }

    #[test]
    fn a_recovery_document_never_decodes_into_the_governance_branch() {
        // `Policy` carries a flattened extension map, so this is the exact
        // case an untagged decoder would get wrong.
        let payload: PolicySetStatePayload = serde_json::from_value(recovery_value()).unwrap();
        assert!(!matches!(payload.value, PolicySetValue::Governance(_)));
    }

    #[test]
    fn an_unregistered_document_family_fails_closed() {
        let mut unknown = governance_value();
        unknown["value"].as_object_mut().unwrap().insert(
            "schema".to_owned(),
            json!("ak.schema.unregistered_policy.v1"),
        );
        assert!(serde_json::from_value::<PolicySetStatePayload>(unknown).is_err());

        let mut without_schema = governance_value();
        without_schema["value"]
            .as_object_mut()
            .unwrap()
            .remove("schema");
        assert!(serde_json::from_value::<PolicySetStatePayload>(without_schema).is_err());
    }

    #[test]
    fn the_subject_must_be_the_carried_document_id() {
        for mut mismatched in [governance_value(), recovery_value()] {
            mismatched
                .as_object_mut()
                .unwrap()
                .insert("policy_id".to_owned(), json!(OTHER_POLICY));
            let payload: PolicySetStatePayload = serde_json::from_value(mismatched).unwrap();
            assert!(payload.validate().is_err());
        }
    }

    #[test]
    fn both_members_are_required_and_no_other_is_accepted() {
        for member in ["policy_id", "value"] {
            let mut missing = governance_value();
            missing.as_object_mut().unwrap().remove(member);
            assert!(
                serde_json::from_value::<PolicySetStatePayload>(missing).is_err(),
                "{member} must be required"
            );
        }
        for absent in ["expected_commit_id", "version", "basis"] {
            let mut extended = governance_value();
            extended
                .as_object_mut()
                .unwrap()
                .insert(absent.to_owned(), json!(1));
            assert!(
                serde_json::from_value::<PolicySetStatePayload>(extended).is_err(),
                "{absent} must not be a payload member"
            );
        }
    }

    #[test]
    fn a_governance_document_with_no_rule_is_refused() {
        let mut ruleless = governance_value();
        ruleless["value"]
            .as_object_mut()
            .unwrap()
            .insert("rules".to_owned(), json!([]));
        let payload: PolicySetStatePayload = serde_json::from_value(ruleless).unwrap();
        assert!(payload.validate().is_err());
    }

    #[test]
    fn a_recovery_document_at_version_zero_is_refused() {
        let mut zero = recovery_value();
        zero["value"]
            .as_object_mut()
            .unwrap()
            .insert("policy_revision".to_owned(), json!(0));
        let payload: PolicySetStatePayload = serde_json::from_value(zero).unwrap();
        assert!(payload.validate().is_err());
    }
}

include!("generated/operation_wire_contracts.rs");

#[cfg(test)]
mod approval_capacity_tests {
    use super::*;
    #[test]
    fn management_union_ignores_selectors_even_when_controllers_differ() {
        use serde_json::json;
        let realm = RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [42; 32],
        ));
        let account = |n| json!({"principal_id":format!("ak:did_core:web:p{n}.example"),"station_id":"ak:did_core:web:station.example"});
        let rule = |n| {
            json!({
                "rule_key":format!("rule_{n}"),"kind":"agent","effect":"require_review",
                "agent_operations":["join"],"agent_target":{"kind":"controller","controller_account_id":account(n)},
                "review_requirement":{"approver_actor_ids":[{"kind":"account","account_id":account(n+10)}],"min_approver_count":1,"max_age_ms":1000}
            })
        };
        let mut policy: Policy = serde_json::from_value(json!({
            "schema":"ak.schema.policy.v1","id":"ak:policy:0198ff00-0000-7000-8000-000000000001",
            "realm_id":realm,"policy_kind":"agent","rules":(0..9).map(rule).collect::<Vec<_>>(),
            "default_effect":"allow","created_by":{"kind":"account","account_id":account(20)},
            "created_at":"2026-12-24T08:00:00.000Z"
        }))
        .unwrap();
        assert!(policy.validate().is_err());
        policy.rules[8].priority = Some(1);
        policy.validate().unwrap();
        policy.rules[8].priority = Some(0);
        policy.rules[8].review_requirement = policy.rules[0].review_requirement.clone();
        policy.validate().unwrap();
    }

    #[test]
    fn management_review_caps_distinct_principals_and_threshold() {
        let actor = |i: u8, j: u8| {
            serde_json::from_value::<ActorId>(serde_json::json!({
            "kind":"account","account_id":{"principal_id":format!("ak:did_core:web:p{i}.example"),"station_id":format!("ak:did_core:web:s{j}.example")}
        })).unwrap()
        };
        let service = ActorId::service("ak:did_core:web:p0.example".parse().unwrap());
        let mut req = ManagementReviewRequirement {
            approver_actor_ids: vec![service.clone()],
            min_approver_count: 1,
            max_age_ms: 1000,
        };
        assert!(req.validate().is_err());
        req.approver_actor_ids.push(actor(1, 0));
        assert!(req.validate().is_err());
        assert!(
            ManagementReviewRequirement::selected_approver(
                [&req],
                service.signing_principal_id().unwrap()
            )
            .is_err()
        );
        req = ManagementReviewRequirement {
            approver_actor_ids: (0..8).map(|i| actor(i, 0)).collect(),
            min_approver_count: 8,
            max_age_ms: 1000,
        };
        req.validate().unwrap();
        req.min_approver_count = 9;
        assert!(req.validate().is_err());
        req.min_approver_count = 8;
        req.approver_actor_ids.push(actor(8, 0));
        assert!(req.validate().is_err());
        req.approver_actor_ids.pop();
        req.approver_actor_ids[7] = actor(0, 1);
        assert!(req.validate().is_err());
        req.approver_actor_ids.pop();
        assert!(req.validate().is_err());
    }
}
