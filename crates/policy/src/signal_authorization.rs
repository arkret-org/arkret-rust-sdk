//! Recipient product decisions over one delivery's authority-qualified material.
use arkret_canonical::Timestamp;
use arkret_models_collaboration::{
    RealmSignalProductAuthority, SidecarSignalAction, SidecarSignalProductAuthority,
    SidecarSignalSender,
};
use arkret_models_kernel::governance::grant_constraint::CapabilityGrant;
use arkret_models_kernel::governance::operation_wire::AgentPolicyOperation;
use arkret_wire::{
    ActorId, CapabilityActionId, ScopeRef, SidecarContextRef, StrandId, WireResourceSelector,
};

use crate::grant_evaluation::{AuthorizationOperation, OperationFacts, evaluate_grants};

/// Evaluate a verified frame after decryption. Check the enrolled runtime or
/// founding owner and local context visibility independently at display time.
pub fn sidecar_typing_allowed(
    authority: &SidecarSignalProductAuthority,
    scope: &ScopeRef,
    context: &SidecarContextRef,
    now: Timestamp,
) -> bool {
    sidecar_actions_allowed(
        authority,
        scope,
        context,
        now,
        &[SidecarSignalAction::TypingBroadcast],
    )
}

/// As for typing, the caller must also bind the verified sender and local state.
pub fn sidecar_message_stream_allowed(
    authority: &SidecarSignalProductAuthority,
    scope: &ScopeRef,
    context: &SidecarContextRef,
    now: Timestamp,
) -> bool {
    sidecar_actions_allowed(
        authority,
        scope,
        context,
        now,
        &[
            SidecarSignalAction::MessageStreamSend,
            SidecarSignalAction::SidecarWrite,
        ],
    )
}

fn sidecar_actions_allowed(
    authority: &SidecarSignalProductAuthority,
    scope: &ScopeRef,
    context: &SidecarContextRef,
    now: Timestamp,
    actions: &[SidecarSignalAction],
) -> bool {
    if !matches!(scope, ScopeRef::Realm { .. })
        || authority.current_scope_head.stream_ref.scope_ref() != *scope
        || !authority.attached_context_refs.contains(context)
    {
        return false;
    }
    match (&authority.historical_sender, &authority.current_sender) {
        (
            SidecarSignalSender::Owner {
                active: true,
                writable: true,
            },
            SidecarSignalSender::Owner {
                active: true,
                writable: true,
            },
        ) => true,
        (
            SidecarSignalSender::Agent {
                effective: true,
                reply_allowed: true,
                admission_generation: original,
                project_valid_until: original_until,
                key_scope: original_actions,
            },
            SidecarSignalSender::Agent {
                effective: true,
                reply_allowed: true,
                admission_generation: current,
                project_valid_until: current_until,
                key_scope: current_actions,
            },
        ) => {
            original == current
                && authority.sent_at < *original_until
                && now < *current_until
                && actions
                    .iter()
                    .all(|a| original_actions.contains(a) && current_actions.contains(a))
        }
        _ => false,
    }
}

fn allows(
    operation: &AuthorizationOperation<'_>,
    historical: &[CapabilityGrant],
    current: &[CapabilityGrant],
    owner_actions: &[String],
    profile_actions: &[String],
    sent_at: Timestamp,
) -> bool {
    let original = evaluate_grants(
        &AuthorizationOperation {
            at: sent_at,
            ..*operation
        },
        historical.iter(),
    );
    let live = evaluate_grants(operation, current.iter());
    if original.is_refusal() || live.is_refusal() {
        return false;
    }
    owner_actions
        .iter()
        .chain(profile_actions)
        .any(|owned| operation.actions.contains(&owned.as_str()))
        || original
            .unreserved()
            .iter()
            .any(|grant| live.unreserved().iter().any(|active| active.id == grant.id))
}

fn controller_allows(
    operation: &AuthorizationOperation<'_>,
    agent: &arkret_models_collaboration::SignalAgentProductAuthority,
    controller: &arkret_models_collaboration::signal_delivery::CurrentSignalController<'_>,
    profile_actions: &[String],
    sent_at: Timestamp,
) -> bool {
    let original = evaluate_grants(
        &AuthorizationOperation {
            at: sent_at,
            ..*operation
        },
        agent.controller_grants.iter(),
    );
    let current = evaluate_grants(operation, controller.grants.iter());
    if original.is_refusal() || current.is_refusal() {
        return false;
    }
    let role = |actions: &[String]| {
        actions
            .iter()
            .chain(profile_actions)
            .any(|action| operation.actions.contains(&action.as_str()))
    };
    (role(&agent.historical_controller_owner_actions) || !original.unreserved().is_empty())
        && (role(controller.owner_actions) || !current.unreserved().is_empty())
}

/// Split the authenticated envelope time from the receiver evaluation time.
#[derive(Clone, Copy, Debug)]
pub struct SignalPolicyTimes {
    pub sent_at: Timestamp,
    pub now: Timestamp,
}

/// Both actions are mandatory. No network call, history replay, quota write or
/// reusable authorization lease is created by this evaluation.
pub fn message_stream_allowed(
    authority: &RealmSignalProductAuthority,
    sender: &ActorId,
    scope: &ScopeRef,
    strand: &StrandId,
    times: SignalPolicyTimes,
) -> bool {
    strand_actions_allowed(
        authority,
        sender,
        scope,
        strand,
        times,
        &[
            CapabilityActionId::MESSAGE_STREAM_SEND,
            CapabilityActionId::MESSAGE_CREATE,
        ],
        Some("message"),
    )
}

/// Complete Typing permission at the original and current cut, including
/// applicable refusal constraints and independent Agent ceilings.
pub fn typing_allowed(
    authority: &RealmSignalProductAuthority,
    sender: &ActorId,
    scope: &ScopeRef,
    strand: &StrandId,
    times: SignalPolicyTimes,
) -> bool {
    strand_actions_allowed(
        authority,
        sender,
        scope,
        strand,
        times,
        &[CapabilityActionId::TYPING_BROADCAST],
        None,
    )
}

/// Product visibility restrictions for an effective member. The caller must
/// separately prove current membership, the active track and MLS readability;
/// member-derived reads never require a fabricated explicit read grant.
pub fn typing_visible(
    authority: &RealmSignalProductAuthority,
    recipient: &ActorId,
    scope: &ScopeRef,
    strand: &StrandId,
    times: SignalPolicyTimes,
) -> bool {
    let Some(realm) = scope.as_realm_scope() else {
        return false;
    };
    let target = WireResourceSelector::strand(realm.clone(), strand.clone());
    let facts = OperationFacts {
        strand_id: Some(strand.to_string()),
        track: Some("discussion".into()),
        object_kind: Some("strand".into()),
        ..Default::default()
    };
    let operation = AuthorizationOperation {
        actor: recipient,
        actions: &[CapabilityActionId::STRAND_READ],
        target: &target,
        at: times.now,
        facts: &facts,
    };
    let Some(current_policies) = authority.current_product_policies() else {
        return false;
    };
    product_policies_allow(
        &authority.historical_product_policies,
        &AuthorizationOperation {
            at: times.sent_at,
            ..operation
        },
    ) && product_policies_allow(current_policies, &operation)
}

/// Exact Call scope permission at the signed Signal basis and current cut.
pub fn call_invitation_allowed(
    authority: &RealmSignalProductAuthority,
    sender: &ActorId,
    scope: &ScopeRef,
    times: SignalPolicyTimes,
) -> bool {
    let target = match scope {
        ScopeRef::Realm { realm_id } => WireResourceSelector::realm(realm_id.clone()),
        _ => return false,
    };
    let facts = OperationFacts {
        object_kind: Some("call".into()),
        ..Default::default()
    };
    resource_actions_allowed(
        authority,
        sender,
        scope,
        &target,
        &facts,
        times,
        &[CapabilityActionId::CALL_SIGNAL_SEND],
    )
}

fn strand_actions_allowed(
    authority: &RealmSignalProductAuthority,
    sender: &ActorId,
    scope: &ScopeRef,
    strand: &StrandId,
    times: SignalPolicyTimes,
    required_actions: &[&str],
    object_kind: Option<&str>,
) -> bool {
    let Some(realm) = scope.as_realm_scope() else {
        return false;
    };
    let target = WireResourceSelector::strand(realm.clone(), strand.clone());
    let facts = OperationFacts {
        strand_id: Some(strand.to_string()),
        track: Some("discussion".into()),
        object_kind: object_kind.map(str::to_owned),
        ..Default::default()
    };
    resource_actions_allowed(
        authority,
        sender,
        scope,
        &target,
        &facts,
        times,
        required_actions,
    )
}

fn resource_actions_allowed(
    authority: &RealmSignalProductAuthority,
    sender: &ActorId,
    scope: &ScopeRef,
    target: &WireResourceSelector,
    facts: &OperationFacts,
    times: SignalPolicyTimes,
    required_actions: &[&str],
) -> bool {
    let Some(realm) = scope.as_realm_scope() else {
        return false;
    };
    let Some(current_grants) = authority.current_grants() else {
        return false;
    };
    let Some(current_policies) = authority.current_product_policies() else {
        return false;
    };
    if authority.current_realm_head.stream_ref != (arkret_wire::StreamRef::Realm { realm_id: realm.clone() })
        || authority.grants.iter().chain(current_grants).any(|g| !matches!(&g.subject, arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(actor) if actor == sender)) { return false; }
    for &action in required_actions {
        let actions = [action];
        let operation = AuthorizationOperation {
            actor: sender,
            actions: &actions,
            target,
            at: times.now,
            facts,
        };
        if !allows(
            &operation,
            &authority.grants,
            current_grants,
            &authority.owner_actions,
            &authority.profile_actions,
            times.sent_at,
        ) {
            return false;
        }
        if !product_policies_allow(
            &authority.historical_product_policies,
            &AuthorizationOperation {
                at: times.sent_at,
                ..operation
            },
        ) || !product_policies_allow(current_policies, &operation)
        {
            return false;
        }
        if let Some(agent) = &authority.agent {
            let Some(account) = sender.as_account_id() else {
                return false;
            };
            if crate::agent_content_ceiling::require_key_scope_content_ceiling(
                &agent.key_scope,
                &operation,
            )
            .is_err()
            {
                return false;
            }
            let controller = ActorId::account(agent.controller_account_id.clone());
            let controller_operation = AuthorizationOperation {
                actor: &controller,
                ..operation
            };
            let Some(current_controller) = authority.current_controller() else {
                return false;
            };
            if !controller_allows(
                &controller_operation,
                agent,
                &current_controller,
                &authority.profile_actions,
                times.sent_at,
            ) {
                return false;
            }
            if !product_policies_allow(
                &authority.historical_product_policies,
                &AuthorizationOperation {
                    at: times.sent_at,
                    ..controller_operation
                },
            ) || !product_policies_allow(current_policies, &controller_operation)
            {
                return false;
            }
            for (policies, at) in [
                (
                    agent.historical_management_policies.as_slice(),
                    times.sent_at,
                ),
                (current_controller.policies, times.now),
            ] {
                let management_operation = AuthorizationOperation { at, ..operation };
                let Ok(actions) = crate::agent_content_ceiling::agent_management_actions(
                    policies,
                    realm,
                    &agent.controller_account_id,
                    account,
                    &management_operation,
                    Some(AgentPolicyOperation::Execute),
                ) else {
                    return false;
                };
                if !actions.contains(&action) {
                    return false;
                }
            }
        }
    }
    true
}

/// Policy only restricts an independently granted action. Unknown condition,
/// server, quota or extension inputs cannot be assumed to match or not match.
/// Known action/resource mismatch excludes a rule before unknown predicates.
pub fn product_policies_allow(
    policies: &[arkret_models_kernel::governance::operation_wire::Policy],
    operation: &AuthorizationOperation<'_>,
) -> bool {
    use arkret_models_kernel::governance::operation_wire::{PolicyResourceKind, PolicyRuleKind};
    use arkret_wire::{PolicyEffect, PolicyKind};
    fn rank(effect: &PolicyEffect) -> u8 {
        match effect {
            PolicyEffect::Allow => 0,
            PolicyEffect::RequireReview => 1,
            PolicyEffect::Quarantine => 2,
            PolicyEffect::Deny => 3,
        }
    }
    policies.iter().all(|policy| {
        if !matches!(
            policy.policy_kind,
            PolicyKind::Access | PolicyKind::Moderation | PolicyKind::Retention
        ) || policy.realm_id.as_ref() != operation.target.realm_id.as_ref()
            || policy.validate().is_err()
            || policy.created_at > operation.at
        {
            return false;
        }
        if policy.not_before.is_some_and(|time| time > operation.at)
            || policy.expires_at.is_some_and(|time| time <= operation.at)
        {
            return true;
        }
        let mut matched: Option<(i64, u8)> = None;
        let mut unknown: Option<i64> = None;
        for rule in &policy.rules {
            if rule.actions.as_ref().is_some_and(|actions| {
                !actions
                    .iter()
                    .any(|action| operation.actions.contains(&action.as_str()))
            }) {
                continue;
            }
            // Resource alternatives are disjunctive. An unresolved selector
            // matters only if no alternative matches at this priority.
            let mut resource_known = true;
            if let Some(resources) = &rule.resources {
                let mut matched_resource = false;
                for resource in resources {
                    if resource.realm_id.as_ref().is_some_and(|realm| {
                        operation
                            .target
                            .realm_id
                            .as_ref()
                            .is_some_and(|target| realm != target)
                    }) {
                        continue;
                    }
                    let actual = match resource.kind {
                        PolicyResourceKind::Realm => {
                            operation.target.realm_id.as_ref().map(ToString::to_string)
                        }
                        PolicyResourceKind::Strand => {
                            operation.target.strand_id.as_ref().map(ToString::to_string)
                        }
                        PolicyResourceKind::Space => {
                            operation.facts.space_id.clone().or_else(|| {
                                operation.target.space_id.as_ref().map(ToString::to_string)
                            })
                        }
                        PolicyResourceKind::Object | PolicyResourceKind::Service => None,
                    };
                    if let Some(actual) = actual {
                        if resource
                            .resource_ref
                            .as_deref()
                            .is_none_or(|id| id == actual)
                        {
                            matched_resource = true;
                            break;
                        }
                    } else {
                        resource_known = false;
                    }
                }
                if !matched_resource && resource_known {
                    continue;
                }
                resource_known = matched_resource;
            }
            let evaluable = resource_known
                && matches!(rule.kind, PolicyRuleKind::Action | PolicyRuleKind::Resource)
                && rule.conditions.is_none()
                && rule.servers.is_none()
                && rule.schema_ref.is_none()
                && rule.profile_ref.is_none()
                && rule.parameters.is_none()
                && rule.review_requirement.is_none();
            if !evaluable {
                unknown = Some(unknown.map_or(rule.priority.unwrap_or_default(), |held| {
                    held.max(rule.priority.unwrap_or_default())
                }));
                continue;
            }
            matched = Some(match matched {
                Some((priority, effect)) if priority == rule.priority.unwrap_or_default() => {
                    (priority, effect.max(rank(&rule.effect)))
                }
                Some(held) if held.0 > rule.priority.unwrap_or_default() => held,
                _ => (rule.priority.unwrap_or_default(), rank(&rule.effect)),
            });
        }
        if unknown.is_some_and(|priority| matched.is_none_or(|held| priority >= held.0)) {
            return false;
        }
        matched.map_or_else(|| rank(&policy.default_effect), |(_, effect)| effect) == 0
    })
}

#[cfg(test)]
mod tests {
    use arkret_models_kernel::governance::grant_constraint::{
        CapabilitySubject, GrantConstraint, GrantConstraintEffect, GrantConstraintKind,
    };
    use arkret_wire::{AccountId, CommitStreamHead, StreamCommitId, StreamRef};

    use super::*;
    const REALM: &str = "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru";
    const STRAND: &str = "ak:strand:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv";
    fn actor(station: &str) -> ActorId {
        ActorId::account(AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            station.parse().unwrap(),
        ))
    }
    fn at() -> Timestamp {
        "2026-10-13T15:00:00.000Z".parse().unwrap()
    }
    fn times() -> SignalPolicyTimes {
        SignalPolicyTimes {
            sent_at: at(),
            now: at(),
        }
    }
    fn material() -> RealmSignalProductAuthority {
        let sender = actor("ak:did_core:web:station-a.example");
        let grant: CapabilityGrant = serde_json::from_value(serde_json::json!({
            "id": arkret_wire::GrantId::from_event_id(&arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7;32])),
            "schema":"ak.schema.capability.v1", "realm_id":REALM, "issuer_actor_id":sender, "subject":sender,
            "actions":[CapabilityActionId::MESSAGE_STREAM_SEND, CapabilityActionId::MESSAGE_CREATE],
            "resources":[{"kind":"strand", "realm_id":REALM, "strand_id":STRAND}],
            "issuer_authority_refs":[{"kind":"realm_root", "realm_id":REALM, "authority_event_id":arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[8;32]), "authority_generation":"0"}],
            "authority_root_ref":{"kind":"realm_root", "realm_id":REALM, "authority_event_id":arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[8;32]), "authority_generation":"0"},
            "authority_depth":1, "issued_at":"2026-10-01T00:00:00.000Z", "status":"active"
        })).unwrap();
        let head = CommitStreamHead {
            stream_ref: StreamRef::Realm {
                realm_id: REALM.parse().unwrap(),
            },
            commit_id: StreamCommitId::from_digest([9; 32]),
            stream_position: 9,
        };
        RealmSignalProductAuthority {
            current_matches_historical: None,
            current_realm_head: head,
            grants: vec![grant.clone()],
            current_grants: Some(vec![grant]),
            historical_product_policies: vec![],
            current_product_policies: Some(vec![]),
            owner_actions: vec![],
            profile_actions: vec![],
            agent: None,
        }
    }
    fn allowed(material: &RealmSignalProductAuthority) -> bool {
        message_stream_allowed(
            material,
            &actor("ak:did_core:web:station-a.example"),
            &ScopeRef::Realm {
                realm_id: REALM.parse().unwrap(),
            },
            &STRAND.parse().unwrap(),
            times(),
        )
    }
    fn policy(
        rules: serde_json::Value,
        default: &str,
    ) -> arkret_models_kernel::governance::operation_wire::Policy {
        serde_json::from_value(serde_json::json!({
            "id":"ak:policy:0198ff00-0000-7000-8000-000000000001", "schema":"ak.schema.policy.v1", "realm_id":REALM,
            "policy_kind":"access", "rules":rules, "default_effect":default,
            "created_by":actor("ak:did_core:web:station-a.example"), "created_at":"2026-10-01T00:00:00.000Z"
        })).unwrap()
    }

    #[test]
    fn retention_policy_uses_exact_product_read_rules_and_its_own_validity_window() {
        let actor = actor("ak:did_core:web:station-a.example");
        let target = WireResourceSelector::strand(REALM.parse().unwrap(), STRAND.parse().unwrap());
        let facts = OperationFacts::default();
        let operation = AuthorizationOperation {
            actor: &actor,
            actions: &[CapabilityActionId::STRAND_READ],
            target: &target,
            at: at(),
            facts: &facts,
        };
        let mut retention = policy(
            serde_json::json!([{"rule_id":"read","kind":"action","effect":"allow","actions":[CapabilityActionId::STRAND_READ]}]),
            "deny",
        );
        retention.policy_kind = arkret_wire::PolicyKind::Retention;
        assert!(product_policies_allow(&[retention.clone()], &operation));
        retention.rules[0].effect = arkret_wire::PolicyEffect::Deny;
        retention.default_effect = arkret_wire::PolicyEffect::Allow;
        assert!(!product_policies_allow(&[retention.clone()], &operation));
        retention.not_before = Some(at() + jiff::SignedDuration::from_secs(1));
        assert!(product_policies_allow(&[retention.clone()], &operation));
        retention.not_before = None;
        retention.expires_at = Some(at());
        assert!(product_policies_allow(&[retention.clone()], &operation));
        retention.expires_at = None;
        retention.rules[0].actions = Some(vec![CapabilityActionId::MESSAGE_CREATE.into()]);
        assert!(product_policies_allow(&[retention.clone()], &operation));
        retention.rules[0].actions = Some(vec![CapabilityActionId::STRAND_READ.into()]);
        retention.rules[0].conditions = Some(
            serde_json::from_value(serde_json::json!({"unavailable_retention_fact":true})).unwrap(),
        );
        assert!(!product_policies_allow(&[retention], &operation));
    }

    #[test]
    fn call_invitation_requires_the_exact_actor_scope_and_original_current_grant() {
        let sender = actor("ak:did_core:web:station-a.example");
        let scope = ScopeRef::Realm {
            realm_id: REALM.parse().unwrap(),
        };
        let mut evidence = material();
        evidence.grants[0].actions = vec![CapabilityActionId::CALL_SIGNAL_SEND.into()];
        evidence.grants[0].resources = vec![WireResourceSelector::realm(
            scope.require_realm_id().unwrap().clone(),
        )];
        evidence.current_grants = Some(evidence.grants.clone());
        let gate = |evidence: &RealmSignalProductAuthority| {
            call_invitation_allowed(evidence, &sender, &scope, times())
        };
        assert!(gate(&evidence));
        assert!(!call_invitation_allowed(
            &evidence,
            &actor("ak:did_core:web:station-b.example"),
            &scope,
            times()
        ));
        let mut denied = evidence.clone();
        denied.grants.clear();
        assert!(!gate(&denied));
        let mut denied = evidence.clone();
        denied.current_grants.as_mut().unwrap().clear();
        assert!(!gate(&denied));
        let mut denied = evidence.clone();
        denied.current_grants.as_mut().unwrap()[0].id = arkret_wire::GrantId::from_event_id(
            &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [22; 32]),
        );
        assert!(!gate(&denied));
        let mut denied = evidence.clone();
        denied.current_grants.as_mut().unwrap()[0].resources = vec![WireResourceSelector::realm(
            arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [23; 32],
            )),
        )];
        assert!(!gate(&denied));
        evidence.current_product_policies.as_mut().unwrap().push(policy(
            serde_json::json!([{"rule_id":"deny_call","kind":"action","effect":"deny","actions":[CapabilityActionId::CALL_SIGNAL_SEND]}]), "allow",
        ));
        assert!(!gate(&evidence));
    }

    #[test]
    fn typing_product_policy_priority_and_parent_restrictions_do_not_grant_authority() {
        let mut evidence = material();
        evidence.grants[0].actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
        evidence.current_grants = Some(evidence.grants.clone());
        let gate = |evidence: &RealmSignalProductAuthority| {
            typing_allowed(
                evidence,
                &actor("ak:did_core:web:station-a.example"),
                &ScopeRef::Realm {
                    realm_id: REALM.parse().unwrap(),
                },
                &STRAND.parse().unwrap(),
                times(),
            )
        };
        for effect in ["deny", "quarantine", "require_review"] {
            let deny = policy(
                serde_json::json!([{"rule_id":"restrict_typing","kind":"action","effect":effect,"actions":[CapabilityActionId::TYPING_BROADCAST]}]),
                "allow",
            );
            for historical in [true, false] {
                evidence.historical_product_policies.clear();
                evidence.current_product_policies.as_mut().unwrap().clear();
                if historical {
                    evidence.historical_product_policies.push(deny.clone());
                } else {
                    evidence
                        .current_product_policies
                        .as_mut()
                        .unwrap()
                        .push(deny.clone());
                }
                assert!(!gate(&evidence), "{effect} historical={historical}");
            }
        }
        evidence.historical_product_policies.clear();
        evidence.current_product_policies = Some(vec![policy(
            serde_json::json!([
                {"rule_id":"lower_deny","kind":"action","effect":"deny","priority":1,"actions":[CapabilityActionId::TYPING_BROADCAST]},
                {"rule_id":"higher_allow","kind":"action","effect":"allow","priority":2,"actions":[CapabilityActionId::TYPING_BROADCAST]}
            ]),
            "deny",
        )]);
        assert!(gate(&evidence));
        evidence.current_product_policies.as_mut().unwrap()[0].rules[0].priority = Some(2);
        assert!(!gate(&evidence));
        evidence.current_product_policies.as_mut().unwrap()[0]
            .rules
            .reverse();
        assert!(!gate(&evidence));
        evidence.current_product_policies.as_mut().unwrap()[0].rules[0].priority = Some(3);
        assert!(gate(&evidence));
        let allow = evidence.current_product_policies.as_mut().unwrap()[0].clone();
        evidence.historical_product_policies = vec![policy(
            serde_json::json!([{"rule_id":"parent_deny","kind":"resource","effect":"deny","resources":[{"kind":"realm","realm_id":REALM}]}]),
            "allow",
        )];
        assert!(!gate(&evidence));
        evidence.historical_product_policies.clear();
        evidence.current_product_policies = Some(vec![allow]);
        evidence.grants.clear();
        evidence.current_grants.as_mut().unwrap().clear();
        assert!(!gate(&evidence));
    }

    #[test]
    fn typing_product_policy_target_time_and_unknown_predicates_fail_closed() {
        let mut evidence = material();
        evidence.profile_actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
        let gate = |evidence: &RealmSignalProductAuthority| {
            typing_allowed(
                evidence,
                &actor("ak:did_core:web:station-a.example"),
                &ScopeRef::Realm {
                    realm_id: REALM.parse().unwrap(),
                },
                &STRAND.parse().unwrap(),
                times(),
            )
        };
        let mut unknown = policy(
            serde_json::json!([{"rule_id":"unknown","kind":"action","effect":"deny","actions":[CapabilityActionId::TYPING_BROADCAST],"conditions":{"private_quota":true}}]),
            "allow",
        );
        evidence.current_product_policies = Some(vec![unknown.clone()]);
        assert!(!gate(&evidence));
        unknown.rules[0].actions = Some(vec![CapabilityActionId::MESSAGE_CREATE.into()]);
        evidence.current_product_policies = Some(vec![unknown]);
        assert!(gate(&evidence));
        let targeted = policy(
            serde_json::json!([{"rule_id":"other_target","kind":"resource","effect":"deny","resources":[{"kind":"strand","realm_id":REALM,"resource_ref":"ak:strand:Aa-h0nYxlvhQk1U9H0yQTY4hZEVTz0be75pj6U70n7qy"}]}]),
            "allow",
        );
        evidence.current_product_policies = Some(vec![targeted]);
        assert!(gate(&evidence));
        evidence.current_product_policies.as_mut().unwrap()[0].rules[0]
            .resources
            .as_mut()
            .unwrap()[0]
            .resource_ref = Some(STRAND.into());
        assert!(!gate(&evidence));
        evidence.current_product_policies.as_mut().unwrap()[0].expires_at = Some(at());
        assert!(gate(&evidence));
        evidence.current_product_policies.as_mut().unwrap()[0].expires_at = None;
        evidence.current_product_policies.as_mut().unwrap()[0].not_before =
            Some(at() + jiff::SignedDuration::from_secs(1));
        assert!(gate(&evidence));
    }

    #[test]
    fn typing_broadcast_cannot_override_target_read_visibility_policy() {
        let mut evidence = material();
        evidence.profile_actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
        evidence.current_product_policies = Some(vec![policy(
            serde_json::json!([{"rule_id":"hide_target","kind":"action","effect":"deny","actions":[CapabilityActionId::STRAND_READ]}]),
            "allow",
        )]);
        let sender = actor("ak:did_core:web:station-a.example");
        let scope = ScopeRef::Realm {
            realm_id: REALM.parse().unwrap(),
        };
        let strand = STRAND.parse().unwrap();
        assert!(typing_allowed(&evidence, &sender, &scope, &strand, times()));
        assert!(!typing_visible(
            &evidence,
            &sender,
            &scope,
            &strand,
            times()
        ));
        evidence.current_product_policies.as_mut().unwrap().clear();
        assert!(typing_visible(&evidence, &sender, &scope, &strand, times()));
    }

    #[test]
    fn typing_requires_its_own_live_source_and_profile_never_bypasses_refusal() {
        let mut evidence = material();
        let gate = |evidence: &RealmSignalProductAuthority| {
            typing_allowed(
                evidence,
                &actor("ak:did_core:web:station-a.example"),
                &ScopeRef::Realm {
                    realm_id: REALM.parse().unwrap(),
                },
                &STRAND.parse().unwrap(),
                times(),
            )
        };
        assert!(!gate(&evidence));
        evidence.grants[0].actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
        evidence.current_grants = Some(evidence.grants.clone());
        assert!(gate(&evidence));
        evidence.current_grants.as_mut().unwrap().clear();
        assert!(!gate(&evidence));
        evidence.current_grants = Some(evidence.grants.clone());
        evidence.current_grants.as_mut().unwrap()[0].id = arkret_wire::GrantId::from_event_id(
            &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [12; 32]),
        );
        assert!(!gate(&evidence));
        evidence.grants.clear();
        evidence.current_grants.as_mut().unwrap().clear();
        evidence.owner_actions = vec![CapabilityActionId::MESSAGE_CREATE.into()];
        assert!(!gate(&evidence));
        evidence.profile_actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
        assert!(gate(&evidence));
        let mut negative = material().grants.remove(0);
        negative.actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
        for effect in [
            GrantConstraintEffect::Deny,
            GrantConstraintEffect::Quarantine,
            GrantConstraintEffect::RequireReview,
        ] {
            negative.constraints = vec![GrantConstraint::new(
                GrantConstraintKind::ScopeLimitation,
                effect,
            )]
            .into();
            negative.constraints.make_present()[0].allowed_session_ids =
                vec!["unknown-private-session".into()];
            evidence.grants = vec![negative.clone()];
            assert!(!gate(&evidence));
            evidence.grants.clear();
            evidence.current_grants = Some(vec![negative.clone()]);
            assert!(!gate(&evidence));
            evidence.current_grants.as_mut().unwrap().clear();
        }
    }

    #[test]
    fn typing_agent_controller_management_and_key_are_independent_ceilings() {
        use arkret_models_collaboration::SignalAgentProductAuthority;
        let mut evidence = material();
        evidence.grants[0].actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
        evidence.current_grants = Some(evidence.grants.clone());
        let controller = AccountId::new(
            "ak:did_core:web:controller.example".parse().unwrap(),
            "ak:did_core:web:station-a.example".parse().unwrap(),
        );
        let mut grant = evidence.grants[0].clone();
        grant.subject = CapabilitySubject::Actor(ActorId::account(controller.clone()));
        evidence.agent = Some(SignalAgentProductAuthority { controller_account_id:controller, controller_grants:vec![grant.clone()], current_controller_grants:Some(vec![grant]), historical_controller_owner_actions:vec![], current_controller_owner_actions:Some(vec![]), historical_management_policies:vec![], current_management_policies:Some(vec![]), key_scope:serde_json::from_value(serde_json::json!({"actions":[CapabilityActionId::TYPING_BROADCAST],"resources":[{"kind":"realm","realm_id":REALM}]})).unwrap() });
        let gate = |evidence: &RealmSignalProductAuthority| {
            typing_allowed(
                evidence,
                &actor("ak:did_core:web:station-a.example"),
                &ScopeRef::Realm {
                    realm_id: REALM.parse().unwrap(),
                },
                &STRAND.parse().unwrap(),
                times(),
            )
        };
        assert!(gate(&evidence));
        evidence
            .agent
            .as_mut()
            .unwrap()
            .current_controller_grants
            .as_mut()
            .unwrap()[0]
            .id = arkret_wire::GrantId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [13; 32],
        ));
        assert!(
            gate(&evidence),
            "an equivalent live controller source need not preserve its old parent ID"
        );
        let valid = evidence.clone();
        evidence
            .agent
            .as_mut()
            .unwrap()
            .current_controller_grants
            .as_mut()
            .unwrap()
            .clear();
        assert!(!gate(&evidence));
        evidence = valid.clone();
        evidence.agent.as_mut().unwrap().key_scope.actions =
            vec![CapabilityActionId::MESSAGE_CREATE.into()];
        assert!(!gate(&evidence));
        let deny: arkret_models_kernel::governance::operation_wire::Policy = serde_json::from_value(serde_json::json!({
            "id":"ak:policy:0198ff00-0000-7000-8000-000000000001", "schema":"ak.schema.policy.v1", "realm_id":REALM,
            "policy_kind":"agent", "rules":[{"rule_id":"deny_execute","kind":"agent","effect":"deny","priority":0,"agent_target":{"kind":"all"},"agent_operations":["execute"]}], "default_effect":"allow", "created_by":actor("ak:did_core:web:station-a.example"), "created_at":"2026-10-01T00:00:00.000Z"
        })).unwrap();
        evidence = valid;
        evidence
            .agent
            .as_mut()
            .unwrap()
            .historical_management_policies = vec![deny];
        assert!(!gate(&evidence));
        let agent = evidence.agent.as_mut().unwrap();
        agent.current_management_policies =
            Some(std::mem::take(&mut agent.historical_management_policies));
        assert!(!gate(&evidence));
    }

    #[test]
    fn both_actions_exact_actor_and_target_are_required() {
        let mut evidence = material();
        assert!(allowed(&evidence));
        evidence.grants[0].actions.pop();
        assert!(!allowed(&evidence));
        let evidence = material();
        assert!(!message_stream_allowed(
            &evidence,
            &actor("ak:did_core:web:station-b.example"),
            &ScopeRef::Realm {
                realm_id: REALM.parse().unwrap()
            },
            &STRAND.parse().unwrap(),
            times()
        ));
        assert!(!message_stream_allowed(
            &evidence,
            &actor("ak:did_core:web:station-a.example"),
            &ScopeRef::Realm {
                realm_id: REALM.parse().unwrap()
            },
            &"ak:strand:Aa-h0nYxlvhQk1U9H0yQTY4hZEVTz0be75pj6U70n7qy"
                .parse()
                .unwrap(),
            times()
        ));
    }
    #[test]
    fn revoked_source_cannot_be_replaced_by_a_new_grant() {
        let mut evidence = material();
        evidence.current_grants.as_mut().unwrap().clear();
        assert!(!allowed(&evidence));
        evidence.current_grants = material().current_grants;
        evidence.current_grants.as_mut().unwrap()[0].id = arkret_wire::GrantId::from_event_id(
            &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [11; 32]),
        );
        assert!(!allowed(&evidence));
    }
    #[test]
    fn historical_and_current_refusals_precede_owner() {
        for historical in [true, false] {
            for effect in [
                GrantConstraintEffect::Deny,
                GrantConstraintEffect::Quarantine,
                GrantConstraintEffect::RequireReview,
            ] {
                let mut evidence = material();
                evidence.owner_actions = vec![
                    CapabilityActionId::MESSAGE_CREATE.into(),
                    CapabilityActionId::MESSAGE_STREAM_SEND.into(),
                ];
                let grant = if historical {
                    &mut evidence.grants[0]
                } else {
                    &mut evidence.current_grants.as_mut().unwrap()[0]
                };
                let mut unknown =
                    GrantConstraint::new(GrantConstraintKind::ScopeLimitation, effect);
                unknown.allowed_session_ids = vec!["private-unavailable-session".into()];
                grant.constraints.make_present().push(unknown);
                assert!(!allowed(&evidence));
            }
        }
    }
    #[test]
    fn direct_profile_and_agent_key_controller_bounds_remain_independent() {
        use arkret_models_collaboration::SignalAgentProductAuthority;
        let mut evidence = material();
        let controller = AccountId::new(
            "ak:did_core:web:controller.example".parse().unwrap(),
            "ak:did_core:web:station-a.example".parse().unwrap(),
        );
        let mut controller_grant = evidence.grants[0].clone();
        controller_grant.subject = CapabilitySubject::Actor(ActorId::account(controller.clone()));
        evidence.agent = Some(SignalAgentProductAuthority { controller_account_id:controller, controller_grants:vec![controller_grant.clone()], current_controller_grants:Some(vec![controller_grant]), historical_controller_owner_actions:vec![], current_controller_owner_actions:Some(vec![]), historical_management_policies:vec![], current_management_policies:Some(vec![]), key_scope:serde_json::from_value(serde_json::json!({"actions":[CapabilityActionId::MESSAGE_STREAM_SEND, CapabilityActionId::MESSAGE_CREATE],"resources":[{"kind":"realm","realm_id":REALM}]})).unwrap() });
        assert!(allowed(&evidence));
        let valid = evidence.clone();
        evidence
            .agent
            .as_mut()
            .unwrap()
            .historical_controller_owner_actions = vec![CapabilityActionId::MESSAGE_CREATE.into()];
        evidence.agent.as_mut().unwrap().controller_grants[0].actions =
            vec![CapabilityActionId::MESSAGE_STREAM_SEND.into()];
        assert!(
            allowed(&evidence),
            "historical owner and a current grant are independent legal controller paths"
        );
        evidence
            .agent
            .as_mut()
            .unwrap()
            .historical_controller_owner_actions
            .clear();
        assert!(!allowed(&evidence));
        evidence = valid;
        let deny: arkret_models_kernel::governance::operation_wire::Policy = serde_json::from_value(serde_json::json!({
            "id":"ak:policy:0198ff00-0000-7000-8000-000000000001", "schema":"ak.schema.policy.v1", "realm_id":REALM,
            "policy_kind":"agent", "rules":[{"rule_id":"deny_execute","kind":"agent","effect":"deny","priority":0,"agent_target":{"kind":"all"},"agent_operations":["execute"]}], "default_effect":"allow", "created_by":actor("ak:did_core:web:station-a.example"), "created_at":"2026-10-01T00:00:00.000Z"
        })).unwrap();
        for historical in [true, false] {
            let policies = if historical {
                &mut evidence
                    .agent
                    .as_mut()
                    .unwrap()
                    .historical_management_policies
            } else {
                evidence
                    .agent
                    .as_mut()
                    .unwrap()
                    .current_management_policies
                    .as_mut()
                    .unwrap()
            };
            policies.push(deny.clone());
            assert!(!allowed(&evidence));
            evidence
                .agent
                .as_mut()
                .unwrap()
                .historical_management_policies
                .clear();
            evidence
                .agent
                .as_mut()
                .unwrap()
                .current_management_policies
                .as_mut()
                .unwrap()
                .clear();
        }
        evidence
            .agent
            .as_mut()
            .unwrap()
            .current_controller_grants
            .as_mut()
            .unwrap()
            .clear();
        assert!(!allowed(&evidence));
        evidence.profile_actions = vec![CapabilityActionId::MESSAGE_CREATE.into()];
        assert!(!allowed(&evidence));
        evidence.agent.as_mut().unwrap().current_controller_grants =
            Some(evidence.agent.as_ref().unwrap().controller_grants.clone());
        assert!(allowed(&evidence));
        evidence.agent.as_mut().unwrap().key_scope.actions.pop();
        assert!(!allowed(&evidence));
        evidence.agent = None;
        evidence.profile_actions.clear();
        evidence.grants.clear();
        evidence.current_grants.as_mut().unwrap().clear();
        evidence.owner_actions = vec![CapabilityActionId::MESSAGE_CREATE.into()];
        assert!(!allowed(&evidence));
    }
}
