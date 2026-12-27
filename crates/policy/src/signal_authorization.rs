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

mod managed;

/// Test only the visible class at the Station. The client must check the
/// concrete decrypted action and resource again before rendering.
pub fn managed_signal_class_action_allowed(
    authority: &RealmSignalProductAuthority,
    sender: &ActorId,
    scope: &ScopeRef,
    times: SignalPolicyTimes,
    action: CapabilityActionId,
) -> bool {
    let Some(realm) = scope.as_realm_scope() else {
        return false;
    };
    managed::allowed(
        authority,
        sender,
        scope,
        &WireResourceSelector::realm(realm.clone()),
        &OperationFacts::default(),
        times,
        action,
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
    if sender.as_realm_actor_id().is_some() || authority.applet.is_some() {
        return required_actions.iter().all(|id| {
            CapabilityActionId::from_wire(id).is_some_and(|action| {
                managed::allowed(authority, sender, scope, target, facts, times, action)
            })
        });
    }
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
mod tests;
