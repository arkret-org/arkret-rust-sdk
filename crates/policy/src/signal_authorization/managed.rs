use arkret_models_kernel::governance::grant_constraint::{
    CapabilitySubject, IssuerAuthorityRef, ManagedActorRole,
};
use arkret_models_kernel::governance::operation_wire::{
    AppletPolicyOperation, PolicyResourceKind, PolicyResourceSelector,
};

use super::*;
use crate::applet_management::{AppletManagementContext, evaluate_applet_management};

pub(super) fn allowed(
    authority: &RealmSignalProductAuthority,
    sender: &ActorId,
    scope: &ScopeRef,
    target: &WireResourceSelector,
    facts: &OperationFacts,
    times: SignalPolicyTimes,
    action: CapabilityActionId,
) -> bool {
    let (Some(realm), Some(actor), Some(applet), Some(current), Some(policies)) = (
        scope.as_realm_scope(),
        sender.as_realm_actor_id(),
        authority.applet.as_ref(),
        authority.current_grants(),
        authority.current_product_policies(),
    ) else {
        return false;
    };
    if &actor.realm_id != realm
        || authority.agent.is_some()
        || !authority.owner_actions.is_empty()
        || !authority.profile_actions.is_empty()
        || authority.current_realm_head.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: realm.clone(),
            })
    {
        return false;
    }
    let Some(management) = applet.current_management_policies.as_deref().or_else(|| {
        (authority.current_matches_historical == Some(true))
            .then_some(applet.historical_management_policies.as_slice())
    }) else {
        return false;
    };
    let service = ActorId::service(applet.service_id.clone());
    let mut resources = vec![PolicyResourceSelector {
        kind: PolicyResourceKind::Realm,
        realm_id: Some(realm.clone()),
        resource_ref: Some(realm.to_string()),
    }];
    if let Some(strand) = &target.strand_id {
        resources.push(PolicyResourceSelector {
            kind: PolicyResourceKind::Strand,
            realm_id: Some(realm.clone()),
            resource_ref: Some(strand.to_string()),
        });
    }
    let actions = [action.as_str()];
    for (at, grants, product, management) in [
        (
            times.sent_at,
            authority.grants.as_slice(),
            authority.historical_product_policies.as_slice(),
            applet.historical_management_policies.as_slice(),
        ),
        (times.now, current, policies, management),
    ] {
        let bound = |actor: &ActorId| OperationFacts {
            applet_id: Some(applet.applet_id.to_string()),
            registration_epoch: Some(applet.registration_epoch.to_string()),
            executed_by: Some(actor.clone()),
            sessionless_operation: Some((actor.clone(), action, target.clone())),
            ..facts.clone()
        };
        let child_facts = bound(sender);
        let operation = AuthorizationOperation {
            actor: sender,
            actions: &actions,
            target,
            at,
            facts: &child_facts,
        };
        let parent_facts = bound(&service);
        let parent_op = AuthorizationOperation {
            actor: &service,
            facts: &parent_facts,
            ..operation
        };
        let subject = |g: &CapabilityGrant, actor: &ActorId| matches!(&g.subject,CapabilitySubject::Actor(id) if id==actor);
        let parents = evaluate_grants(&parent_op, grants.iter().filter(|g| subject(g, &service)))
            .unreserved();
        let children =
            evaluate_grants(&operation, grants.iter().filter(|g| subject(g, sender))).unreserved();
        if !children.iter().any(|child| {
            child.issuer_id == service
                && child.issuer_authority_refs.iter().any(|source| {
                    let IssuerAuthorityRef::Grant { grant_id } = source else {
                        return false;
                    };
                    parents.iter().any(|parent| {
                        &parent.id == grant_id
                            && crate::grant_authority::managed_service_source(
                                parent,
                                &service,
                                &applet.applet_id,
                                &applet.registration_epoch,
                                ManagedActorRole::Bot,
                                action.as_str(),
                            )
                    })
                })
        }) || !product_policies_allow(product, &operation)
        {
            return false;
        }
        let decision = evaluate_applet_management(
            Some(management),
            &AppletManagementContext {
                realm_id: realm,
                requester_actor_id: &service,
                applet_id: &applet.applet_id,
                service_id: &applet.service_id,
                effective_scope: scope,
                managed_actor_id: Some(sender),
                operation: AppletPolicyOperation::Execute,
                content_action: Some(action),
                device_control: None,
                resources: Some(&resources),
                at,
            },
        );
        if !matches!(decision, Ok(arkret_wire::PolicyEffect::Allow)) {
            return false;
        }
    }
    true
}
