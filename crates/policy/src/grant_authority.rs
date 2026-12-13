//! Typed authority contributions for capability issuance and current use.
//!
//! References retain their original grants and subjects. An unrelated action
//! does not close the exercised action, and no copied grant becomes a quota
//! or approval source.

use std::collections::{BTreeMap, BTreeSet};

use arkret_models_collaboration::events_payloads::CapabilityGrantCreateBody;
use arkret_models_collaboration::governance::grant_constraint::{
    AuthorityRootRef, CapabilityGrant, CapabilityGrantStatus, CapabilitySubject, GrantConstraint,
    GrantConstraintEffect, GrantConstraintKind, GrantConstraintSubkind, IssuerAuthorityRef,
    ManagedActorRole,
};
use arkret_wire::{ActorId, CapabilityActionId, EvaluationClass, GrantId, WireResourceSelector};
use chrono::{DateTime, Utc};

use crate::grant_evaluation::resource_selector_covers;

mod admission;
pub use admission::{
    DerivedGrantAuthority, GrantAdmissionContext, GrantAdmissionSource, GrantPairLifetimeLimit,
    GrantWindow, validate_grant_admission, window_union_covers,
};

fn reject_terminal_source(parent: &CapabilityGrant) -> Result<(), AuthorityError> {
    if parent
        .actions
        .iter()
        .any(|action| action == CapabilityActionId::REALM_GHOST_RESOLVE)
        || parent.constraints.iter().any(|c| {
            c.constraint_kind == GrantConstraintKind::AuthorityControl
                && c.constraint_subkind.is_none()
                && c.max_authority_depth == Some(0)
        })
    {
        return Err(AuthorityError::Regrant);
    }
    Ok(())
}

/// Whether this source contributes authority to an actual action and selector.
pub fn contributes(
    parent: &CapabilityGrant,
    action: &str,
    resource: &WireResourceSelector,
) -> bool {
    parent
        .actions
        .iter()
        .any(|a| crate::action_grants_authority_for(a, action).unwrap_or(false))
        && parent
            .resources
            .iter()
            .any(|r| resource_selector_covers(r, resource))
}

fn window(grant: &CapabilityGrant, action: &str) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    constraint_window(&grant.constraints, action)
}
fn constraint_window(
    constraints: &[GrantConstraint],
    action: &str,
) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    let temporal = || {
        constraints.iter().filter(|c| {
            c.constraint_kind == GrantConstraintKind::Temporal
                && c.effect == GrantConstraintEffect::Allow
                && (c.applies_to_actions.is_empty()
                    || c.applies_to_actions.iter().any(|a| a.as_str() == action))
        })
    };
    (
        temporal().filter_map(|c| c.not_before).max(),
        temporal().filter_map(|c| c.expires_at).min(),
    )
}
/// Earliest valid signing time of a grant-context vote for its signed action.
pub fn approval_not_before(grant: &CapabilityGrant, action: CapabilityActionId) -> DateTime<Utc> {
    let (start, _) = window(grant, action.as_str());
    start.map_or(grant.issued_at, |start| start.max(grant.issued_at))
}

fn active(grant: &CapabilityGrant, at: DateTime<Utc>, action: &str) -> bool {
    let (from, until) = window(grant, action);
    grant.status == CapabilityGrantStatus::Active
        && from.is_none_or(|v| v <= at)
        && until.is_none_or(|v| at < v)
}

fn candidate_active(grant: &CapabilityGrant, at: DateTime<Utc>) -> bool {
    let from = grant
        .constraints
        .iter()
        .filter(|constraint| {
            constraint.constraint_kind == GrantConstraintKind::Temporal
                && constraint.effect == GrantConstraintEffect::Allow
                && constraint.applies_to_actions.is_empty()
                && constraint.recurrence.is_none()
        })
        .filter_map(|constraint| constraint.not_before)
        .max();
    grant.status == CapabilityGrantStatus::Active
        && from.is_none_or(|from| from <= at)
        && crate::grant_evaluation::capability_grant_expires_at(grant)
            .is_none_or(|until| at < until)
}

/// Qualify a current action's numeric temporal bounds, not its permission.
///
/// The independent global lifecycle stays strict. Local action/recurrence
/// bounds retain the registered inclusive temporal tolerance; their complete
/// predicates, required facts and every other constraint still belong to the
/// business evaluator. Admission window geometry is unchanged.
pub fn current_action_window_is_open(
    grant: &CapabilityGrant,
    action: &str,
    at: DateTime<Utc>,
) -> bool {
    if !candidate_active(grant, at) {
        return false;
    }
    let descriptor = arkret_identifiers::protocol_time_tolerance_scenario_descriptor(
        arkret_identifiers::ProtocolTimeToleranceScenario::TemporalConstraint,
    );
    let skew = chrono::TimeDelta::milliseconds(descriptor.tolerance_ms());
    let (Some(earliest), Some(latest)) = (at.checked_sub_signed(skew), at.checked_add_signed(skew))
    else {
        return false;
    };
    grant
        .constraints
        .iter()
        .filter(|constraint| {
            constraint.constraint_kind == GrantConstraintKind::Temporal
                && constraint.effect == GrantConstraintEffect::Allow
                && (!constraint.applies_to_actions.is_empty() || constraint.recurrence.is_some())
                && (constraint.applies_to_actions.is_empty()
                    || constraint
                        .applies_to_actions
                        .iter()
                        .any(|named| named == action))
        })
        .all(|constraint| {
            constraint.not_before.is_none_or(|from| from <= latest)
                && constraint.expires_at.is_none_or(|until| earliest <= until)
        })
}

#[derive(Clone, Copy)]
enum SourceWindow {
    /// Only the terminal candidate's own local allows remain unevaluated.
    TerminalCandidate,
    /// Positive authority for an actual action at the current cut.
    Action,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthorityError {
    #[error("grant_exceeds_issuer_authority")]
    Coverage,
    #[error("authority_regrant_denied")]
    Regrant,
    #[error("authority_expiry_widening")]
    Window,
    #[error("authority_depth_exceeded")]
    Depth,
    #[error("grant_exceeds_issuer_authority: authority DID path mismatch")]
    PathMismatch,
    #[error("grant authority DID path cannot be proved")]
    UnprovedPath,
    #[error("authority_scope_mismatch")]
    ScopeMismatch,
    #[error("authority_scope_custom_unsupported")]
    UnsupportedScope,
    #[error("grant_revoked_upstream")]
    Closed,
    #[error("revision_unavailable")]
    Unproved,
    #[error("managed child drops or widens parent constraints")]
    Constraints,
}

/// Validate every real Service source of a terminal Bot/Ghost grant. Coverage
/// is a union of action/resource contributions; temporal hygiene is computed
/// separately for each action, as required by capabilities section 10.1.
/// Status and current roots are checked by the accepting caller at its cut.
pub fn validate_managed_service_sources(
    child: &CapabilityGrantCreateBody,
    parents: &[&CapabilityGrant],
    role: ManagedActorRole,
) -> Result<(), AuthorityError> {
    let CapabilitySubject::Actor(subject) = &child.subject else {
        return Err(AuthorityError::Coverage);
    };
    let Some(identity) = subject.as_realm_actor_id() else {
        return Err(AuthorityError::Coverage);
    };
    if subject.validate().is_err() || child.realm_id.as_ref() != Some(&identity.realm_id) {
        return Err(AuthorityError::Coverage);
    }
    if !matches!(child.issuer_id, ActorId::Service { .. })
        || parents.is_empty()
        || parents.len() != child.issuer_authority_refs.len()
    {
        return Err(AuthorityError::Coverage);
    }
    let mut ids = BTreeSet::new();
    let child_binding = binding(&child.constraints).ok_or(AuthorityError::Constraints)?;
    for parent in parents {
        reject_terminal_source(parent)?;
        if !ids.insert(&parent.id)
            || !child.issuer_authority_refs.iter().any(
                |r| matches!(r, IssuerAuthorityRef::Grant { grant_id } if grant_id == &parent.id),
            )
            || !matches!(&parent.subject, CapabilitySubject::Actor(actor) if actor == &child.issuer_id)
            || parent.realm_id != child.realm_id
            || !child
                .actions
                .iter()
                .any(|a| child.resources.iter().any(|r| contributes(parent, a, r)))
        {
            return Err(AuthorityError::Coverage);
        }
        admission::check_delegation_scope(parent, child, Some(subject))?;
        let source = binding(&parent.constraints).ok_or(AuthorityError::Constraints)?;
        if source.executed_by.as_ref() != Some(&child.issuer_id)
            || !retained(source, child_binding, subject)
        {
            return Err(AuthorityError::Constraints);
        }
        let controls: Vec<_> = parent
            .constraints
            .iter()
            .filter(|c| {
                c.constraint_kind == GrantConstraintKind::AuthorityControl
                    && c.constraint_subkind.is_none()
            })
            .collect();
        if controls.is_empty()
            || controls.iter().any(|c| {
                !c.allowed_managed_actor_roles.contains(&role)
                    || c.effect != GrantConstraintEffect::Allow
            })
        {
            return Err(AuthorityError::Regrant);
        }
        let terminal: Vec<_> = child
            .constraints
            .iter()
            .filter(|c| {
                c.constraint_kind == GrantConstraintKind::AuthorityControl
                    && c.constraint_subkind.is_none()
            })
            .collect();
        if terminal.is_empty()
            || terminal.iter().any(|c| {
                c.max_authority_depth != Some(0) || c.authority_regrant_allowed != Some(false)
            })
        {
            return Err(AuthorityError::Regrant);
        }
        for constraint in &parent.constraints {
            if !child
                .constraints
                .iter()
                .any(|candidate| retained(constraint, candidate, subject))
            {
                return Err(AuthorityError::Constraints);
            }
        }
    }
    for action in &child.actions {
        let child_window = GrantWindow::from(constraint_window(&child.constraints, action));
        for resource in &child.resources {
            let covering: Vec<_> = parents
                .iter()
                .filter(|parent| contributes(parent, action, resource))
                .map(|parent| GrantWindow::from(window(parent, action)))
                .collect();
            if covering.is_empty() {
                return Err(AuthorityError::Coverage);
            }
            if !window_union_covers(child_window, &covering) {
                return Err(AuthorityError::Window);
            }
        }
    }
    Ok(())
}
fn binding(constraints: &[GrantConstraint]) -> Option<&GrantConstraint> {
    let mut found = constraints
        .iter()
        .filter(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority));
    let binding = found.next()?;
    (found.next().is_none()
        && binding.constraint_kind == GrantConstraintKind::AuthorityControl
        && binding.effect == GrantConstraintEffect::Allow
        && binding.evaluation_class == Some(EvaluationClass::GrantLocal)
        && binding.applet_id.is_some()
        && binding.registration_epoch.is_some())
    .then_some(binding)
}
fn retained(parent: &GrantConstraint, child: &GrantConstraint, subject: &ActorId) -> bool {
    let mut expected = parent.clone();
    match (parent.constraint_kind, parent.constraint_subkind) {
        (GrantConstraintKind::AuthorityControl, Some(GrantConstraintSubkind::AppletAuthority)) => {
            if child.ghost_lookup_namespaces.is_some() {
                return false;
            }
            // The Service's disclosure permission is never delegated.
            expected.ghost_lookup_namespaces = None;
            if parent.allowed_channel_bindings.is_some() || child.allowed_channel_bindings.is_some()
            {
                if !parent.permits_gateway_child(child) {
                    return false;
                }
                expected
                    .allowed_channel_bindings
                    .clone_from(&child.allowed_channel_bindings);
            }
            expected.executed_by = Some(subject.clone())
        }
        (GrantConstraintKind::AuthorityControl, None) => {
            if !child
                .allowed_managed_actor_roles
                .iter()
                .all(|r| parent.allowed_managed_actor_roles.contains(r))
            {
                return false;
            }
            expected.max_authority_depth = Some(0);
            expected.authority_regrant_allowed = Some(false);
            expected.allowed_managed_actor_roles = child.allowed_managed_actor_roles.clone();
        }
        (GrantConstraintKind::Temporal, _) if parent.effect == GrantConstraintEffect::Allow => {
            // Window bounds are combined per action above, not per reference.
            expected.not_before = child.not_before;
            expected.expires_at = child.expires_at;
        }
        (GrantConstraintKind::Quota, Some(GrantConstraintSubkind::Rate))
            if parent.effect == GrantConstraintEffect::Allow =>
        {
            if parent
                .max_operation_count
                .is_some_and(|p| child.max_operation_count.is_none_or(|c| c > p))
                || parent
                    .burst_operation_count
                    .is_some_and(|p| child.burst_operation_count.is_none_or(|c| c > p))
            {
                return false;
            }
            expected.max_operation_count = child.max_operation_count;
            expected.burst_operation_count = child.burst_operation_count;
        }
        _ => {}
    }
    &expected == child
}

/// Return each original contributing ancestor once for one exercised action.
/// All references contributing to that action/target must remain active. A
/// source of another action remains audit provenance, not a current gate for
/// this action. Missing rows fail closed because their contribution is unknown.
/// The caller provides its verified, same-cut root-anchor predicate.
pub fn current_sources<'g>(
    grant: &'g CapabilityGrant,
    action: &str,
    target: &WireResourceSelector,
    grants: &'g BTreeMap<GrantId, CapabilityGrant>,
    at: DateTime<Utc>,
    root_current: impl Fn(&IssuerAuthorityRef) -> bool,
) -> Result<Vec<&'g CapabilityGrant>, AuthorityError> {
    sources_with_window(
        grant,
        action,
        target,
        grants,
        at,
        root_current,
        SourceWindow::Action,
        None,
    )
}

/// Current candidates for the complete global refusal set of one operation.
///
/// This terminal grant's local allow failure only removes its positive path.
/// It cannot delete its still-current deny/quarantine/review. Every actual
/// contributing ancestor retains the original full action-window gate: an
/// expired source cannot continue to impose a delegated child's refusals.
/// All root, source-subject, resource, depth and revocation checks remain
/// mandatory. This function grants no positive
/// permission: after merging all candidate refusals, an allowed path must
/// still pass `current_sources` and its complete source constraints.
pub fn current_candidate_sources<'g>(
    grant: &'g CapabilityGrant,
    action: &str,
    target: &WireResourceSelector,
    grants: &'g BTreeMap<GrantId, CapabilityGrant>,
    at: DateTime<Utc>,
    root_current: impl Fn(&IssuerAuthorityRef) -> bool,
) -> Result<Vec<&'g CapabilityGrant>, AuthorityError> {
    sources_with_window(
        grant,
        action,
        target,
        grants,
        at,
        root_current,
        SourceWindow::TerminalCandidate,
        None,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "Source selection binds the full operation and its evaluation window and issuer."
)]
fn sources_with_window<'g, 'a>(
    grant: &'g CapabilityGrant,
    action: &'a str,
    target: &WireResourceSelector,
    grants: &'g BTreeMap<GrantId, CapabilityGrant>,
    at: DateTime<Utc>,
    root_current: impl Fn(&IssuerAuthorityRef) -> bool,
    window: SourceWindow,
    prospective_issuer: Option<&ActorId>,
) -> Result<Vec<&'g CapabilityGrant>, AuthorityError> {
    if !contributes(grant, action, target) {
        return Err(AuthorityError::Coverage);
    }
    let walk_sources = |output: &mut BTreeMap<(GrantId, &'a str), &'g CapabilityGrant>,
                        verify_paths| {
        walk(
            grant,
            action,
            target,
            grants,
            at,
            &root_current,
            window,
            output,
            &mut Vec::new(),
            prospective_issuer,
            verify_paths,
        )
    };
    let mut output = BTreeMap::new();
    walk_sources(&mut output, false)?;
    // Unconstrained diamonds need only the distinct records. Enumerate branches
    // only when an applicable original edge actually carries a path obligation.
    if matches!(window, SourceWindow::Action)
        && output.iter().any(|((_, source_action), parent)| {
            (parent.id != grant.id || prospective_issuer.is_some())
                && parent
                    .constraints
                    .iter()
                    .any(|rule| path_applies(rule, source_action))
        })
    {
        walk_sources(&mut output, true)?;
    }
    let mut sources = output
        .into_values()
        .filter(|source| source.id != grant.id)
        .collect::<Vec<_>>();
    sources.dedup_by(|left, right| left.id == right.id);
    Ok(sources)
}
#[expect(
    clippy::too_many_arguments,
    reason = "Each bounded traversal input and original source remains explicit."
)]
fn walk<'g, 'a>(
    grant: &'g CapabilityGrant,
    action: &'a str,
    target: &WireResourceSelector,
    grants: &'g BTreeMap<GrantId, CapabilityGrant>,
    at: DateTime<Utc>,
    root_current: &impl Fn(&IssuerAuthorityRef) -> bool,
    window: SourceWindow,
    output: &mut BTreeMap<(GrantId, &'a str), &'g CapabilityGrant>,
    route: &mut Vec<(&'g CapabilityGrant, &'a str)>,
    prospective_issuer: Option<&ActorId>,
    verify_paths: bool,
) -> Result<(), AuthorityError> {
    if !(1..=4).contains(&grant.authority_depth) {
        return Err(AuthorityError::Depth);
    }
    grant
        .validate_authority_shape()
        .map_err(|_| AuthorityError::Unproved)?;
    let node = (grant.id.clone(), action);
    if !verify_paths && output.contains_key(&node) {
        return Ok(());
    }
    let is_active = match window {
        SourceWindow::TerminalCandidate => candidate_active(grant, at),
        SourceWindow::Action => current_action_window_is_open(grant, action, at),
    };
    if !is_active {
        return Err(AuthorityError::Closed);
    }
    if grant.issuer_authority_refs.is_empty() {
        return Err(AuthorityError::Unproved);
    }
    let mut deepest = 0;
    for source in &grant.issuer_authority_refs {
        if let IssuerAuthorityRef::Grant { grant_id } = source {
            let parent = grants.get(grant_id).ok_or(AuthorityError::UnprovedPath)?;
            reject_terminal_source(parent)?;
            deepest = deepest.max(parent.authority_depth);
        }
    }
    if deepest.checked_add(1) != Some(grant.authority_depth) {
        return Err(AuthorityError::Depth);
    }
    let issuer_rule = admission::issuer_rule(action)?;
    let issuer_action = issuer_rule.map_or(action, |rule| rule.issuer_action);
    route.push((grant, action));
    let mut contributed = false;
    for source in &grant.issuer_authority_refs {
        match source {
            IssuerAuthorityRef::OwnedAgent { .. } => return Err(AuthorityError::Regrant),
            IssuerAuthorityRef::RealmRoot { .. } => {
                if issuer_rule.is_some_and(|rule| !rule.issuer_owner_authority_allowed) {
                    continue;
                }
                if root_from_source(source).as_ref() != Some(&grant.authority_root_ref) {
                    return Err(AuthorityError::Unproved);
                }
                if !root_current(source) {
                    return Err(AuthorityError::Closed);
                }
                if verify_paths {
                    check_route(route, prospective_issuer)?;
                }
                // This immutable source was qualified at creation, including
                // any registered profile issuer-action mapping and evidence.
                // Current root continuity does not re-issue that grant.
                contributed = true;
            }
            IssuerAuthorityRef::Grant { grant_id } => {
                let parent = grants.get(grant_id).ok_or(AuthorityError::UnprovedPath)?;
                if &parent.id != grant_id
                    || !matches!(&parent.subject,CapabilitySubject::Actor(actor) if actor==&grant.issuer_id)
                    || parent.realm_id != grant.realm_id
                    || parent.authority_root_ref != grant.authority_root_ref
                {
                    return Err(AuthorityError::Coverage);
                }
                if !admission::issuer_grant_contributes(parent, issuer_action, target, issuer_rule)
                {
                    continue;
                }
                if parent.authority_depth >= grant.authority_depth {
                    return Err(AuthorityError::Depth);
                }
                if !parent.constraints.iter().any(|c| {
                    c.constraint_kind == GrantConstraintKind::AuthorityControl
                        && c.constraint_subkind.is_none()
                }) {
                    return Err(AuthorityError::Regrant);
                }
                // A child's refusal is effective only while its issuer's
                // actual action authority is current. Only the initial
                // terminal grant may defer its own local allow predicates.
                walk(
                    parent,
                    issuer_action,
                    target,
                    grants,
                    at,
                    root_current,
                    SourceWindow::Action,
                    output,
                    route,
                    prospective_issuer,
                    verify_paths,
                )?;
                contributed = true;
            }
        }
    }
    if !contributed {
        return Err(AuthorityError::Coverage);
    }
    route.pop();
    output.insert(node, grant);
    Ok(())
}

fn issuer_did(actor: &ActorId) -> &arkret_wire::DidCoreId {
    match actor {
        ActorId::Account { account_id } => &account_id.principal_id,
        ActorId::Service { service_id } => service_id,
        ActorId::Realm { realm_actor_id } => &realm_actor_id.principal_id,
    }
}

// The walk collects one verified branch from terminal to root. Each rule sees
// only the prefix ending at the child of the grant carrying that rule.
fn path_applies(rule: &GrantConstraint, action: &str) -> bool {
    rule.constraint_kind == GrantConstraintKind::AuthorityControl
        && rule.constraint_subkind.is_none()
        && rule.effect == GrantConstraintEffect::Allow
        && !rule.authority_path_ids.is_empty()
        && (rule.applies_to_actions.is_empty()
            || rule.applies_to_actions.iter().any(|a| a == action))
}

fn check_route(
    route: &[(&CapabilityGrant, &str)],
    prospective: Option<&ActorId>,
) -> Result<(), AuthorityError> {
    let mut branch = route.iter().rev().peekable();
    let mut issuers = Vec::with_capacity(route.len() + 1);
    while let Some((parent, action)) = branch.next() {
        issuers.push(issuer_did(&parent.issuer_id));
        let Some(next) = branch
            .peek()
            .map(|(child, _)| &child.issuer_id)
            .or(prospective)
        else {
            break;
        };
        for rule in &parent.constraints {
            if path_applies(rule, action)
                && !rule.authority_path_ids.iter().eq(issuers
                    .iter()
                    .copied()
                    .chain(std::iter::once(issuer_did(next))))
            {
                return Err(AuthorityError::PathMismatch);
            }
        }
    }
    Ok(())
}

fn root_from_source(source: &IssuerAuthorityRef) -> Option<AuthorityRootRef> {
    match source {
        IssuerAuthorityRef::RealmRoot {
            realm_id,
            authority_event_ref,
            authority_generation,
        } => Some(AuthorityRootRef::RealmRoot {
            realm_id: realm_id.clone(),
            authority_event_ref: authority_event_ref.clone(),
            authority_generation: *authority_generation,
        }),
        IssuerAuthorityRef::OwnedAgent {
            realm_id,
            controller_account_id,
            controller_join_event_id,
            agent_join_event_id,
        } => Some(AuthorityRootRef::OwnedAgent {
            realm_id: realm_id.clone(),
            controller_account_id: controller_account_id.clone(),
            controller_join_event_id: controller_join_event_id.clone(),
            agent_join_event_id: agent_join_event_id.clone(),
        }),
        IssuerAuthorityRef::Grant { .. } => None,
    }
}

/// Derive cache invalidation only from validated semantic dependencies.
/// The dependency lists are receiver-owned outputs of registered selectors
/// and constraint evaluators, never producer cache hints. Unknown critical
/// semantics cannot establish a reusable allow cache.
pub fn moderation_dependency(
    actions: &[String],
    subject_dependencies: &[&str],
    constraint_dependencies: &[&str],
    semantics_known: bool,
) -> Result<bool, AuthorityError> {
    if !semantics_known {
        return Err(AuthorityError::Unproved);
    }
    Ok(actions.iter().any(|action| {
        matches!(
            action.as_str(),
            "ak.moderation.decision" | "ak.moderation.decision.lift"
        )
    }) || subject_dependencies.contains(&"moderation_state")
        || constraint_dependencies.contains(&"moderation_state"))
}

/// A missing positive source may be bypassed only if no known contributing
/// record on this terminal carries a refusal or disclosure obligation.
pub fn known_sources_are_positive_only<'a>(
    terminal: &'a CapabilityGrant,
    action: &str,
    target: &WireResourceSelector,
    grants: &'a BTreeMap<GrantId, CapabilityGrant>,
) -> bool {
    let mut pending = vec![(terminal, action)];
    let mut seen = BTreeSet::new();
    while let Some((grant, action)) = pending.pop() {
        if !seen.insert((&grant.id, action)) {
            continue;
        }
        if grant.constraints.iter().any(|rule| {
            (rule.applies_to_actions.is_empty()
                || rule.applies_to_actions.iter().any(|a| a == action))
                && (rule.effect != GrantConstraintEffect::Allow
                    || !rule.sensitive_fields.is_empty())
        }) {
            return false;
        }
        let Ok(issuer_rule) = admission::issuer_rule(action) else {
            return false;
        };
        let issuer_action = issuer_rule.map_or(action, |rule| rule.issuer_action);
        for source in &grant.issuer_authority_refs {
            if let IssuerAuthorityRef::Grant { grant_id } = source
                && let Some(parent) = grants.get(grant_id)
                && admission::issuer_grant_contributes(parent, issuer_action, target, issuer_rule)
            {
                if parent.authority_depth >= grant.authority_depth {
                    return false;
                }
                pending.push((parent, issuer_action));
            }
        }
    }
    true
}

/// Gather current refusal candidates before evaluating positive paths. Missing
/// evidence for a positive-only terminal can coexist with an independent source.
pub fn current_subject_grants<'g>(
    actor: &ActorId,
    action: &str,
    target: &WireResourceSelector,
    grants: &'g BTreeMap<GrantId, CapabilityGrant>,
    at: DateTime<Utc>,
    root_current: impl Fn(&IssuerAuthorityRef) -> bool,
) -> Result<Vec<&'g CapabilityGrant>, AuthorityError> {
    let mut current = Vec::new();
    let mut missing = false;
    for grant in grants.values().filter(|grant| {
        matches!(&grant.subject,CapabilitySubject::Actor(subject) if subject==actor)
            && contributes(grant, action, target)
    }) {
        match current_candidate_sources(grant, action, target, grants, at, &root_current) {
            Ok(_) => current.push(grant),
            Err(AuthorityError::Closed) => {}
            Err(AuthorityError::UnprovedPath)
                if known_sources_are_positive_only(grant, action, target, grants) =>
            {
                missing = true
            }
            Err(error) => return Err(error),
        }
    }
    if current.is_empty() && missing {
        return Err(AuthorityError::UnprovedPath);
    }
    Ok(current)
}

/// An explicitly approved Service business source for this managed role. A
/// member-derived read does not need an invented Account child grant.
/// Structural qualification only: current lineage, constraints and the actual
/// resource target remain separate mandatory checks.
pub fn managed_service_source(
    grant: &CapabilityGrant,
    service: &ActorId,
    applet: &arkret_wire::AppletId,
    epoch: &arkret_wire::Hash,
    role: ManagedActorRole,
    action: &str,
) -> bool {
    let Some(binding) = binding(&grant.constraints) else {
        return false;
    };
    let controls = grant
        .constraints
        .iter()
        .filter(|c| {
            c.constraint_kind == GrantConstraintKind::AuthorityControl
                && c.constraint_subkind.is_none()
        })
        .collect::<Vec<_>>();
    matches!(service, ActorId::Service { .. })
        && grant
            .actions
            .iter()
            .any(|held| crate::action_grants_authority_for(held, action).unwrap_or(false))
        && matches!(&grant.subject,CapabilitySubject::Actor(subject) if subject==service)
        && binding.applet_id.as_ref() == Some(applet)
        && binding.executed_by.as_ref() == Some(service)
        && binding.registration_epoch.as_ref() == Some(epoch)
        && (binding.applies_to_actions.is_empty()
            || binding
                .applies_to_actions
                .iter()
                .any(|a| a.as_str() == action))
        && !controls.is_empty()
        && controls
            .iter()
            .all(|c| c.allowed_managed_actor_roles.contains(&role))
}

#[cfg(test)]
mod current_tests;
