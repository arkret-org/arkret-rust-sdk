//! Constraint evaluation of Capability Grants (`authz/constraint-schema.md`
//! §15 and §16, `authz/capabilities.md` §6).
//!
//! [`evaluate_grants`] is the single decision over the effective grants of one
//! actor for one operation. It first selects every grant that names one of the
//! requested actions on a resource covering the target, then folds their
//! constraints across grants (§15.4): any matching `deny`, `quarantine` or
//! `require_review` constraint of any selected grant decides the operation in
//! that order, and otherwise the operation is allowed exactly when at least one
//! selected grant satisfies every one of its own `allow` constraints (§15.2).
//!
//! Each constraint is judged by the matcher of its family (§16). A matcher
//! whose input the operation does not carry, a family or subkind whose
//! profile this Station does not declare, and an unregistered or extension
//! field all fail closed: such an `allow` constraint is not satisfied and such
//! a `deny` / `quarantine` / `require_review` constraint matches. A hard
//! `quota` (subkind `rate`) is `external`: the evaluator cannot decide it from
//! the grant alone, so a grant it would otherwise allow carries the exact
//! reservation it owes, and only a caller that performs that reservation on the
//! quota authority inside its own atomic write may count the grant.
//!
//! The `required_constraints` of the exercised action's registry row are
//! enforced regardless of the grant author's declarations: a required
//! shorthand the grant does not declare leaves the grant unsatisfied, except
//! the self-service windows whose absence means unbounded (§14.2) and a
//! Strand scope shorthand whose narrowing the covering resource selector
//! already expresses (`authz/resource-selector-grammar.md` §2.2).

use arkret_canonical::Timestamp;
use arkret_canonical::timezone::IanaTimeZone;
use arkret_models_kernel::governance::grant_constraint::{
    CapabilityGrant, GrantConstraint, GrantConstraintConditionKind, GrantConstraintEffect,
    GrantConstraintKind, GrantConstraintRecurrence, GrantConstraintRecurrenceDay,
    GrantConstraintRecurrenceFrequency, GrantConstraintScope, GrantConstraintSubkind,
};
use arkret_wire::{
    ActorId, CapabilityActionId, EvaluationClass, Facet, GrantId, ResourceSelectorKind,
    WireResourceSelector,
};
use jiff::SignedDuration;
use jiff::civil::{Date, Time};

/// The output field set of a known read. A signed envelope can contain fields
/// whose object-relative paths cannot be reconstructed from the envelope alone.
#[derive(Clone, Debug)]
pub enum ReadFieldSet {
    Unknown,
    Paths(Vec<String>),
}

/// Issuer evidence available only during qualification of a bound Agent credential.
#[derive(Clone, Debug)]
pub struct IssuanceBudgetFacts {
    pub account: arkret_wire::AccountId,
    pub started_at: Timestamp,
    pub checked_at: Timestamp,
    pub expires_at: Timestamp,
}

/// The facts of one operation that constraint matchers read beyond its
/// action and target selector. Every fact is optional; a matcher that needs
/// an absent fact fails closed. Identifiers a typed target selector already
/// names are read from the selector when the fact is absent.
#[derive(Clone, Debug, Default)]
pub struct OperationFacts {
    /// Owning Realm and measured body length of the canonical Blob upload.
    pub blob_upload: Option<(arkret_wire::RealmId, u64)>,
    /// Immutable origin from the authenticated exact-token result or the
    /// signed authority forward for this operation, never a caller timestamp.
    pub session_anchor_at: Option<Timestamp>,
    /// Fixed local decision point and trusted issuer interval. A forwarded
    /// session anchor alone cannot establish what time it is at the issuer.
    pub issuer_time: Option<(
        Timestamp,
        arkret_models_kernel::session_grants::IssuerTimeInterval,
    )>,
    pub issuance_budget: Option<IssuanceBudgetFacts>,
    /// The verified registered non-session authentication branch of this
    /// actor's exact operation. Missing issuer observations never populate it.
    pub sessionless_operation: Option<(ActorId, CapabilityActionId, WireResourceSelector)>,
    /// Original Realm grant acceptance times from the evaluating authority cut.
    pub grant_accepted_at: std::sync::Arc<std::collections::BTreeMap<GrantId, Timestamp>>,
    /// Applet identity and signer epoch independently resolved at the write cut.
    pub applet_id: Option<String>,
    pub executed_by: Option<ActorId>,
    pub registration_epoch: Option<String>,
    /// Complete signed channel resolved against the original target, not a portal.
    pub ghost_channel:
        Option<arkret_models_kernel::governance::grant_constraint::GhostChannelBinding>,
    pub ghost_external_namespace:
        Option<arkret_models_kernel::events_payloads::realm::GhostExternalNamespace>,
    pub strand_id: Option<String>,
    pub space_id: Option<String>,
    /// Frozen source and destination List Spaces for a placement operation.
    pub from_container_id: Option<String>,
    pub to_container_id: Option<String>,
    /// The Strand track the operation targets (`discussion` for Messages).
    pub track: Option<String>,
    /// The object type the operation acts on (`strand`, `message`, ...).
    pub object_kind: Option<String>,
    pub space_kind: Option<String>,
    pub facets: Option<Vec<Facet>>,
    /// Field paths a write touches.
    pub write_fields: Option<Vec<String>>,
    /// Field paths a read returns. Present only for a read operation.
    pub read_fields: Option<ReadFieldSet>,
    /// The verified `created_at` of the target object (§16.1 windows).
    pub target_created_at: Option<Timestamp>,
    /// Current controller of the exact Realm being read.
    pub realm_controller: Option<(arkret_wire::RealmId, ActorId)>,
    /// Encryption of the original Message actually being disclosed.
    pub message_encrypted: Option<(arkret_wire::RealmId, arkret_wire::MessageId, bool)>,
    /// Current active assignment Relations of this exact Realm and Strand.
    pub strand_assignees: Option<(
        arkret_wire::RealmId,
        arkret_wire::StrandId,
        std::sync::Arc<std::collections::BTreeSet<ActorId>>,
    )>,
    /// The verified author of the target object.
    pub target_owner: Option<ActorId>,
}

/// One operation an actor asks to perform.
#[derive(Clone, Copy, Debug)]
pub struct AuthorizationOperation<'a> {
    pub actor: &'a ActorId,
    /// Actions any one of which authorizes the operation.
    pub actions: &'a [&'a str],
    pub target: &'a WireResourceSelector,
    /// The verification time, fixed once for the whole evaluation.
    pub at: Timestamp,
    pub facts: &'a OperationFacts,
}

/// One reservation a hard rate quota (`constraint-schema.md` §8.1) requires
/// on its logical quota authority before the operation may take effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaReservation {
    pub grant_id: GrantId,
    /// `constraint_key`, or the canonical hash of the constraint.
    pub constraint_key: String,
    /// The canonical counter key selected by `constraint_scope`.
    pub counter_key: String,
    /// `floor(verification_time_ms / period_ms)`.
    pub window_id: i64,
    pub max_operation_count: u64,
    pub period_ms: i64,
    pub burst_operation_count: Option<u64>,
    pub verification_ms: i64,
}

/// A grant that allows the operation, with the quota reservations it still
/// owes.
#[derive(Clone, Debug)]
pub struct SatisfiedGrant<'g> {
    pub grant: &'g CapabilityGrant,
    pub reservations: Vec<QuotaReservation>,
    /// Earliest issuer-clock boundary of this path, including controller caps.
    pub session_recompute_at: Option<Timestamp>,
}

/// The cross-grant verdict of `constraint-schema.md` §15.4.
#[derive(Clone, Debug)]
pub enum GrantEvaluation<'g> {
    /// Satisfied grants: those owing no reservation first, then by grant id.
    Allowed(Vec<SatisfiedGrant<'g>>),
    Denied,
    Quarantined,
    RequiresReview,
    /// A grant names the request but none satisfies its `allow` constraints.
    Unsatisfied,
    /// No effective grant names one of the actions on a covering resource.
    Unnamed,
}

impl<'g> GrantEvaluation<'g> {
    /// The satisfied grants that owe no quota reservation: the only grants a
    /// caller without a quota authority may count.
    pub fn unreserved(&self) -> Vec<&'g CapabilityGrant> {
        match self {
            Self::Allowed(grants) => grants
                .iter()
                .filter(|satisfied| satisfied.reservations.is_empty())
                .map(|satisfied| satisfied.grant)
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Whether a `deny`, `quarantine` or `require_review` constraint decided
    /// the operation.
    pub fn is_refusal(&self) -> bool {
        matches!(
            self,
            Self::Denied | Self::Quarantined | Self::RequiresReview
        )
    }
}

/// Reduce the applicable allow constraints within one path. Only use on
/// paths that already satisfied all constraints and current authority gates.
pub fn session_path_deadline(
    facts: &OperationFacts,
    action: &str,
    constraints: &[GrantConstraint],
) -> Option<Timestamp> {
    let anchor = facts
        .session_anchor_at
        .or_else(|| facts.issuance_budget.as_ref().map(|b| b.started_at))?;
    constraints
        .iter()
        .filter(|c| {
            c.effect == GrantConstraintEffect::Allow
                && (c.applies_to_actions.is_empty()
                    || c.applies_to_actions.iter().any(|id| id == action))
        })
        .filter_map(|c| c.max_session_duration_ms)
        .filter_map(|limit| budget_deadline(anchor, limit))
        .min()
}

/// Whether `grant` names one of `actions` on a resource selector covering
/// `target`, ignoring its constraints.
pub fn grant_names_target(
    grant: &CapabilityGrant,
    actions: &[&str],
    target: &WireResourceSelector,
) -> bool {
    grant
        .actions
        .iter()
        .any(|action| actions.contains(&action.as_str()))
        && grant
            .resources
            .iter()
            .any(|resource| resource_selector_covers(resource, target))
}

/// `constraint-schema.md` §15.4 over `grants` for `operation`.
pub fn evaluate_grants<'g>(
    operation: &AuthorizationOperation<'_>,
    grants: impl IntoIterator<Item = &'g CapabilityGrant>,
) -> GrantEvaluation<'g> {
    evaluate_grants_with_verified_approvals(operation, grants, &[])
}

/// Evaluate a mandatory ceiling without inventing a Capability Grant.
/// Every actual action must satisfy every allow constraint. Refusals retain
/// global deny/quarantine/review priority. Unknown or external authority cannot
/// be discharged by this stateless evaluator, including hard quota and claims.
/// Only `Allowed` means success; its empty candidate list grants no authority
/// and must never be passed to quota reservation or interpreted via `is_refusal`.
pub fn evaluate_constraint_ceiling(
    operation: &AuthorizationOperation<'_>,
    constraints: &[GrantConstraint],
) -> GrantEvaluation<'static> {
    if constraints
        .iter()
        .any(|constraint| constraint.validate_identifiers().is_err())
        || operation.actions.is_empty()
        || operation.target.kind == ResourceSelectorKind::All
        || operation.target.validate().is_err()
        || operation.actions.iter().any(|action| {
            arkret_wire::registry_descriptors::capability_action(action).is_none()
                && arkret_wire::ServiceOperationId::from_wire(action).is_none()
        })
    {
        return GrantEvaluation::Unsatisfied;
    }
    for effect in [
        GrantConstraintEffect::Deny,
        GrantConstraintEffect::Quarantine,
        GrantConstraintEffect::RequireReview,
    ] {
        if constraints
            .iter()
            .filter(|constraint| constraint.effect == effect)
            .any(|constraint| {
                operation
                    .actions
                    .iter()
                    .any(|action| constraint_matches(operation, action, constraint, None))
            })
        {
            return match effect {
                GrantConstraintEffect::Deny => GrantEvaluation::Denied,
                GrantConstraintEffect::Quarantine => GrantEvaluation::Quarantined,
                _ => GrantEvaluation::RequiresReview,
            };
        }
    }
    for constraint in constraints
        .iter()
        .filter(|constraint| constraint.effect == GrantConstraintEffect::Allow)
    {
        if !constraint_is_evaluable(constraint)
            || operation
                .actions
                .iter()
                .any(|action| admits(operation, action, constraint, None) != Tri::Yes)
        {
            return GrantEvaluation::Unsatisfied;
        }
    }
    GrantEvaluation::Allowed(Vec::new())
}

/// Add an explicit resource ceiling to the same mandatory-constraint decision.
/// Resources are alternatives within this ceiling, but every additional scope
/// layer must be checked independently against the unchanged actual target.
/// Empty resources are not a wildcard. A caller that has proved a scope has no
/// additional content selectors uses `evaluate_constraint_ceiling` directly.
pub fn evaluate_resource_constraint_ceiling(
    operation: &AuthorizationOperation<'_>,
    resources: &[WireResourceSelector],
    constraints: &[GrantConstraint],
) -> GrantEvaluation<'static> {
    if !resources
        .iter()
        .any(|ceiling| resource_selector_covers(ceiling, operation.target))
    {
        return GrantEvaluation::Unsatisfied;
    }
    evaluate_constraint_ceiling(operation, constraints)
}

/// Intersect an Agent's complete paths with its controller's current paths.
/// Parent quota keys retain the controller actor and original grant identity.
/// The returned candidates are parent-first in canonical GrantId order; callers
/// must reserve each candidate's entire reservation set atomically.
pub fn evaluate_controller_bounded_grants<'g>(
    operation: &AuthorizationOperation<'_>,
    agent_grants: &[&'g CapabilityGrant],
    controller: &ActorId,
    controller_grants: &[&CapabilityGrant],
    approvals: &[VerifiedGrantApproval],
    controller_owner: bool,
) -> GrantEvaluation<'g> {
    let actions = operation
        .actions
        .iter()
        .copied()
        .filter(|action| {
            !arkret_wire::registry_descriptors::capability_action(action).is_some_and(
                |descriptor| {
                    descriptor
                        .required_evaluator_checks
                        .contains(&"actor_eq_target_author")
                },
            ) || operation.facts.target_owner.as_ref() == Some(operation.actor)
        })
        .collect::<Vec<_>>();
    if actions.is_empty() {
        return GrantEvaluation::Denied;
    }
    let operation = &AuthorizationOperation {
        actions: &actions,
        ..*operation
    };
    let agent_verdict =
        evaluate_grants_with_verified_approvals(operation, agent_grants.iter().copied(), approvals);
    let mut controller_facts = operation.facts.clone();
    controller_facts.applet_id = None;
    controller_facts.executed_by = None;
    controller_facts.registration_epoch = None;
    // Evaluate parent ceilings against the same Agent issuance lineage.
    if let Some(budget) = operation.facts.issuance_budget.as_ref()
        && operation.actor.as_account_id() == Some(&budget.account)
        && operation.facts.session_anchor_at.is_none()
        && operation.facts.issuer_time.is_none()
        && budget.started_at <= budget.checked_at
        && budget.checked_at < budget.expires_at
    {
        controller_facts.issuance_budget = None;
        controller_facts.session_anchor_at = Some(budget.started_at);
        controller_facts.issuer_time =
            arkret_models_kernel::session_grants::IssuerTimeInterval::synchronized(
                budget.checked_at,
                0,
            )
            .map(|issuer| (operation.at, issuer));
    }
    let controller_operation = AuthorizationOperation {
        actor: controller,
        facts: &controller_facts,
        ..*operation
    };
    let controller_verdict =
        evaluate_grants(&controller_operation, controller_grants.iter().copied());
    // Refusals apply across all matching grants before selecting either path.
    for effect in [0, 1, 2] {
        for verdict in [&agent_verdict, &controller_verdict] {
            match (effect, verdict) {
                (0, GrantEvaluation::Denied) => return GrantEvaluation::Denied,
                (1, GrantEvaluation::Quarantined) => return GrantEvaluation::Quarantined,
                (2, GrantEvaluation::RequiresReview) => return GrantEvaluation::RequiresReview,
                _ => {}
            }
        }
    }
    let controller_sources = operation
        .actions
        .iter()
        .map(|action| controller_grants_for_owned_action(operation, action, controller_grants))
        .collect::<Vec<_>>();
    for effect in [0, 1, 2] {
        for (action, sources) in operation.actions.iter().zip(&controller_sources) {
            let actions = [*action];
            let current = AuthorizationOperation {
                actions: &actions,
                ..controller_operation
            };
            match (effect, evaluate_grants(&current, sources.iter())) {
                (0, GrantEvaluation::Denied) => return GrantEvaluation::Denied,
                (1, GrantEvaluation::Quarantined) => return GrantEvaluation::Quarantined,
                (2, GrantEvaluation::RequiresReview) => return GrantEvaluation::RequiresReview,
                _ => {}
            }
        }
    }
    if !matches!(agent_verdict, GrantEvaluation::Allowed(_)) {
        return agent_verdict;
    }
    let mut candidates = Vec::new();
    for (action, sources) in operation.actions.iter().zip(&controller_sources) {
        let actions = [*action];
        let agent_operation = AuthorizationOperation {
            actions: &actions,
            ..*operation
        };
        let GrantEvaluation::Allowed(agent_paths) = evaluate_grants_with_verified_approvals(
            &agent_operation,
            agent_grants.iter().copied(),
            approvals,
        ) else {
            continue;
        };
        let controller_operation = AuthorizationOperation {
            actor: controller,
            facts: &controller_facts,
            ..agent_operation
        };
        let parent_paths = match evaluate_grants(&controller_operation, sources.iter()) {
            GrantEvaluation::Allowed(paths) => paths,
            _ => Vec::new(),
        };
        for agent in agent_paths {
            if controller_owner {
                candidates.push((None, agent.clone()));
            }
            for parent in &parent_paths {
                let mut bounded = agent.clone();
                bounded.session_recompute_at = agent
                    .session_recompute_at
                    .into_iter()
                    .chain(parent.session_recompute_at)
                    .min();
                bounded
                    .reservations
                    .extend(parent.reservations.iter().cloned());
                candidates.push((Some(parent.grant.id.clone()), bounded));
            }
        }
    }
    if candidates.is_empty() {
        return GrantEvaluation::Unsatisfied;
    }
    candidates.sort_by(|(left_parent, left), (right_parent, right)| {
        left_parent
            .cmp(right_parent)
            .then_with(|| left.grant.id.cmp(&right.grant.id))
    });
    GrantEvaluation::Allowed(candidates.into_iter().map(|(_, path)| path).collect())
}

fn controller_grants_for_owned_action(
    operation: &AuthorizationOperation<'_>,
    action: &str,
    grants: &[&CapabilityGrant],
) -> Vec<CapabilityGrant> {
    let own =
        arkret_wire::registry_descriptors::capability_action(action).is_some_and(|descriptor| {
            descriptor.required_evaluator_checks == ["actor_eq_target_author"].as_slice()
        }) && operation.facts.target_owner.as_ref() == Some(operation.actor);
    grants
        .iter()
        .map(|grant| {
            let mut grant = (**grant).clone();
            if own {
                for constraint in grant.constraints.as_option_mut().into_iter().flatten() {
                    if let Some(condition) = &mut constraint.condition
                        && condition.kind == GrantConstraintConditionKind::ObjectIsOwnedByActor
                    {
                        // Only the registered own-author predicate is mapped.
                        // Actual author, Device, claim and approver facts stay unchanged.
                        condition.kind = GrantConstraintConditionKind::Always;
                    }
                }
            }
            grant
        })
        .collect()
}

/// Internal admission evidence for one immutable constraint of one grant. This
/// is never deserialized from a request; the accepting transaction earns it by
/// verifying exact detached evidence and the eligible roster at its cut.
#[derive(Clone, Debug)]
pub struct VerifiedGrantApproval {
    pub grant_id: GrantId,
    pub constraint_digest: String,
    pub action: CapabilityActionId,
}

pub fn evaluate_grants_with_verified_approvals<'g>(
    operation: &AuthorizationOperation<'_>,
    grants: impl IntoIterator<Item = &'g CapabilityGrant>,
    approvals: &[VerifiedGrantApproval],
) -> GrantEvaluation<'g> {
    evaluate_with_matching(operation, grants, approvals, false)
}

/// Evaluate original issuer sources using authority action implication while
/// retaining the actual operation action, subject, constraints and quota keys.
pub fn evaluate_authority_sources_with_verified_approvals<'g>(
    operation: &AuthorizationOperation<'_>,
    grants: impl IntoIterator<Item = &'g CapabilityGrant>,
    approvals: &[VerifiedGrantApproval],
) -> GrantEvaluation<'g> {
    evaluate_with_matching(operation, grants, approvals, true)
}
fn evaluate_with_matching<'g>(
    operation: &AuthorizationOperation<'_>,
    grants: impl IntoIterator<Item = &'g CapabilityGrant>,
    approvals: &[VerifiedGrantApproval],
    authority: bool,
) -> GrantEvaluation<'g> {
    let mut named = Vec::new();
    for grant in grants {
        for action in operation.actions {
            if grant.actions.iter().any(|named| {
                named.as_str() == *action
                    || (authority
                        && crate::action_grants_authority_for(named, action).unwrap_or(false))
            }) && grant
                .resources
                .iter()
                .any(|resource| resource_selector_covers(resource, operation.target))
            {
                named.push((grant, *action));
            }
        }
    }
    if named.is_empty() {
        return GrantEvaluation::Unnamed;
    }
    if named.iter().any(|(grant, _)| {
        grant
            .constraints
            .iter()
            .any(|constraint| constraint.validate_identifiers().is_err())
    }) {
        return GrantEvaluation::Unsatisfied;
    }
    for effect in [
        GrantConstraintEffect::Deny,
        GrantConstraintEffect::Quarantine,
        GrantConstraintEffect::RequireReview,
    ] {
        let hit = named.iter().any(|(grant, action)| {
            grant
                .constraints
                .iter()
                .filter(|constraint| constraint.effect == effect)
                .any(|constraint| {
                    !(effect == GrantConstraintEffect::RequireReview
                        && approval_discharged(grant, constraint, action, approvals))
                        && constraint_matches(operation, action, constraint, Some(&grant.id))
                })
        });
        if hit {
            return match effect {
                GrantConstraintEffect::Deny => GrantEvaluation::Denied,
                GrantConstraintEffect::Quarantine => GrantEvaluation::Quarantined,
                _ => GrantEvaluation::RequiresReview,
            };
        }
    }
    let mut satisfied: Vec<SatisfiedGrant<'g>> = Vec::new();
    for (grant, action) in named {
        let Some(reservations) = grant_allows(operation, action, grant, approvals) else {
            continue;
        };
        if let Some(existing) = satisfied
            .iter_mut()
            .find(|existing| existing.grant.id == grant.id)
        {
            if reservations.len() < existing.reservations.len() {
                existing.reservations = reservations;
            }
            continue;
        }
        let session_recompute_at =
            session_path_deadline(operation.facts, action, &grant.constraints);
        satisfied.push(SatisfiedGrant {
            grant,
            reservations,
            session_recompute_at,
        });
    }
    if satisfied.is_empty() {
        return GrantEvaluation::Unsatisfied;
    }
    satisfied.sort_by(|left, right| {
        left.reservations
            .is_empty()
            .cmp(&right.reservations.is_empty())
            .reverse()
            .then_with(|| left.grant.id.cmp(&right.grant.id))
    });
    GrantEvaluation::Allowed(satisfied)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod constraint_ceiling_tests;

mod approval;
use approval::*;
mod budget;
pub use budget::*;
mod scope;
pub use scope::*;
