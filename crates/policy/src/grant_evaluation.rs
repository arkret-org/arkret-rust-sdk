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

use arkret_models_collaboration::governance::grant_constraint::{
    CapabilityGrant, GrantConstraint, GrantConstraintConditionKind, GrantConstraintEffect,
    GrantConstraintKind, GrantConstraintRecurrence, GrantConstraintRecurrenceDay,
    GrantConstraintRecurrenceFrequency, GrantConstraintScope, GrantConstraintSubkind,
};
use arkret_wire::{
    ActorId, CapabilityActionId, EvaluationClass, Facet, GrantId, ResourceSelectorKind,
    WireResourceSelector,
};
use chrono::{DateTime, Datelike, NaiveDate, NaiveTime, TimeDelta, TimeZone, Utc};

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
    pub started_at: DateTime<Utc>,
    pub checked_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// The facts of one operation that constraint matchers read beyond its
/// action and target selector. Every fact is optional; a matcher that needs
/// an absent fact fails closed. Identifiers a typed target selector already
/// names are read from the selector when the fact is absent.
#[derive(Clone, Debug, Default)]
pub struct OperationFacts {
    /// Owning Realm and measured body length of the canonical Blob upload.
    pub blob_upload: Option<(arkret_wire::RealmId, u64)>,
    /// Issuer observation bound by the consumer to this single operation.
    pub session_budget:
        Option<std::sync::Arc<arkret_models_collaboration::session_grants::SessionBudgetCheck>>,
    pub issuance_budget: Option<IssuanceBudgetFacts>,
    /// The verified registered non-session authentication branch of this
    /// actor's exact operation. Missing issuer observations never populate it.
    pub sessionless_operation: Option<(ActorId, CapabilityActionId, WireResourceSelector)>,
    /// Original Realm grant acceptance times from the evaluating authority cut.
    pub grant_accepted_at: std::sync::Arc<std::collections::BTreeMap<GrantId, DateTime<Utc>>>,
    /// Applet identity and signer epoch independently resolved at the write cut.
    pub applet_id: Option<String>,
    pub executed_by: Option<ActorId>,
    pub registration_epoch: Option<String>,
    /// Complete signed channel resolved against the original target, not a portal.
    pub ghost_channel:
        Option<arkret_models_collaboration::governance::grant_constraint::GhostChannelBinding>,
    pub ghost_external_namespace:
        Option<arkret_models_collaboration::events_payloads::realm::GhostExternalNamespace>,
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
    pub target_created_at: Option<DateTime<Utc>>,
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
    pub at: DateTime<Utc>,
    pub facts: &'a OperationFacts,
}

/// One reservation a hard rate quota (`constraint-schema.md` §8.1) requires
/// on its logical quota authority before the operation may take effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaReservation {
    pub grant_id: GrantId,
    /// `constraint_id`, or the canonical hash of the constraint.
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
            arkret_schema::capability_action(action).is_none()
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
            !arkret_schema::capability_action(action).is_some_and(|descriptor| {
                descriptor
                    .required_evaluator_checks
                    .contains(&"actor_eq_target_author")
            }) || operation.facts.target_owner.as_ref() == Some(operation.actor)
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
    let own = arkret_schema::capability_action(action).is_some_and(|descriptor| {
        descriptor.required_evaluator_checks == ["actor_eq_target_author"].as_slice()
    }) && operation.facts.target_owner.as_ref() == Some(operation.actor);
    grants
        .iter()
        .map(|grant| {
            let mut grant = (**grant).clone();
            if own {
                for constraint in &mut grant.constraints {
                    if let Some(condition) = &mut constraint.condition
                        && condition.kind == GrantConstraintConditionKind::ObjectIsOwnedByActor
                        && condition.extra.is_empty()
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
        satisfied.push(SatisfiedGrant {
            grant,
            reservations,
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

fn approval_discharged(
    grant: &CapabilityGrant,
    constraint: &GrantConstraint,
    action: &str,
    approvals: &[VerifiedGrantApproval],
) -> bool {
    if constraint.constraint_kind != GrantConstraintKind::ClaimBased
        || !matches!(
            constraint.constraint_subkind,
            Some(GrantConstraintSubkind::Approval | GrantConstraintSubkind::Accountability)
        )
        || !constraint.extensions.is_empty()
        || constraint.condition.is_some()
        || !approval_only_constraint(constraint)
        || constraint
            .evaluation_class
            .is_some_and(|class| Some(class) != canonical_evaluation_class(constraint))
    {
        return false;
    }
    if !constraint.applies_to_actions.is_empty()
        && !constraint
            .applies_to_actions
            .iter()
            .any(|named| named.as_str() == action)
    {
        return true;
    }
    let required = constraint.approval_required == Some(true)
        || constraint.guardian_approval_required == Some(true)
        || constraint.controller_approval_required == Some(true);
    if !required && constraint.accountability_required != Some(true) {
        return true;
    }
    let Ok(digest) = arkret_canonical::canonical_sha256(constraint) else {
        return false;
    };
    approvals.iter().any(|proof| {
        proof.grant_id == grant.id
            && proof.action.as_str() == action
            && proof.constraint_digest == digest
    })
}

/// A verified vote discharges only the registered approval obligation. Mixed
/// constraints retain their original fail-closed evaluation; a signature does
/// not establish temporal, resource, claim, or accountability predicates.
fn approval_only_constraint(constraint: &GrantConstraint) -> bool {
    if constraint.accountability_required == Some(true) {
        return false;
    }
    let Ok(serde_json::Value::Object(fields)) = serde_json::to_value(constraint) else {
        return false;
    };
    fields.keys().all(|field| {
        matches!(
            field.as_str(),
            "constraint_id"
                | "constraint_kind"
                | "constraint_subkind"
                | "effect"
                | "evaluation_class"
                | "applies_to_actions"
                | "approval_required"
                | "guardian_approval_required"
                | "controller_approval_required"
                | "approval_mode"
                | "approval_principal_ids"
                | "approval_relation"
                | "approval_threshold"
                | "timeout_ms"
                | "accountability_required"
        )
    })
}

/// The reservations `grant` owes when it alone allows `operation` under
/// `action`, or `None` when it does not.
fn grant_allows(
    operation: &AuthorizationOperation<'_>,
    action: &str,
    grant: &CapabilityGrant,
    approvals: &[VerifiedGrantApproval],
) -> Option<Vec<QuotaReservation>> {
    if grant.validate_ghost_lookup_authority().is_err()
        || !required_constraints_declared(operation, action, grant)
    {
        return None;
    }
    let mut reservations = Vec::new();
    for constraint in grant
        .constraints
        .iter()
        .filter(|constraint| constraint.effect == GrantConstraintEffect::Allow)
    {
        if approval_discharged(grant, constraint, action, approvals) {
            continue;
        }
        match judge_allow(operation, action, grant, constraint) {
            Allow::Holds => {}
            Allow::Fails => return None,
            Allow::Owes(reservation) => reservations.push(reservation),
        }
    }
    Some(reservations)
}

enum Allow {
    Holds,
    Fails,
    Owes(QuotaReservation),
}

/// A matcher result: the operation is inside what the constraint describes,
/// outside it, or the operation does not carry what the matcher needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::Yes,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::No,
        }
    }

    fn from_bool(value: bool) -> Self {
        if value { Self::Yes } else { Self::No }
    }
}

fn judge_allow(
    operation: &AuthorizationOperation<'_>,
    action: &str,
    grant: &CapabilityGrant,
    constraint: &GrantConstraint,
) -> Allow {
    if !constraint_is_evaluable(constraint) {
        return Allow::Fails;
    }
    if constraint.constraint_kind == GrantConstraintKind::Quota
        && constraint.constraint_subkind == Some(GrantConstraintSubkind::Rate)
    {
        return match quota_reservation(operation, grant, constraint) {
            Some(reservation) => Allow::Owes(reservation),
            None => Allow::Fails,
        };
    }
    match admits(operation, action, constraint, Some(&grant.id)) {
        Tri::Yes => Allow::Holds,
        Tri::No | Tri::Unknown => Allow::Fails,
    }
}

/// `matches(operation, c)` of `constraint-schema.md` §15.3 for a `deny`,
/// `quarantine` or `require_review` constraint. What cannot be decided
/// matches.
fn constraint_matches(
    operation: &AuthorizationOperation<'_>,
    action: &str,
    constraint: &GrantConstraint,
    grant: Option<&GrantId>,
) -> bool {
    if !constraint_is_evaluable(constraint) {
        return true;
    }
    let result = match constraint.constraint_kind {
        GrantConstraintKind::Temporal => temporal_matches(operation, action, constraint, grant),
        GrantConstraintKind::FieldAccess => field_access_matches(operation, constraint),
        GrantConstraintKind::KindRestriction | GrantConstraintKind::ScopeLimitation => {
            if constraint.effect == GrantConstraintEffect::Deny {
                denied_lists_touched(operation, constraint)
            } else {
                admits(operation, action, constraint, grant)
            }
        }
        // Re-grant control, rate quotas, claims, approvals and
        // confidentiality register no refusal-effect meaning this Station
        // can decide: a refusal constraint of those families always applies.
        GrantConstraintKind::AuthorityControl
        | GrantConstraintKind::Quota
        | GrantConstraintKind::ClaimBased
        | GrantConstraintKind::Confidentiality => Tri::Unknown,
    };
    result != Tri::No
}

/// Whether the operation is inside what an `allow`-shaped constraint admits.
fn admits(
    operation: &AuthorizationOperation<'_>,
    action: &str,
    constraint: &GrantConstraint,
    grant: Option<&GrantId>,
) -> Tri {
    match constraint.constraint_kind {
        GrantConstraintKind::Temporal => temporal_matches(operation, action, constraint, grant),
        GrantConstraintKind::FieldAccess => field_access_matches(operation, constraint),
        GrantConstraintKind::KindRestriction => kind_restriction_admits(operation, constraint),
        GrantConstraintKind::ScopeLimitation => scope_limitation_admits(operation, constraint),
        // Ordinary re-grant control governs issuing child grants
        // (`constraint-schema.md` §7.4); exercising the grant's own actions
        // is not restricted by it.
        GrantConstraintKind::AuthorityControl
            if constraint.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority) =>
        {
            match (
                &operation.facts.applet_id,
                &operation.facts.executed_by,
                &operation.facts.registration_epoch,
            ) {
                (Some(applet), Some(executor), Some(epoch)) => Tri::from_bool(
                    constraint
                        .applet_id
                        .as_ref()
                        .is_some_and(|id| id.as_str() == applet)
                        && constraint.executed_by.as_ref() == Some(executor)
                        && constraint
                            .registration_epoch
                            .as_ref()
                            .is_some_and(|id| id.as_str() == epoch)
                        && constraint.validate_identifiers().is_ok()
                        && match (
                            &constraint.allowed_channel_bindings,
                            &operation.facts.ghost_channel,
                        ) {
                            (Some(allowed), Some(channel)) => {
                                allowed.contains(channel)
                                    && strand_id(operation).as_deref()
                                        == Some(channel.strand_id.as_str())
                                    && operation
                                        .target
                                        .strand_id
                                        .as_ref()
                                        .is_none_or(|id| id == &channel.strand_id)
                            }
                            (None, Some(_)) => false,
                            (Some(_), None) => action == CapabilityActionId::REALM_GHOST_CREATE,
                            (None, None) => true,
                        }
                        && (action != CapabilityActionId::REALM_GHOST_RESOLVE
                            || constraint.ghost_lookup_namespaces.as_ref().is_some_and(
                                |namespaces| {
                                    operation
                                        .facts
                                        .ghost_external_namespace
                                        .as_ref()
                                        .is_some_and(|pair| namespaces.contains(pair))
                                },
                            ))
                        && (action != CapabilityActionId::REALM_GHOST_CREATE
                            || constraint.ghost_external_namespace.as_ref().is_some_and(
                                |required| {
                                    operation.facts.ghost_external_namespace.as_ref()
                                        == Some(required)
                                },
                            )),
                ),
                _ => Tri::Unknown,
            }
        }
        GrantConstraintKind::AuthorityControl => Tri::Yes,
        GrantConstraintKind::Quota
            if constraint.constraint_subkind == Some(GrantConstraintSubkind::Resource) =>
        {
            let Some((realm, bytes)) = &operation.facts.blob_upload else {
                return Tri::Unknown;
            };
            if action != arkret_wire::ServiceOperationId::SELF_BLOB_UPLOAD_CREATE_V1
                || operation.target != &WireResourceSelector::realm(realm.clone())
            {
                return Tri::Unknown;
            }
            match constraint.blob_max_bytes {
                Some(limit) => Tri::from_bool(*bytes <= limit),
                None => Tri::Unknown,
            }
        }
        GrantConstraintKind::Quota
        | GrantConstraintKind::ClaimBased
        | GrantConstraintKind::Confidentiality => Tri::Unknown,
    }
}

/// Families and fields this Station evaluates. Extension families whose
/// profile it does not declare (`constraint-schema.md` §2.2, §19), a declared
/// `evaluation_class` other than the canonical one (§2.3) and `x_` extension
/// members fail closed.
fn constraint_is_evaluable(constraint: &GrantConstraint) -> bool {
    if !constraint.extensions.is_empty() {
        return false;
    }
    let canonical = canonical_evaluation_class(constraint);
    if let Some(declared) = constraint.evaluation_class
        && Some(declared) != canonical
    {
        return false;
    }
    match (constraint.constraint_kind, constraint.constraint_subkind) {
        (GrantConstraintKind::Quota, Some(GrantConstraintSubkind::Resource)) => {
            // Cumulative budgets, reservations and other predicates need different facts.
            let mut supported =
                GrantConstraint::new(GrantConstraintKind::Quota, GrantConstraintEffect::Allow);
            supported
                .constraint_id
                .clone_from(&constraint.constraint_id);
            supported.constraint_subkind = Some(GrantConstraintSubkind::Resource);
            supported.evaluation_class = constraint.evaluation_class;
            supported.blob_max_bytes = constraint.blob_max_bytes;
            constraint.blob_max_bytes.is_some() && &supported == constraint
        }
        (GrantConstraintKind::Temporal, None | Some(GrantConstraintSubkind::Window))
        | (
            GrantConstraintKind::Temporal,
            Some(GrantConstraintSubkind::EditWindow | GrantConstraintSubkind::RedactWindow),
        )
        | (GrantConstraintKind::Temporal, Some(GrantConstraintSubkind::Session)) => true,
        (GrantConstraintKind::FieldAccess, None)
        | (GrantConstraintKind::KindRestriction, None)
        | (GrantConstraintKind::AuthorityControl, None)
        | (GrantConstraintKind::AuthorityControl, Some(GrantConstraintSubkind::AppletAuthority))
        | (GrantConstraintKind::Quota, Some(GrantConstraintSubkind::Rate)) => true,
        (GrantConstraintKind::ScopeLimitation, None) => {
            // Placement resolves the source from durable current and the
            // destination from the signed payload at the accepting cut.
            // The position authority separately counts only a satisfied,
            // quota-free matching grant carrying override=true as WIP proof.
            constraint.allowed_relation_kinds.is_empty()
        }
        _ => false,
    }
}

/// The canonical `evaluation_class` of `constraint-schema.md` §2.3.
fn canonical_evaluation_class(constraint: &GrantConstraint) -> Option<EvaluationClass> {
    use GrantConstraintKind as Kind;
    use GrantConstraintSubkind as Subkind;
    Some(
        match (constraint.constraint_kind, constraint.constraint_subkind) {
            (Kind::Temporal, _) if constraint.max_session_duration_ms.is_some() => {
                EvaluationClass::External
            }
            (Kind::Temporal, _) if constraint.max_duration_ms.is_some() => {
                EvaluationClass::RealmState
            }
            (Kind::Temporal, _) => EvaluationClass::Stateless,
            (Kind::FieldAccess, _) if constraint.condition.is_some() => EvaluationClass::RealmState,
            (Kind::FieldAccess, _) | (Kind::KindRestriction, _) => EvaluationClass::Stateless,
            (Kind::ScopeLimitation, _)
                if !constraint.allowed_from_container_refs.is_empty()
                    || !constraint.allowed_to_container_refs.is_empty()
                    || constraint.active_strand_count_override_allowed.is_some() =>
            {
                EvaluationClass::RealmState
            }
            (Kind::ScopeLimitation, _) => EvaluationClass::Stateless,
            (Kind::AuthorityControl, _) => EvaluationClass::GrantLocal,
            (Kind::Quota, Some(Subkind::Rate)) => EvaluationClass::External,
            (Kind::Quota, Some(Subkind::Resource))
                if constraint.max_resource_count.is_some()
                    || constraint.max_total_blob_bytes.is_some() =>
            {
                EvaluationClass::External
            }
            (Kind::Quota, Some(Subkind::Resource)) => EvaluationClass::Stateless,
            (Kind::ClaimBased, Some(Subkind::Accountability)) => EvaluationClass::GrantLocal,
            (Kind::ClaimBased, Some(Subkind::Claim | Subkind::Approval)) => {
                EvaluationClass::External
            }
            (Kind::Confidentiality, Some(Subkind::Visibility)) => EvaluationClass::RealmState,
            // §12.2: the static and the scope-state parts of an encryption
            // constraint classify differently; either declaration is canonical.
            (Kind::Confidentiality, Some(Subkind::Encryption)) => {
                return constraint
                    .evaluation_class
                    .or(Some(EvaluationClass::Stateless));
            }
            _ => return None,
        },
    )
}

// ── temporal (§16.1) ────────────────────────────────────────────────────

fn temporal_skew() -> TimeDelta {
    let descriptor = arkret_identifiers::protocol_time_tolerance_scenario_descriptor(
        arkret_identifiers::ProtocolTimeToleranceScenario::TemporalConstraint,
    );
    TimeDelta::milliseconds(descriptor.tolerance_ms())
}

fn temporal_matches(
    operation: &AuthorizationOperation<'_>,
    action: &str,
    constraint: &GrantConstraint,
    grant: Option<&GrantId>,
) -> Tri {
    let now = operation.at;
    let skew = temporal_skew();
    if !constraint.applies_to_actions.is_empty()
        && !constraint
            .applies_to_actions
            .iter()
            .any(|governed| governed == action)
    {
        return Tri::from_bool(constraint.effect == GrantConstraintEffect::Allow);
    }
    let window_subkind = matches!(
        constraint.constraint_subkind,
        Some(GrantConstraintSubkind::EditWindow | GrantConstraintSubkind::RedactWindow)
    );
    if window_subkind && constraint.applies_to_actions.is_empty() {
        return Tri::Unknown;
    }
    let (Some(earliest), Some(latest)) =
        (now.checked_sub_signed(skew), now.checked_add_signed(skew))
    else {
        return Tri::Unknown;
    };
    let mut result = if constraint.expires_after_ms.is_some() {
        Tri::Unknown
    } else {
        Tri::Yes
    };
    let sessionless = operation.facts.issuance_budget.is_none()
        && operation.facts.session_budget.is_none()
        && operation.facts.sessionless_operation.as_ref().is_some_and(
            |(actor, bound_action, target)| {
                actor == operation.actor
                    && bound_action.as_str() == action
                    && target == operation.target
            },
        );
    if sessionless
        && constraint.max_session_duration_ms.is_some()
        && constraint.max_duration_ms.is_none()
        && constraint.expires_after_ms.is_none()
        && constraint.not_before.is_none()
        && constraint.expires_at.is_none()
        && constraint.recurrence.is_none()
        && constraint.message_edit_window_ms.is_none()
        && constraint.message_redact_window_ms.is_none()
    {
        return Tri::from_bool(constraint.effect == GrantConstraintEffect::Allow);
    }
    if let Some(duration_ms) = constraint.max_session_duration_ms
        && !sessionless
    {
        let anchors = match operation.facts.session_budget.as_deref() {
            Some(arkret_models_collaboration::session_grants::SessionBudgetCheck::Current {
                operation: binding,
                started_at,
                checked_at,
                expires_at,
            }) => Some((&binding.account_id, started_at, checked_at, expires_at)),
            None => operation
                .facts
                .issuance_budget
                .as_ref()
                .map(|b| (&b.account, &b.started_at, &b.checked_at, &b.expires_at)),
            _ => None,
        };
        let budget = anchors
            .filter(|&(account, start, checked, expiry)| {
                operation.actor.as_account_id() == Some(account)
                    && start <= checked
                    && *checked <= now
                    && now < *expiry
            })
            .and_then(|(_, start, ..)| budget_deadline(*start, duration_ms))
            .map_or(Tri::Unknown, |end| Tri::from_bool(now < end));
        result = result.and(budget);
    }
    if let Some(duration_ms) = constraint.max_duration_ms {
        let accepted = grant.and_then(|id| operation.facts.grant_accepted_at.get(id));
        let budget = accepted
            .filter(|start| **start <= now)
            .and_then(|start| budget_deadline(*start, duration_ms))
            .map_or(Tri::Unknown, |deadline| Tri::from_bool(now < deadline));
        result = result.and(budget);
    }
    if let Some(not_before) = constraint.not_before {
        result = result.and(Tri::from_bool(latest >= not_before));
    }
    if let Some(expires_at) = constraint.expires_at {
        result = result.and(Tri::from_bool(earliest <= expires_at));
    }
    if let Some(recurrence) = constraint.recurrence.as_ref() {
        result = result.and(recurrence_matches(now, skew, recurrence));
    }
    let edit = constraint.message_edit_window_ms;
    let redact = constraint.message_redact_window_ms;
    let window = match action {
        CapabilityActionId::MESSAGE_REVISE_OWN => edit,
        CapabilityActionId::MESSAGE_REDACT_OWN => match (redact, edit) {
            (Some(window), _) => Some(window),
            (None, Some(window)) if constraint.redact_after_window_allowed != Some(true) => {
                Some(window)
            }
            _ => None,
        },
        _ => None,
    };
    if let Some(window_ms) = window {
        let within = match operation.facts.target_created_at {
            Some(created_at) => object_window_predicate(created_at, window_ms, now, skew),
            None => Tri::Unknown,
        };
        result = result.and(within);
    }
    result
}

const MAX_DURATION_MS: u64 = 9_007_199_254_740_991;

fn object_window_predicate(
    created_at: DateTime<Utc>,
    window_ms: u64,
    now: DateTime<Utc>,
    skew: TimeDelta,
) -> Tri {
    let deadline = (1..=MAX_DURATION_MS)
        .contains(&window_ms)
        .then(|| TimeDelta::try_milliseconds(window_ms as i64))
        .flatten()
        .and_then(|window| created_at.checked_add_signed(window))
        .zip(now.checked_sub_signed(skew));
    match deadline {
        Some((deadline, earliest)) => Tri::from_bool(earliest <= deadline),
        None => Tri::Unknown,
    }
}

/// Add a fixed elapsed millisecond duration within the IEEE-754 safe-integer range.
pub(crate) fn budget_deadline(start: DateTime<Utc>, duration_ms: u64) -> Option<DateTime<Utc>> {
    if duration_ms > MAX_DURATION_MS {
        return None;
    }
    let delta = TimeDelta::try_milliseconds(duration_ms as i64)?;
    start.checked_add_signed(delta)
}

fn parse_local_time(value: &str) -> Option<NaiveTime> {
    let bytes = value.as_bytes();
    let format = match bytes.len() {
        5 => "%H:%M",
        8 => "%H:%M:%S",
        _ => return None,
    };
    NaiveTime::parse_from_str(value, format).ok()
}

fn weekday_token(day: chrono::Weekday) -> GrantConstraintRecurrenceDay {
    match day {
        chrono::Weekday::Mon => GrantConstraintRecurrenceDay::Mon,
        chrono::Weekday::Tue => GrantConstraintRecurrenceDay::Tue,
        chrono::Weekday::Wed => GrantConstraintRecurrenceDay::Wed,
        chrono::Weekday::Thu => GrantConstraintRecurrenceDay::Thu,
        chrono::Weekday::Fri => GrantConstraintRecurrenceDay::Fri,
        chrono::Weekday::Sat => GrantConstraintRecurrenceDay::Sat,
        chrono::Weekday::Sun => GrantConstraintRecurrenceDay::Sun,
    }
}

/// A nonempty daily UTC interval needs no calendar, timezone transition or
/// external session facts to establish that it only narrows a child grant.
pub(crate) fn is_daily_utc_window(recurrence: &GrantConstraintRecurrence) -> bool {
    recurrence.extra.is_empty()
        && recurrence.days.is_empty()
        && matches!(
            recurrence.frequency,
            None | Some(GrantConstraintRecurrenceFrequency::Daily)
        )
        && matches!(recurrence.timezone.as_deref(), None | Some("UTC"))
        && recurrence
            .window_start
            .as_deref()
            .and_then(parse_local_time)
            .zip(recurrence.window_end.as_deref().and_then(parse_local_time))
            .is_some_and(|(start, end)| start != end)
}

/// `matches_recurrence` of §16.1: the tolerance interval
/// `[now - skew, now + skew]` overlaps one window instance. An instance
/// starts on a listed local day; a window crossing midnight ends on the next
/// local day. An unregistered frequency, an unknown timezone, a lone window
/// boundary, or a boundary that falls in a DST gap or overlap fails closed.
fn recurrence_matches(
    now: DateTime<Utc>,
    skew: TimeDelta,
    recurrence: &GrantConstraintRecurrence,
) -> Tri {
    if !recurrence.extra.is_empty() {
        return Tri::Unknown;
    }
    let frequency = recurrence
        .frequency
        .unwrap_or(GrantConstraintRecurrenceFrequency::Daily);
    match frequency {
        GrantConstraintRecurrenceFrequency::Daily => {}
        GrantConstraintRecurrenceFrequency::Weekly if !recurrence.days.is_empty() => {}
        _ => return Tri::Unknown,
    }
    let timezone: chrono_tz::Tz = match recurrence.timezone.as_deref() {
        None => chrono_tz::Tz::UTC,
        Some(name) => match name.parse() {
            Ok(timezone) => timezone,
            Err(_) => return Tri::Unknown,
        },
    };
    // `None` is the whole local day.
    let window = match (
        recurrence.window_start.as_deref(),
        recurrence.window_end.as_deref(),
    ) {
        (None, None) => None,
        (Some(start), Some(end)) => match (parse_local_time(start), parse_local_time(end)) {
            (Some(start), Some(end)) => Some((start, end)),
            _ => return Tri::Unknown,
        },
        _ => return Tri::Unknown,
    };
    let (Some(earliest), Some(latest)) =
        (now.checked_sub_signed(skew), now.checked_add_signed(skew))
    else {
        return Tri::Unknown;
    };
    let Some(first_day) = earliest.with_timezone(&timezone).date_naive().pred_opt() else {
        return Tri::Unknown;
    };
    let last_day = latest.with_timezone(&timezone).date_naive();
    let mut day = first_day;
    let mut result = Tri::No;
    while day <= last_day {
        let Some(next_day) = day.succ_opt() else {
            return result.or(Tri::Unknown);
        };
        let listed =
            recurrence.days.is_empty() || recurrence.days.contains(&weekday_token(day.weekday()));
        if listed {
            let (start, end, end_day) = match window {
                None => (NaiveTime::MIN, NaiveTime::MIN, next_day),
                Some((start, end)) if start <= end => (start, end, day),
                Some((start, end)) => (start, end, next_day),
            };
            let candidate = match (
                local_instant(&timezone, day, start),
                local_instant(&timezone, end_day, end),
            ) {
                // A resolved boundary can exclude a window without guessing
                // its missing or ambiguous other endpoint.
                (Some(start), _) if start > latest => Tri::No,
                (_, Some(end)) if earliest >= end => Tri::No,
                (Some(_), Some(_)) => Tri::Yes,
                _ => Tri::Unknown,
            };
            result = result.or(candidate);
            if result == Tri::Yes {
                return Tri::Yes;
            }
        }
        day = next_day;
    }
    result
}

fn local_instant(
    timezone: &chrono_tz::Tz,
    day: NaiveDate,
    time: NaiveTime,
) -> Option<DateTime<Utc>> {
    match timezone.from_local_datetime(&day.and_time(time)) {
        chrono::LocalResult::Single(instant) => Some(instant.with_timezone(&Utc)),
        _ => None,
    }
}

// ── field_access (§16.2) ────────────────────────────────────────────────

fn field_access_matches(
    operation: &AuthorizationOperation<'_>,
    constraint: &GrantConstraint,
) -> Tri {
    let (allow, deny, fields) = match operation.facts.read_fields.as_ref() {
        Some(fields) => (
            &constraint.allowed_read_fields,
            &constraint.denied_read_fields,
            match fields {
                ReadFieldSet::Unknown => None,
                ReadFieldSet::Paths(paths) => Some(paths),
            },
        ),
        None => (
            &constraint.allowed_write_fields,
            &constraint.denied_write_fields,
            operation.facts.write_fields.as_ref(),
        ),
    };
    if let Some(condition) = constraint.condition.as_ref() {
        if !condition.extra.is_empty() {
            return Tri::Unknown;
        }
        match condition_holds(operation, condition.kind) {
            Tri::Unknown => return Tri::Unknown,
            Tri::No => {
                return Tri::from_bool(constraint.effect == GrantConstraintEffect::Allow);
            }
            Tri::Yes => {}
        }
    }
    if constraint.effect == GrantConstraintEffect::Deny {
        if deny.is_empty() {
            return Tri::No;
        }
        return match fields {
            Some(fields) => Tri::from_bool(fields.iter().any(|field| path_listed(deny, field))),
            None => Tri::Unknown,
        };
    }
    if allow.is_empty() && deny.is_empty() {
        return Tri::Yes;
    }
    let Some(fields) = fields else {
        return Tri::Unknown;
    };
    Tri::from_bool(
        fields.iter().all(|field| {
            !path_listed(deny, field) && (allow.is_empty() || path_listed(allow, field))
        }),
    )
}

/// A field path is listed when an entry equals it or is one of its dotted
/// ancestors.
fn path_listed(entries: &[String], field: &str) -> bool {
    entries.iter().any(|entry| {
        field == entry
            || field
                .strip_prefix(entry.as_str())
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

/// Plaintext output duties of applicable field-access rules. The core profile
/// supplies no keyed digest parameters, so its hash fallback is omission.
#[derive(Default)]
pub struct SensitiveReadFields {
    paths: std::collections::BTreeMap<String, bool>,
}

impl SensitiveReadFields {
    pub fn include(
        &mut self,
        grant: &CapabilityGrant,
        op: &AuthorizationOperation<'_>,
        action: &str,
    ) {
        use arkret_models_collaboration::governance::grant_constraint::GrantConstraintSensitiveHandling;
        for rule in &grant.constraints {
            if rule.constraint_kind != GrantConstraintKind::FieldAccess
                || rule.effect != GrantConstraintEffect::Allow
                || (!rule.applies_to_actions.is_empty()
                    && !rule.applies_to_actions.iter().any(|a| a == action))
                || rule.sensitive_fields.is_empty()
            {
                continue;
            }
            let condition = rule.condition.as_ref().map_or(Tri::Yes, |c| {
                if c.extra.is_empty() {
                    condition_holds(op, c.kind)
                } else {
                    Tri::Unknown
                }
            });
            if condition == Tri::No {
                continue;
            }
            let redact = condition == Tri::Yes
                && rule.sensitive_handling == Some(GrantConstraintSensitiveHandling::Redact);
            for path in &rule.sensitive_fields {
                self.paths
                    .entry(path.clone())
                    .and_modify(|old| *old &= redact)
                    .or_insert(redact);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Paths carrying a disclosure obligation in this operation. A view with
    /// flattened fields can withhold a row whose aliases it cannot map.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.paths.keys().map(String::as_str)
    }

    /// Project one named object field before flattening it into a response.
    /// Nested restrictions apply inside serialized objects and arrays.
    pub fn project(&self, path: &str, value: &mut serde_json::Value) -> bool {
        let mut redact = None;
        for (listed, replace) in &self.paths {
            if path == listed
                || path
                    .strip_prefix(listed)
                    .is_some_and(|suffix| suffix.starts_with('.'))
            {
                redact = Some(redact.unwrap_or(true) && *replace);
            }
        }
        match redact {
            Some(false) => return false,
            Some(true) => {
                *value = serde_json::Value::String("[redacted]".to_owned());
                return true;
            }
            None => {}
        }
        match value {
            serde_json::Value::Object(fields) => {
                fields.retain(|name, item| self.project(&format!("{path}.{name}"), item))
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    self.project(path, item);
                }
            }
            _ => {}
        }
        true
    }
}

fn condition_holds(
    operation: &AuthorizationOperation<'_>,
    kind: GrantConstraintConditionKind,
) -> Tri {
    match kind {
        GrantConstraintConditionKind::Always => Tri::Yes,
        GrantConstraintConditionKind::Never => Tri::No,
        GrantConstraintConditionKind::ActorIsController => {
            match &operation.facts.realm_controller {
                Some((realm, actor))
                    if operation.target.kind == ResourceSelectorKind::Realm
                        && operation.target.realm_id.as_ref() == Some(realm) =>
                {
                    Tri::from_bool(actor == operation.actor)
                }
                _ => Tri::Unknown,
            }
        }
        GrantConstraintConditionKind::ObjectIsEncrypted
        | GrantConstraintConditionKind::ObjectIsUnencrypted => {
            match &operation.facts.message_encrypted {
                Some((realm, id, encrypted))
                    if operation.target.kind == ResourceSelectorKind::Message
                        && operation.target.realm_id.as_ref() == Some(realm)
                        && operation.target.message_id.as_ref() == Some(id) =>
                {
                    Tri::from_bool(
                        *encrypted == (kind == GrantConstraintConditionKind::ObjectIsEncrypted),
                    )
                }
                _ => Tri::Unknown,
            }
        }
        GrantConstraintConditionKind::ActorIsAssignee => match &operation.facts.strand_assignees {
            Some((realm, strand, assignees))
                if operation.target.kind == ResourceSelectorKind::Strand
                    && operation.target.realm_id.as_ref() == Some(realm)
                    && operation.target.strand_id.as_ref() == Some(strand) =>
            {
                Tri::from_bool(assignees.contains(operation.actor))
            }
            _ => Tri::Unknown,
        },
        GrantConstraintConditionKind::ObjectIsOwnedByActor => match &operation.facts.target_owner {
            Some(owner) => Tri::from_bool(owner == operation.actor),
            None => Tri::Unknown,
        },
    }
}

// ── kind_restriction (§5) and scope_limitation (§6) ─────────────────────

impl OperationFacts {
    fn selector_kind_name(target: &WireResourceSelector) -> Option<&'static str> {
        Some(match target.kind {
            ResourceSelectorKind::Space => "space",
            ResourceSelectorKind::Strand => "strand",
            ResourceSelectorKind::Message => "message",
            ResourceSelectorKind::Relation => "relation",
            ResourceSelectorKind::Event => "event",
            ResourceSelectorKind::Invite => "invite",
            ResourceSelectorKind::Blob => "blob",
            _ => return None,
        })
    }
}

fn object_kind(operation: &AuthorizationOperation<'_>) -> Option<String> {
    operation
        .facts
        .object_kind
        .clone()
        .or_else(|| {
            (operation.target.kind == ResourceSelectorKind::Object)
                .then(|| operation.target.object_kind.clone())
                .flatten()
        })
        .or_else(|| OperationFacts::selector_kind_name(operation.target).map(str::to_owned))
}

fn strand_id(operation: &AuthorizationOperation<'_>) -> Option<String> {
    operation
        .facts
        .strand_id
        .clone()
        .or_else(|| operation.target.strand_id.as_ref().map(ToString::to_string))
}

fn space_id(operation: &AuthorizationOperation<'_>) -> Option<String> {
    operation
        .facts
        .space_id
        .clone()
        .or_else(|| operation.target.space_id.as_ref().map(ToString::to_string))
}

/// An allow list restricts the operation's value: listed passes, unlisted or
/// unknown does not. An empty list does not restrict.
fn allow_list<T: AsRef<str>>(list: &[T], value: Option<&str>) -> Tri {
    if list.is_empty() {
        return Tri::Yes;
    }
    match value {
        Some(value) => Tri::from_bool(list.iter().any(|entry| entry.as_ref() == value)),
        None => Tri::Unknown,
    }
}

/// A deny list refuses a listed value; an unknown value may be listed.
fn deny_list<T: AsRef<str>>(list: &[T], value: Option<&str>) -> Tri {
    if list.is_empty() {
        return Tri::No;
    }
    match value {
        Some(value) => Tri::from_bool(list.iter().any(|entry| entry.as_ref() == value)),
        None => Tri::Unknown,
    }
}

/// A list that only restricts objects of one type: an operation on another
/// object type is outside its reach.
fn typed_allow_list<T: AsRef<str>>(list: &[T], applies: Option<bool>, value: Option<&str>) -> Tri {
    if list.is_empty() {
        return Tri::Yes;
    }
    match applies {
        Some(false) => Tri::Yes,
        Some(true) => allow_list(list, value),
        None => Tri::Unknown,
    }
}

fn typed_deny_list<T: AsRef<str>>(list: &[T], applies: Option<bool>, value: Option<&str>) -> Tri {
    if list.is_empty() {
        return Tri::No;
    }
    match applies {
        Some(false) => Tri::No,
        Some(true) => deny_list(list, value),
        None => Tri::Unknown,
    }
}

fn is_kind(operation: &AuthorizationOperation<'_>, kind: &str) -> Option<bool> {
    object_kind(operation).map(|object| object == kind)
}

fn facet_names(operation: &AuthorizationOperation<'_>) -> Option<Vec<String>> {
    operation.facts.facets.as_ref().map(|facets| {
        facets
            .iter()
            .filter_map(|facet| serde_json::to_value(facet).ok())
            .filter_map(|value| value.as_str().map(str::to_owned))
            .collect()
    })
}

fn facet_tokens(facets: &[Facet]) -> Vec<String> {
    facets
        .iter()
        .filter_map(|facet| serde_json::to_value(facet).ok())
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect()
}

/// `allowed_facets` admits a target declaring at least one listed facet;
/// `denied_facets` refuses a target declaring any listed facet
/// (`capabilities.md` §6.2).
fn facets_admitted(allowed: &[Facet], operation: &AuthorizationOperation<'_>) -> Tri {
    if allowed.is_empty() {
        return Tri::Yes;
    }
    let allowed = facet_tokens(allowed);
    match facet_names(operation) {
        Some(declared) => Tri::from_bool(declared.iter().any(|facet| allowed.contains(facet))),
        None => Tri::Unknown,
    }
}

fn facets_denied(denied: &[Facet], operation: &AuthorizationOperation<'_>) -> Tri {
    if denied.is_empty() {
        return Tri::No;
    }
    let denied = facet_tokens(denied);
    match facet_names(operation) {
        Some(declared) => Tri::from_bool(declared.iter().any(|facet| denied.contains(facet))),
        None => Tri::Unknown,
    }
}

fn kind_restriction_admits(
    operation: &AuthorizationOperation<'_>,
    constraint: &GrantConstraint,
) -> Tri {
    let object = object_kind(operation);
    let space = operation.facts.space_kind.clone();
    allow_list(&constraint.allowed_object_kinds, object.as_deref())
        .and(typed_allow_list(
            &constraint.allowed_space_kinds,
            is_kind(operation, "space"),
            space.as_deref(),
        ))
        .and(facets_admitted(&constraint.allowed_facets, operation))
        .and(negate(kind_restriction_denied(operation, constraint)))
}

fn kind_restriction_denied(
    operation: &AuthorizationOperation<'_>,
    constraint: &GrantConstraint,
) -> Tri {
    let object = object_kind(operation);
    let space = operation.facts.space_kind.clone();
    deny_list(&constraint.denied_object_kinds, object.as_deref())
        .or(typed_deny_list(
            &constraint.denied_space_kinds,
            is_kind(operation, "space"),
            space.as_deref(),
        ))
        .or(facets_denied(&constraint.denied_facets, operation))
}

fn negate(value: Tri) -> Tri {
    match value {
        Tri::Yes => Tri::No,
        Tri::No => Tri::Yes,
        Tri::Unknown => Tri::Unknown,
    }
}

/// The fields this Station has no operation input for: an operation never
/// carries a presign purpose, an egress endpoint, a data label or an Applet
/// interop session, so a constraint naming them cannot be decided.
fn scope_limitation_undecidable(constraint: &GrantConstraint) -> bool {
    constraint.blob_presign_scope.is_some()
        || !constraint.allowed_endpoints.is_empty()
        || !constraint.allowed_data_labels.is_empty()
        || !constraint.allowed_session_ids.is_empty()
}

fn scope_limitation_admits(
    operation: &AuthorizationOperation<'_>,
    constraint: &GrantConstraint,
) -> Tri {
    if scope_limitation_undecidable(constraint) {
        return Tri::Unknown;
    }
    allow_list(
        &constraint.allowed_strand_ids,
        strand_id(operation).as_deref(),
    )
    .and(allow_list(
        &constraint.allowed_space_ids,
        space_id(operation).as_deref(),
    ))
    .and(allow_list(
        &constraint.allowed_from_container_refs,
        operation.facts.from_container_id.as_deref(),
    ))
    .and(allow_list(
        &constraint.allowed_to_container_refs,
        operation.facts.to_container_id.as_deref(),
    ))
    .and(allow_list(
        &constraint.allowed_tracks,
        operation.facts.track.as_deref(),
    ))
    .and(negate(scope_limitation_denied(operation, constraint)))
}

fn scope_limitation_denied(
    operation: &AuthorizationOperation<'_>,
    constraint: &GrantConstraint,
) -> Tri {
    deny_list(
        &constraint.denied_strand_ids,
        strand_id(operation).as_deref(),
    )
    .or(deny_list(
        &constraint.denied_space_ids,
        space_id(operation).as_deref(),
    ))
    .or(deny_list(
        &constraint.denied_tracks,
        operation.facts.track.as_deref(),
    ))
}

/// A `deny` constraint of `kind_restriction` or `scope_limitation` matches
/// exactly when the operation falls in one of its `denied_*` lists; its
/// `allowed_*` lists carry no refusal meaning (§16.2 by analogy: an empty
/// deny set matches nothing).
fn denied_lists_touched(
    operation: &AuthorizationOperation<'_>,
    constraint: &GrantConstraint,
) -> Tri {
    match constraint.constraint_kind {
        GrantConstraintKind::KindRestriction => kind_restriction_denied(operation, constraint),
        GrantConstraintKind::ScopeLimitation => {
            if scope_limitation_undecidable(constraint) {
                Tri::Unknown
            } else {
                scope_limitation_denied(operation, constraint)
            }
        }
        _ => Tri::Unknown,
    }
}

// ── quota (§8.1) ────────────────────────────────────────────────────────

/// The canonical key of one constraint inside its grant: its
/// `constraint_id`, or the SHA-256 of its canonical JSON.
pub fn constraint_key(constraint: &GrantConstraint) -> Option<String> {
    constraint.validate_identifiers().ok()?;
    if let Some(id) = constraint.constraint_id.as_ref() {
        return Some(format!("id:{id}"));
    }
    let bytes = arkret_canonical::canonical_json_bytes(constraint).ok()?;
    Some(format!("sha256:{}", arkret_canonical::sha256_digest(bytes)))
}

fn quota_reservation(
    operation: &AuthorizationOperation<'_>,
    grant: &CapabilityGrant,
    constraint: &GrantConstraint,
) -> Option<QuotaReservation> {
    let max_operation_count = constraint.max_operation_count?;
    let period_ms = constraint.period_ms?;
    if !(1..=MAX_DURATION_MS).contains(&period_ms) {
        return None;
    }
    let period_ms = period_ms as i64;
    if constraint
        .burst_operation_count
        .is_some_and(|burst_operation_count| burst_operation_count == 0)
    {
        return None;
    }
    let actor = operation.actor.to_string();
    let realm = || operation.target.realm_id.as_ref().map(ToString::to_string);
    let key = match constraint.constraint_scope? {
        GrantConstraintScope::PerActor => vec!["per_actor".to_owned(), actor],
        GrantConstraintScope::PerRealm => vec!["per_realm".to_owned(), actor, realm()?],
        GrantConstraintScope::PerSpace => {
            vec![
                "per_space".to_owned(),
                actor,
                realm()?,
                space_id(operation)?,
            ]
        }
        GrantConstraintScope::Global => vec!["global".to_owned(), actor],
    };
    let counter_key = serde_json::to_string(&key).ok()?;
    let verification_ms = operation.at.timestamp_millis();
    Some(QuotaReservation {
        grant_id: grant.id.clone(),
        constraint_key: constraint_key(constraint)?,
        counter_key,
        window_id: verification_ms.div_euclid(period_ms),
        max_operation_count,
        period_ms,
        burst_operation_count: constraint.burst_operation_count,
        verification_ms,
    })
}

// ── registry required_constraints ───────────────────────────────────────

/// Whether `grant` declares every `required_constraints` shorthand of
/// `action`'s registry row (`capability-action-registry.json`
/// `registry_rules`). An action missing from the registry has no row to
/// satisfy and fails closed.
fn required_constraints_declared(
    operation: &AuthorizationOperation<'_>,
    action: &str,
    grant: &CapabilityGrant,
) -> bool {
    let covering = grant
        .resources
        .iter()
        .filter(|resource| resource_selector_covers(resource, operation.target))
        .collect::<Vec<_>>();
    action_requirements_declared(action, &covering, &grant.constraints)
}

/// Check the registered declarations before accepting a typed grant. This is
/// the same contract used when exercising it, over its complete resource set.
/// It does not replace issuer, validity-window or operation-specific checks.
pub fn capability_grant_action_requirements_declared(
    action: &str,
    resources: &[WireResourceSelector],
    constraints: &[GrantConstraint],
) -> bool {
    let resources = resources.iter().collect::<Vec<_>>();
    action_requirements_declared(action, &resources, constraints)
}

fn action_requirements_declared(
    action: &str,
    resources: &[&WireResourceSelector],
    constraints: &[GrantConstraint],
) -> bool {
    let Some(descriptor) = arkret_schema::capability_action(action) else {
        return false;
    };
    descriptor
        .required_constraints
        .iter()
        .all(|shorthand| match *shorthand {
            // §14.2: no declared window is an unbounded window.
            "message_edit_window_ms" | "message_redact_window_ms" => true,
            "expires_at" => capability_constraints_expires_at(constraints).is_some(),
            "allowed_strand_ids" => {
                constraint_declares_for_action(constraints, action, shorthand)
                    || all_resources_narrowed(resources, |resource| {
                        resource.kind == ResourceSelectorKind::Strand
                            && resource.strand_id.is_some()
                    })
            }
            other => constraint_declares_for_action(constraints, action, other),
        })
}

/// An unrelated action, refusal effect or different family cannot declare
/// the required allow member. The family map is capabilities.md section 6.
fn constraint_declares_for_action(
    constraints: &[GrantConstraint],
    action: &str,
    shorthand: &str,
) -> bool {
    constraints
        .iter()
        .filter(|constraint| constraint.effect == GrantConstraintEffect::Allow)
        .filter(|constraint| {
            constraint.applies_to_actions.is_empty()
                || constraint
                    .applies_to_actions
                    .iter()
                    .any(|governed| governed == action)
        })
        .any(|constraint| {
            use GrantConstraintKind as Kind;
            use GrantConstraintSubkind as Subkind;
            match shorthand {
                "allowed_write_fields" => {
                    constraint.constraint_kind == Kind::FieldAccess
                        && !constraint.allowed_write_fields.is_empty()
                }
                "allowed_strand_ids" => {
                    constraint.constraint_kind == Kind::ScopeLimitation
                        && !constraint.allowed_strand_ids.is_empty()
                }
                "allowed_space_kinds" => {
                    constraint.constraint_kind == Kind::KindRestriction
                        && !constraint.allowed_space_kinds.is_empty()
                }
                "blob_presign_scope" => {
                    constraint.constraint_kind == Kind::ScopeLimitation
                        && constraint.blob_presign_scope.is_some()
                }
                "blob_max_bytes" | "blob_presign_max_ttl_ms" => {
                    constraint.constraint_kind == Kind::Quota
                        && constraint.constraint_subkind == Some(Subkind::Resource)
                        && match shorthand {
                            "blob_max_bytes" => constraint.blob_max_bytes.is_some(),
                            _ => constraint.blob_presign_max_ttl_ms.is_some(),
                        }
                }
                "max_operation_count" | "period_ms" | "constraint_scope" => {
                    constraint.constraint_kind == Kind::Quota
                        && constraint.constraint_subkind == Some(Subkind::Rate)
                        && match shorthand {
                            "max_operation_count" => constraint.max_operation_count.is_some(),
                            "period_ms" => constraint.period_ms.is_some(),
                            _ => constraint.constraint_scope.is_some(),
                        }
                }
                "applet_id"
                | "executed_by"
                | "registration_epoch"
                | "ghost_external_namespace"
                | "allowed_channel_bindings"
                | "ghost_lookup_namespaces" => {
                    constraint.constraint_kind == Kind::AuthorityControl
                        && constraint.constraint_subkind == Some(Subkind::AppletAuthority)
                        && match shorthand {
                            "applet_id" => constraint.applet_id.is_some(),
                            "executed_by" => constraint.executed_by.is_some(),
                            "registration_epoch" => constraint.registration_epoch.is_some(),
                            "allowed_channel_bindings" => {
                                constraint.allowed_channel_bindings.is_some()
                            }
                            "ghost_lookup_namespaces" => {
                                constraint.ghost_lookup_namespaces.is_some()
                            }
                            _ => constraint.ghost_external_namespace.is_some(),
                        }
                }
                "approval_required" => {
                    constraint.constraint_kind == Kind::ClaimBased
                        && constraint.constraint_subkind == Some(Subkind::Approval)
                        && constraint.approval_required.is_some()
                }
                _ => false,
            }
        })
}

fn all_resources_narrowed(
    resources: &[&WireResourceSelector],
    narrowed: impl Fn(&WireResourceSelector) -> bool,
) -> bool {
    !resources.is_empty() && resources.iter().all(|resource| narrowed(resource))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod constraint_ceiling_tests;

pub fn capability_grant_expires_at(grant: &CapabilityGrant) -> Option<DateTime<Utc>> {
    capability_constraints_expires_at(&grant.constraints)
}

/// Only an independent global allow window bounds the grant itself
/// (capabilities.md section 6.1); per-action and recurring windows do not.
pub fn capability_constraints_expires_at(constraints: &[GrantConstraint]) -> Option<DateTime<Utc>> {
    constraints
        .iter()
        .filter(|constraint| {
            constraint.constraint_kind == GrantConstraintKind::Temporal
                && constraint.effect == GrantConstraintEffect::Allow
                && constraint.applies_to_actions.is_empty()
                && constraint.recurrence.is_none()
        })
        .filter_map(|constraint| constraint.expires_at)
        .min()
}

/// Bound a short signed authorization observation before any temporal boundary.
/// Include both physical boundaries and the evaluator's tolerance boundaries;
/// a receipt must never turn a recurring permission into a longer lease.
pub fn capability_grant_temporal_horizon(
    grant: &CapabilityGrant,
    at: DateTime<Utc>,
    horizon: DateTime<Utc>,
) -> DateTime<Utc> {
    let mut limit = horizon;
    let skew = temporal_skew();
    let mut include = |boundary: DateTime<Utc>| {
        for candidate in [
            Some(boundary),
            boundary.checked_sub_signed(skew),
            boundary.checked_add_signed(skew),
        ]
        .into_iter()
        .flatten()
        {
            if candidate > at && candidate < limit {
                limit = candidate;
            }
        }
    };
    for constraint in &grant.constraints {
        if constraint.constraint_kind != GrantConstraintKind::Temporal {
            continue;
        }
        // This horizon has neither original acceptance nor issuer session evidence.
        if constraint.max_duration_ms.is_some() || constraint.max_session_duration_ms.is_some() {
            return at;
        }
        for boundary in [constraint.not_before, constraint.expires_at]
            .into_iter()
            .flatten()
        {
            include(boundary);
        }
        let Some(recurrence) = &constraint.recurrence else {
            continue;
        };
        let timezone: chrono_tz::Tz = match recurrence.timezone.as_deref().unwrap_or("UTC").parse()
        {
            Ok(value) => value,
            Err(_) => return at,
        };
        let window = match (
            recurrence.window_start.as_deref(),
            recurrence.window_end.as_deref(),
        ) {
            (None, None) => None,
            (Some(start), Some(end)) => match (parse_local_time(start), parse_local_time(end)) {
                (Some(start), Some(end)) => Some((start, end)),
                _ => return at,
            },
            _ => return at,
        };
        let (Some(earliest), Some(latest)) = (
            at.checked_sub_signed(skew),
            horizon.checked_add_signed(skew),
        ) else {
            return at;
        };
        let Some(mut day) = earliest.with_timezone(&timezone).date_naive().pred_opt() else {
            return at;
        };
        let last = latest.with_timezone(&timezone).date_naive();
        while day <= last {
            let Some(next) = day.succ_opt() else {
                return at;
            };
            if recurrence.days.is_empty() || recurrence.days.contains(&weekday_token(day.weekday()))
            {
                let (start, end, end_day) = match window {
                    None => (NaiveTime::MIN, NaiveTime::MIN, next),
                    Some((start, end)) => (start, end, if start <= end { day } else { next }),
                };
                for boundary in [
                    local_instant(&timezone, day, start),
                    local_instant(&timezone, end_day, end),
                ] {
                    let Some(boundary) = boundary else {
                        return at;
                    };
                    include(boundary);
                }
            }
            day = next;
        }
    }
    limit
}

/// Whether resource selector `parent` covers `child`: the same kind with every
/// identifying member of `parent` equal in `child`, or a Realm selector over a
/// Realm-contained resource of the same Realm. The `*` selector covers nothing.
pub fn resource_selector_covers(
    parent: &WireResourceSelector,
    child: &WireResourceSelector,
) -> bool {
    use arkret_wire::ResourceSelectorKind;
    if matches!(
        parent.kind,
        ResourceSelectorKind::RealmActor | ResourceSelectorKind::RealmGhost
    ) || matches!(
        child.kind,
        ResourceSelectorKind::RealmActor | ResourceSelectorKind::RealmGhost
    ) {
        return parent.validate().is_ok() && child.validate().is_ok() && parent == child;
    }
    if parent.kind == ResourceSelectorKind::All {
        return false;
    }
    let Ok(serde_json::Value::Object(parent_value)) = serde_json::to_value(parent) else {
        return false;
    };
    let Ok(serde_json::Value::Object(child_value)) = serde_json::to_value(child) else {
        return false;
    };
    let same_kind = parent.kind == child.kind;
    let realm_parent = parent.kind == ResourceSelectorKind::Realm
        && matches!(
            child.kind,
            ResourceSelectorKind::Realm
                | ResourceSelectorKind::Space
                | ResourceSelectorKind::Strand
                | ResourceSelectorKind::Message
                | ResourceSelectorKind::Object
                | ResourceSelectorKind::Relation
                | ResourceSelectorKind::Event
                | ResourceSelectorKind::Policy
                | ResourceSelectorKind::Invite
                | ResourceSelectorKind::ReadCursor
                | ResourceSelectorKind::Blob
        );
    if !same_kind && !realm_parent {
        return false;
    }
    if let Some(parent_realm) = parent_value.get("realm_id")
        && child_value.get("realm_id") != Some(parent_realm)
    {
        return false;
    }
    if realm_parent {
        return true;
    }
    parent_value.iter().all(|(key, value)| {
        matches!(key.as_str(), "kind" | "match_scope" | "realm_id")
            || child_value.get(key) == Some(value)
    })
}
