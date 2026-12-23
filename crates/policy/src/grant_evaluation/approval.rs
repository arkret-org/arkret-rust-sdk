use super::*;

pub(super) fn approval_discharged(
    grant: &CapabilityGrant,
    constraint: &GrantConstraint,
    action: &str,
    approvals: &[VerifiedGrantApproval],
) -> bool {
    if constraint.constraint_kind != GrantConstraintKind::ClaimBased
        || !matches!(
            constraint.constraint_subkind,
            Some(GrantConstraintSubkind::Approval)
        )
        || !constraint.extensions.is_empty()
        || constraint.condition.is_some()
        || !approval_only_constraint(constraint)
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
    if constraint.approval_required != Some(true) {
        return true;
    }
    // The supplied proof represents a verified quorum at the authority cut.
    // Even a trusted proof cannot expand a grant's declared roster.
    let roster = constraint
        .approval_principal_ids
        .iter()
        .collect::<std::collections::BTreeSet<_>>();
    if constraint
        .approval_threshold
        .unwrap_or_default()
        .required_votes(roster.len() as u64)
        .is_none()
    {
        return false;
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
pub(super) fn approval_only_constraint(constraint: &GrantConstraint) -> bool {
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
                | "applies_to_actions"
                | "approval_required"
                | "approval_principal_ids"
                | "approval_relation"
                | "approval_threshold"
                | "timeout_ms"
        )
    })
}

/// The reservations `grant` owes when it alone allows `operation` under
/// `action`, or `None` when it does not.
pub(super) fn grant_allows(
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

pub(super) enum Allow {
    Holds,
    Fails,
    Owes(QuotaReservation),
}

/// A matcher result: the operation is inside what the constraint describes,
/// outside it, or the operation does not carry what the matcher needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    pub(super) fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::Yes,
        }
    }

    pub(super) fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::No,
        }
    }

    pub(super) fn from_bool(value: bool) -> Self {
        if value { Self::Yes } else { Self::No }
    }
}

pub(super) fn judge_allow(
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
pub(super) fn constraint_matches(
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
pub(super) fn admits(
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
            if action != arkret_wire::ServiceOperationId::SELF_BLOB_COMMAND_UPLOAD_V1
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
pub(super) fn constraint_is_evaluable(constraint: &GrantConstraint) -> bool {
    if !constraint.extensions.is_empty() {
        return false;
    }
    if canonical_evaluation_class(constraint).is_none() {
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
        | (GrantConstraintKind::AuthorityControl, Some(GrantConstraintSubkind::AppletAuthority)) => {
            true
        }
        (GrantConstraintKind::Quota, Some(GrantConstraintSubkind::Rate)) => {
            let mut supported =
                GrantConstraint::new(GrantConstraintKind::Quota, GrantConstraintEffect::Allow);
            supported
                .constraint_id
                .clone_from(&constraint.constraint_id);
            supported.constraint_subkind = Some(GrantConstraintSubkind::Rate);
            supported
                .applies_to_actions
                .clone_from(&constraint.applies_to_actions);
            supported.max_operation_count = constraint.max_operation_count;
            supported.burst_operation_count = constraint.burst_operation_count;
            supported.period_ms = constraint.period_ms;
            supported.constraint_scope = constraint.constraint_scope;
            &supported == constraint
        }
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
pub(super) fn canonical_evaluation_class(constraint: &GrantConstraint) -> Option<EvaluationClass> {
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
            (Kind::ClaimBased, Some(Subkind::Claim | Subkind::Approval)) => {
                EvaluationClass::External
            }
            (Kind::Confidentiality, Some(Subkind::Visibility)) => EvaluationClass::RealmState,
            // Encryption may require scope facts. Never cache an unverified branch as stateless.
            (Kind::Confidentiality, Some(Subkind::Encryption)) => EvaluationClass::RealmState,
            _ => return None,
        },
    )
}

// ── temporal (§16.1) ────────────────────────────────────────────────────

pub(super) fn temporal_skew() -> SignedDuration {
    let descriptor = arkret_identifiers::protocol_time_tolerance_scenario_descriptor(
        arkret_identifiers::ProtocolTimeToleranceScenario::TemporalConstraint,
    );
    SignedDuration::from_millis(descriptor.tolerance_ms())
}

pub(super) fn temporal_matches(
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
    let (Some(earliest), Some(latest)) = (now.checked_sub(skew), now.checked_add(skew)) else {
        return Tri::Unknown;
    };
    let mut result = Tri::Yes;
    let sessionless = operation.facts.issuance_budget.is_none()
        && operation.facts.session_anchor_at.is_none()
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
        // An issuer's pushed timestamp is usable only for the read-only
        // preflight whose decision is checked again by that issuer under lock.
        let observed = match (
            operation.facts.session_anchor_at,
            operation.facts.issuance_budget.as_ref(),
            operation.facts.issuer_time,
        ) {
            (Some(start), None, Some((cut, interval))) if cut == now => Some((start, interval)),
            (None, Some(b), None)
                if operation.actor.as_account_id() == Some(&b.account)
                    && b.started_at <= b.checked_at
                    && b.checked_at < b.expires_at =>
            {
                arkret_models_kernel::session_grants::IssuerTimeInterval::synchronized(
                    b.checked_at,
                    0,
                )
                .map(|observation| (b.started_at, observation))
            }
            _ => None,
        };
        let budget = observed
            .and_then(|(start, observed)| {
                let end = budget_deadline(start, duration_ms)?;
                observed.within(start, end)
            })
            .map_or(Tri::Unknown, Tri::from_bool);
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

pub(super) const MAX_DURATION_MS: u64 = 9_007_199_254_740_991;

pub(super) fn object_window_predicate(
    created_at: Timestamp,
    window_ms: u64,
    now: Timestamp,
    skew: SignedDuration,
) -> Tri {
    let deadline = (1..=MAX_DURATION_MS)
        .contains(&window_ms)
        .then(|| Some(SignedDuration::from_millis(window_ms as i64)))
        .flatten()
        .and_then(|window| created_at.checked_add(window))
        .zip(now.checked_sub(skew));
    match deadline {
        Some((deadline, earliest)) => Tri::from_bool(earliest <= deadline),
        None => Tri::Unknown,
    }
}
