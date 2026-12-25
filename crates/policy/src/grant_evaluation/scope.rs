use super::*;

pub(super) fn facets_denied(denied: &[Facet], operation: &AuthorizationOperation<'_>) -> Tri {
    if denied.is_empty() {
        return Tri::No;
    }
    let denied = facet_tokens(denied);
    match facet_names(operation) {
        Some(declared) => Tri::from_bool(declared.iter().any(|facet| denied.contains(facet))),
        None => Tri::Unknown,
    }
}

pub(super) fn kind_restriction_admits(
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

pub(super) fn kind_restriction_denied(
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

pub(super) fn negate(value: Tri) -> Tri {
    match value {
        Tri::Yes => Tri::No,
        Tri::No => Tri::Yes,
        Tri::Unknown => Tri::Unknown,
    }
}

/// The fields this Station has no operation input for: an operation never
/// carries a presign purpose, an egress endpoint, a data label or an Applet
/// interop session, so a constraint naming them cannot be decided.
pub(super) fn scope_limitation_undecidable(constraint: &GrantConstraint) -> bool {
    constraint.blob_presign_scope.is_some()
        || !constraint.allowed_endpoints.is_empty()
        || !constraint.allowed_data_labels.is_empty()
        || !constraint.allowed_session_chain_handles.is_empty()
}

pub(super) fn scope_limitation_admits(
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

pub(super) fn scope_limitation_denied(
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
pub(super) fn denied_lists_touched(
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
/// `constraint_key`, or the SHA-256 of its canonical JSON.
pub fn constraint_key(constraint: &GrantConstraint) -> Option<String> {
    constraint.validate_identifiers().ok()?;
    if let Some(id) = constraint.constraint_key.as_ref() {
        return Some(format!("id:{id}"));
    }
    let bytes = arkret_canonical::canonical_json_bytes(constraint).ok()?;
    Some(format!("sha256:{}", arkret_canonical::sha256_digest(bytes)))
}

pub(super) fn quota_reservation(
    operation: &AuthorizationOperation<'_>,
    grant: &CapabilityGrant,
    constraint: &GrantConstraint,
) -> Option<QuotaReservation> {
    let max_operation_count = constraint.max_operation_count.filter(|n| *n > 0)?;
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
    let verification_ms = operation.at.as_millisecond();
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
pub(super) fn required_constraints_declared(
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

pub(super) fn action_requirements_declared(
    action: &str,
    resources: &[&WireResourceSelector],
    constraints: &[GrantConstraint],
) -> bool {
    let Some(descriptor) = arkret_wire::registry_descriptors::capability_action(action) else {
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
pub(super) fn constraint_declares_for_action(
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

pub(super) fn all_resources_narrowed(
    resources: &[&WireResourceSelector],
    narrowed: impl Fn(&WireResourceSelector) -> bool,
) -> bool {
    !resources.is_empty() && resources.iter().all(|resource| narrowed(resource))
}

pub fn capability_grant_expires_at(grant: &CapabilityGrant) -> Option<Timestamp> {
    capability_constraints_expires_at(&grant.constraints)
}

/// Only an independent global allow window bounds the grant itself
/// (capabilities.md section 6.1); per-action and recurring windows do not.
pub fn capability_constraints_expires_at(constraints: &[GrantConstraint]) -> Option<Timestamp> {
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
    at: Timestamp,
    horizon: Timestamp,
) -> Timestamp {
    let mut limit = horizon;
    let skew = temporal_skew();
    let mut include = |boundary: Timestamp, start: bool| {
        for candidate in [
            Some(boundary),
            if start {
                boundary.checked_sub(skew)
            } else {
                None
            },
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
        if let Some(start) = constraint.not_before {
            include(start, true);
        }
        if let Some(end) = constraint.expires_at {
            include(end, false);
        }
        let Some(recurrence) = &constraint.recurrence else {
            continue;
        };
        let Some(timezone) = IanaTimeZone::parse(recurrence.timezone.as_deref().unwrap_or("UTC"))
        else {
            return at;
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
        let (Some(earliest), Some(latest)) = (at.checked_sub(skew), horizon.checked_add(skew))
        else {
            return at;
        };
        let Some(mut day) = timezone
            .local_datetime(earliest)
            .and_then(|local| local.date().yesterday().ok())
        else {
            return at;
        };
        let Some(last) = timezone.local_datetime(latest).map(|local| local.date()) else {
            return at;
        };
        while day <= last {
            let Some(next) = day.tomorrow().ok() else {
                return at;
            };
            if recurrence.days.is_empty() || recurrence.days.contains(&weekday_token(day.weekday()))
            {
                let (start, end, end_day) = match window {
                    None => (Time::MIN, Time::MIN, next),
                    Some((start, end)) => (start, end, if start <= end { day } else { next }),
                };
                for (boundary, is_start) in [
                    (local_instant(&timezone, day, start), true),
                    (local_instant(&timezone, end_day, end), false),
                ] {
                    let Some(boundary) = boundary else {
                        return at;
                    };
                    include(boundary, is_start);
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
    if parent.validate().is_err() || child.validate().is_err() {
        return false;
    }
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
        matches!(key.as_str(), "kind" | "realm_id")
            || (key == "space_id"
                && parent.kind == ResourceSelectorKind::Space
                && value == "*"
                && child.space_id.is_some())
            || child_value.get(key) == Some(value)
    })
}
