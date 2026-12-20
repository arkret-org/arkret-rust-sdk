use super::*;

/// Add a fixed elapsed millisecond duration within the IEEE-754 safe-integer range.
pub(crate) fn budget_deadline(start: Timestamp, duration_ms: u64) -> Option<Timestamp> {
    if duration_ms > MAX_DURATION_MS {
        return None;
    }
    let delta = Some(SignedDuration::from_millis(duration_ms as i64))?;
    start.checked_add(delta)
}

pub(super) fn parse_local_time(value: &str) -> Option<Time> {
    let bytes = value.as_bytes();
    let format = match bytes.len() {
        5 => "%H:%M",
        8 => "%H:%M:%S",
        _ => return None,
    };
    Time::strptime(format, value).ok()
}

pub(super) fn weekday_token(day: jiff::civil::Weekday) -> GrantConstraintRecurrenceDay {
    match day {
        jiff::civil::Weekday::Monday => GrantConstraintRecurrenceDay::Mon,
        jiff::civil::Weekday::Tuesday => GrantConstraintRecurrenceDay::Tue,
        jiff::civil::Weekday::Wednesday => GrantConstraintRecurrenceDay::Wed,
        jiff::civil::Weekday::Thursday => GrantConstraintRecurrenceDay::Thu,
        jiff::civil::Weekday::Friday => GrantConstraintRecurrenceDay::Fri,
        jiff::civil::Weekday::Saturday => GrantConstraintRecurrenceDay::Sat,
        jiff::civil::Weekday::Sunday => GrantConstraintRecurrenceDay::Sun,
    }
}

/// A nonempty daily UTC interval needs no calendar, timezone transition or
/// external session facts to establish that it only narrows a child grant.
pub(crate) fn is_daily_utc_window(recurrence: &GrantConstraintRecurrence) -> bool {
    recurrence.days.is_empty()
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
pub(super) fn recurrence_matches(
    now: Timestamp,
    skew: SignedDuration,
    recurrence: &GrantConstraintRecurrence,
) -> Tri {
    let frequency = recurrence
        .frequency
        .unwrap_or(GrantConstraintRecurrenceFrequency::Daily);
    match frequency {
        GrantConstraintRecurrenceFrequency::Daily => {}
        GrantConstraintRecurrenceFrequency::Weekly if !recurrence.days.is_empty() => {}
        _ => return Tri::Unknown,
    }
    let Some(timezone) = IanaTimeZone::parse(recurrence.timezone.as_deref().unwrap_or("UTC"))
    else {
        return Tri::Unknown;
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
    let (Some(earliest), Some(latest)) = (now.checked_sub(skew), now.checked_add(skew)) else {
        return Tri::Unknown;
    };
    let Some(first_day) = timezone
        .local_datetime(earliest)
        .and_then(|local| local.date().yesterday().ok())
    else {
        return Tri::Unknown;
    };
    let Some(last_day) = timezone.local_datetime(latest).map(|local| local.date()) else {
        return Tri::Unknown;
    };
    let mut day = first_day;
    let mut result = Tri::No;
    while day <= last_day {
        let Some(next_day) = day.tomorrow().ok() else {
            return result.or(Tri::Unknown);
        };
        let listed =
            recurrence.days.is_empty() || recurrence.days.contains(&weekday_token(day.weekday()));
        if listed {
            let (start, end, end_day) = match window {
                None => (Time::MIN, Time::MIN, next_day),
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

pub(super) fn local_instant(timezone: &IanaTimeZone, day: Date, time: Time) -> Option<Timestamp> {
    timezone.resolve_unambiguous(day.to_datetime(time))
}

// ── field_access (§16.2) ────────────────────────────────────────────────

pub(super) fn field_access_matches(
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
pub(super) fn path_listed(entries: &[String], field: &str) -> bool {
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
    pub(super) paths: std::collections::BTreeMap<String, bool>,
}

impl SensitiveReadFields {
    pub fn include(
        &mut self,
        grant: &CapabilityGrant,
        op: &AuthorizationOperation<'_>,
        action: &str,
    ) {
        use arkret_models_kernel::governance::grant_constraint::GrantConstraintSensitiveHandling;
        for rule in &grant.constraints {
            if rule.constraint_kind != GrantConstraintKind::FieldAccess
                || rule.effect != GrantConstraintEffect::Allow
                || (!rule.applies_to_actions.is_empty()
                    && !rule.applies_to_actions.iter().any(|a| a == action))
                || rule.sensitive_fields.is_empty()
            {
                continue;
            }
            let condition = rule
                .condition
                .as_ref()
                .map_or(Tri::Yes, |c| condition_holds(op, c.kind));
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

pub(super) fn condition_holds(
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
    pub(super) fn selector_kind_name(target: &WireResourceSelector) -> Option<&'static str> {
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

pub(super) fn object_kind(operation: &AuthorizationOperation<'_>) -> Option<String> {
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

pub(super) fn strand_id(operation: &AuthorizationOperation<'_>) -> Option<String> {
    operation
        .facts
        .strand_id
        .clone()
        .or_else(|| operation.target.strand_id.as_ref().map(ToString::to_string))
}

pub(super) fn space_id(operation: &AuthorizationOperation<'_>) -> Option<String> {
    operation
        .facts
        .space_id
        .clone()
        .or_else(|| operation.target.space_id.as_ref().map(ToString::to_string))
}

/// An allow list restricts the operation's value: listed passes, unlisted or
/// unknown does not. An empty list does not restrict.
pub(super) fn allow_list<T: AsRef<str>>(list: &[T], value: Option<&str>) -> Tri {
    if list.is_empty() {
        return Tri::Yes;
    }
    match value {
        Some(value) => Tri::from_bool(list.iter().any(|entry| entry.as_ref() == value)),
        None => Tri::Unknown,
    }
}

/// A deny list refuses a listed value; an unknown value may be listed.
pub(super) fn deny_list<T: AsRef<str>>(list: &[T], value: Option<&str>) -> Tri {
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
pub(super) fn typed_allow_list<T: AsRef<str>>(
    list: &[T],
    applies: Option<bool>,
    value: Option<&str>,
) -> Tri {
    if list.is_empty() {
        return Tri::Yes;
    }
    match applies {
        Some(false) => Tri::Yes,
        Some(true) => allow_list(list, value),
        None => Tri::Unknown,
    }
}

pub(super) fn typed_deny_list<T: AsRef<str>>(
    list: &[T],
    applies: Option<bool>,
    value: Option<&str>,
) -> Tri {
    if list.is_empty() {
        return Tri::No;
    }
    match applies {
        Some(false) => Tri::No,
        Some(true) => deny_list(list, value),
        None => Tri::Unknown,
    }
}

pub(super) fn is_kind(operation: &AuthorizationOperation<'_>, kind: &str) -> Option<bool> {
    object_kind(operation).map(|object| object == kind)
}

pub(super) fn facet_names(operation: &AuthorizationOperation<'_>) -> Option<Vec<String>> {
    operation.facts.facets.as_ref().map(|facets| {
        facets
            .iter()
            .filter_map(|facet| serde_json::to_value(facet).ok())
            .filter_map(|value| value.as_str().map(str::to_owned))
            .collect()
    })
}

pub(super) fn facet_tokens(facets: &[Facet]) -> Vec<String> {
    facets
        .iter()
        .filter_map(|facet| serde_json::to_value(facet).ok())
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect()
}

/// `allowed_facets` admits a target declaring at least one listed facet;
/// `denied_facets` refuses a target declaring any listed facet
/// (`capabilities.md` §6.2).
pub(super) fn facets_admitted(allowed: &[Facet], operation: &AuthorizationOperation<'_>) -> Tri {
    if allowed.is_empty() {
        return Tri::Yes;
    }
    let allowed = facet_tokens(allowed);
    match facet_names(operation) {
        Some(declared) => Tri::from_bool(declared.iter().any(|facet| allowed.contains(facet))),
        None => Tri::Unknown,
    }
}
