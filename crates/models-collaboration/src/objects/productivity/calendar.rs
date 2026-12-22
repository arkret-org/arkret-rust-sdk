use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarRecurrenceDay {
    pub day: RecurrenceWeekday,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub nth_of_period: Option<i16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarRecurrence {
    pub frequency: RecurrenceFrequency,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub interval: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_by_day"
    )]
    pub by_day: Vec<CalendarRecurrenceDay>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub by_month: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub by_month_day: Option<Vec<i8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub by_set_position: Option<Vec<i16>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub first_day_of_week: Option<RecurrenceWeekday>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub count: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub until: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarLocation {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub geo_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub uri: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CalendarEventLocation {
    Plaintext(CalendarLocation),
    Encrypted(Box<EncryptedEnvelope>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalendarAttendeeRole {
    Required,
    Optional,
    Organizer,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarAttendee {
    pub actor_id: ActorId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub role: Option<CalendarAttendeeRole>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub display_name_snapshot: Option<String>,
}

/// Whole-event schedule status. Orthogonal to the generic Strand `state`
/// (physical lifecycle) and `stage` (business progression) axes: it only says
/// whether the meeting itself stands. Required with no implicit default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalendarStatus {
    Confirmed,
    Tentative,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RsvpStatus {
    Accepted,
    Declined,
    Tentative,
}

/// Decrypted RSVP response. Used directly by [`RsvpEntry::response`] and as the
/// plaintext of [`RsvpEntry::encrypted_response`]; `status` and `comment`
/// therefore always share one encryption boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsvpResponse {
    pub status: RsvpStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub comment: Option<String>,
}

impl RsvpResponse {
    pub fn validate(&self) -> Result<()> {
        let Some(comment) = &self.comment else {
            return Ok(());
        };
        if comment.is_empty() {
            return Err(WireError::Protocol(
                "rsvp response comment must be omitted rather than empty".to_owned(),
            ));
        }
        if comment.chars().count() > MAX_RSVP_COMMENT_CODE_POINTS {
            return Err(WireError::Protocol(
                "rsvp response comment must be <= 2000 code points".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Complete RSVP value, including the exact schedule revision the
/// responder observed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsvpEntry {
    /// Exactly one `ak:event:` typed ID for the schedule winner observed.
    #[serde(rename = "schedule_basis_event_ids")]
    pub schedule_basis_refs: Vec<EventId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub response: Option<RsvpResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub encrypted_response: Option<Box<EncryptedEnvelope>>,
}

impl RsvpEntry {
    pub fn validate(&self) -> Result<()> {
        match (&self.response, &self.encrypted_response) {
            (Some(response), None) => response.validate()?,
            (None, Some(envelope)) => {
                envelope.validate()?;
                if envelope.content_type != RSVP_RESPONSE_CONTENT_TYPE {
                    return Err(WireError::Protocol(format!(
                        "rsvp encrypted_response content_type must be {RSVP_RESPONSE_CONTENT_TYPE}"
                    )));
                }
            }
            (Some(_), Some(_)) => {
                return Err(WireError::Protocol(
                    "rsvp entry must carry exactly one of response or encrypted_response"
                        .to_owned(),
                ));
            }
            (None, None) => {
                return Err(WireError::Protocol(
                    "rsvp entry must carry either response or encrypted_response".to_owned(),
                ));
            }
        }
        if self.schedule_basis_refs.len() != MAX_RSVP_SCHEDULE_BASIS_REFS {
            return Err(WireError::Protocol(
                "rsvp entry schedule_basis_refs must contain exactly one EventId".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsvpSetPayload {
    #[serde(rename = "event_strand_id")]
    pub event_ref: StrandId,
    /// `None` is the whole series; `Some` is a canonical recurrence instance
    /// key produced by [`CalendarEventFields::canonical_occurrence_key`].
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub occurrence: Option<String>,
    pub entry: RsvpEntry,
}

impl RsvpSetPayload {
    pub fn validate(&self) -> Result<()> {
        if let Some(occurrence) = &self.occurrence {
            validate_canonical_occurrence_key(occurrence)?;
        }
        self.entry.validate()
    }
}

// Absence defaults to an empty vector, but an explicit array needs at least one entry.
fn deserialize_by_day<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<CalendarRecurrenceDay>, D::Error> {
    let days = Vec::deserialize(deserializer)?;
    if days.is_empty() {
        return Err(serde::de::Error::custom(
            "calendar recurrence by_day must not be empty",
        ));
    }
    Ok(days)
}

impl CalendarRecurrence {
    pub fn validate(&self) -> Result<()> {
        if self.count.is_some() && self.until.is_some() {
            return Err(WireError::Protocol(
                "calendar recurrence count and until are mutually exclusive".to_owned(),
            ));
        }
        if self
            .count
            .is_some_and(|count| !(1..=MAX_CALENDAR_RECURRENCE_COUNT).contains(&count))
        {
            return Err(WireError::Protocol(
                "calendar recurrence count must be in 1..=10000".to_owned(),
            ));
        }
        if self
            .interval
            .is_some_and(|value| !(1..=9_007_199_254_740_991).contains(&value))
        {
            return Err(WireError::Protocol(
                "calendar recurrence interval must be a positive safe integer".to_owned(),
            ));
        }
        require_unique("calendar recurrence by_day", &self.by_day)?;
        for day in &self.by_day {
            if day.nth_of_period == Some(0)
                || day
                    .nth_of_period
                    .is_some_and(|nth| !(-366..=366).contains(&nth))
            {
                return Err(WireError::Protocol(
                    "calendar recurrence nth_of_period must be in -366..=-1 or 1..=366".to_owned(),
                ));
            }
        }
        if let Some(months) = &self.by_month {
            if months.is_empty()
                || months.iter().any(|month| {
                    month.parse::<u8>().map_or(true, |number| {
                        !(1..=12).contains(&number) || month != &number.to_string()
                    })
                })
            {
                return Err(WireError::Protocol(
                    "calendar recurrence by_month must contain canonical month numbers 1..=12"
                        .to_owned(),
                ));
            }
            require_unique("calendar recurrence by_month", months)?;
        }
        if let Some(days) = &self.by_month_day {
            if days.is_empty()
                || days
                    .iter()
                    .any(|day| *day == 0 || !(-31..=31).contains(day))
            {
                return Err(WireError::Protocol(
                    "calendar recurrence by_month_day must contain non-zero values in -31..=31"
                        .to_owned(),
                ));
            }
            require_unique("calendar recurrence by_month_day", days)?;
        }
        if let Some(positions) = &self.by_set_position {
            if positions.is_empty()
                || positions
                    .iter()
                    .any(|position| *position == 0 || !(-366..=366).contains(position))
            {
                return Err(WireError::Protocol(
                    "calendar recurrence by_set_position must contain non-zero values in -366..=366"
                        .to_owned(),
                ));
            }
            require_unique("calendar recurrence by_set_position", positions)?;
        }
        self.validate_field_combinations()?;
        Ok(())
    }

    /// RFC 8984 subset companion preconditions. Unsatisfied combinations are
    /// rejected outright rather than accepted-and-ignored.
    pub(super) fn validate_field_combinations(&self) -> Result<()> {
        let daily_or_weekly = matches!(
            self.frequency,
            RecurrenceFrequency::Daily | RecurrenceFrequency::Weekly
        );
        if daily_or_weekly && self.by_day.iter().any(|day| day.nth_of_period.is_some()) {
            return Err(WireError::Protocol(
                "calendar recurrence nth_of_period is only allowed for monthly or yearly frequency"
                    .to_owned(),
            ));
        }
        if self.frequency == RecurrenceFrequency::Weekly && self.by_month_day.is_some() {
            return Err(WireError::Protocol(
                "calendar recurrence by_month_day must not be combined with weekly frequency"
                    .to_owned(),
            ));
        }
        if self.by_set_position.is_some()
            && self.by_day.is_empty()
            && self.by_month.is_none()
            && self.by_month_day.is_none()
        {
            return Err(WireError::Protocol(
                "calendar recurrence by_set_position requires at least one of by_day, by_month or by_month_day"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates `until` against the branch selected by `all_day`, and against
    /// the base start it must not precede.
    pub(super) fn validate_until(&self, all_day: bool, base_start: &str) -> Result<()> {
        let Some(until) = &self.until else {
            return Ok(());
        };
        if all_day {
            let until_date = parse_calendar_date(until, "calendar recurrence until")?;
            let start_date = parse_calendar_date(base_start, "calendar start")?;
            if until_date < start_date {
                return Err(WireError::Protocol(
                    "calendar recurrence until must not precede the base start".to_owned(),
                ));
            }
        } else {
            let until_local = parse_calendar_local_date_time(until, "calendar recurrence until")?;
            let start_local = parse_calendar_local_date_time(base_start, "calendar start")?;
            if until_local < start_local {
                return Err(WireError::Protocol(
                    "calendar recurrence until must not precede the base start".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

impl CalendarLocation {
    pub fn validate(&self) -> Result<()> {
        let fields = [
            ("title", self.title.as_deref()),
            ("address", self.address.as_deref()),
            ("geo_uri", self.geo_uri.as_deref()),
            ("uri", self.uri.as_deref()),
        ];
        if fields.iter().all(|(_, value)| value.is_none()) {
            return Err(WireError::Protocol(
                "calendar location must contain at least one field".to_owned(),
            ));
        }
        for (field, value) in fields {
            let Some(value) = value else {
                continue;
            };
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(WireError::Protocol(format!(
                    "calendar location {field} must not be empty"
                )));
            }
            if field == "title" {
                arkret_wire::validate_single_line_display_text(value, 256)?;
            }
            if field == "geo_uri" && !value.starts_with("geo:") {
                return Err(WireError::Protocol(
                    "calendar location geo_uri must start with geo:".to_owned(),
                ));
            }
            if field == "uri" && fluent_uri::Uri::parse(value).is_err() {
                return Err(WireError::Protocol(
                    "calendar location uri must be a URI".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

impl CalendarEventLocation {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Plaintext(location) => location.validate(),
            Self::Encrypted(envelope) => Ok(envelope.validate()?),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CalendarOccurrenceOverrideWire {
    pub(super) occurrence_key: String,
    pub(super) status: CalendarOccurrenceOverrideStatus,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) start: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) end: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) location: Option<CalendarEventLocation>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) call_id: Option<CallId>,
}

impl<'de> Deserialize<'de> for CalendarOccurrenceOverride {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = CalendarOccurrenceOverrideWire::deserialize(deserializer)?;
        let value = Self {
            occurrence_key: value.occurrence_key,
            status: value.status,
            start: value.start,
            end: value.end,
            location: value.location,
            call_id: value.call_id,
        };
        value.validate_shape().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

impl CalendarOccurrenceOverride {
    pub fn validate_shape(&self) -> Result<()> {
        if self.occurrence_key.contains('T') {
            let (_, zone) = split_bracketed_occurrence(&self.occurrence_key)?;
            parse_calendar_timezone(&zone)?;
        } else {
            parse_calendar_date(&self.occurrence_key, "original occurrence key")?;
        }
        match self.status {
            CalendarOccurrenceOverrideStatus::Cancelled => {
                if self.start.is_some()
                    || self.end.is_some()
                    || self.location.is_some()
                    || self.call_id.is_some()
                {
                    return Err(WireError::Protocol(
                        "cancelled occurrence must not carry replacement fields".into(),
                    ));
                }
            }
            CalendarOccurrenceOverrideStatus::Rescheduled => {
                let (Some(start), Some(end)) = (&self.start, &self.end) else {
                    return Err(WireError::Protocol(
                        "rescheduled occurrence requires start and end".into(),
                    ));
                };
                if self.occurrence_key.contains('T') {
                    let (_, zone) = split_bracketed_occurrence(&self.occurrence_key)?;
                    let zone = parse_calendar_timezone(&zone)?;
                    let start = resolve_local_to_instant(
                        parse_calendar_local_date_time(start, "override start")?,
                        &zone,
                    )?;
                    let end = resolve_local_to_instant(
                        parse_calendar_local_date_time(end, "override end")?,
                        &zone,
                    )?;
                    if end <= start {
                        return Err(WireError::Protocol("override end must follow start".into()));
                    }
                } else if parse_calendar_date(end, "override end")?
                    <= parse_calendar_date(start, "override start")?
                {
                    return Err(WireError::Protocol(
                        "all-day override end must follow start".into(),
                    ));
                }
                if let Some(location) = &self.location {
                    if matches!(location, CalendarEventLocation::Encrypted(_)) {
                        return Err(WireError::Protocol(
                            "occurrence override requires a plaintext calendar location".into(),
                        ));
                    }
                    location.validate()?;
                }
            }
        }
        Ok(())
    }
}

impl CalendarEventFields {
    /// Every schedule rule expressible without the TZDB registry.
    ///
    /// Resolving `timezone` to the canonical Zone of the pinned release, and
    /// checking that `tzdb_version` names a registered release, require the
    /// registry and therefore live in `arkret-schema`.
    pub fn validate(&self) -> Result<()> {
        parse_calendar_timezone(&self.timezone)?;
        validate_tzdb_version(&self.tzdb_version)?;
        // Both branches are half-open [start, end), so end is strictly later
        // than start in each. v1 dropped the inclusive all-day `end == start`
        // special case.
        if self.all_day {
            let start = parse_calendar_date(&self.start, "calendar start")?;
            let end = parse_calendar_date(&self.end, "calendar end")?;
            if end <= start {
                return Err(WireError::Protocol(
                    "calendar all_day end must be strictly later than start; a single-day event spells end as the following date"
                        .to_owned(),
                ));
            }
        } else {
            let timezone = parse_calendar_timezone(&self.timezone)?;
            let start = resolve_local_to_instant(
                parse_calendar_local_date_time(&self.start, "calendar start")?,
                &timezone,
            )?;
            let end = resolve_local_to_instant(
                parse_calendar_local_date_time(&self.end, "calendar end")?,
                &timezone,
            )?;
            if end <= start {
                return Err(WireError::Protocol(
                    "calendar end instant must be later than start instant under the pinned timezone rules"
                        .to_owned(),
                ));
            }
        }
        if let Some(recurrence) = &self.recurrence {
            recurrence.validate()?;
            recurrence.validate_until(self.all_day, &self.start)?;
        }
        if let Some(overrides) = &self.occurrence_overrides {
            if self.recurrence.is_none()
                || overrides.len() > 1000
                || overrides.windows(2).any(|pair| {
                    pair[0].occurrence_key.as_bytes() >= pair[1].occurrence_key.as_bytes()
                })
            {
                return Err(WireError::Protocol("occurrence overrides require a recurrence and at most 1000 unique ascending original keys".into()));
            }
            for entry in overrides {
                entry.validate_shape()?;
                if self
                    .canonical_occurrence_key(Some(&entry.occurrence_key))?
                    .as_deref()
                    != Some(entry.occurrence_key.as_str())
                {
                    return Err(WireError::Protocol(
                        "override key differs from the original calendar scope".into(),
                    ));
                }
            }
            self.validate_original_override_keys()
                .map_err(|error| WireError::Protocol(error.to_string()))?;
        }
        if let Some(location) = &self.location {
            location.validate()?;
        }
        if self.attendees.len() > MAX_CALENDAR_ATTENDEES {
            return Err(WireError::Protocol(
                "calendar attendees must contain <= 1000 entries".to_owned(),
            ));
        }
        for attendee in self.attendees.iter() {
            if let Some(name) = &attendee.display_name_snapshot {
                arkret_wire::validate_single_line_display_text(name, 256)?;
            }
        }
        let organizers = self
            .attendees
            .iter()
            .filter(|attendee| attendee.role == Some(CalendarAttendeeRole::Organizer))
            .count();
        if organizers > 1 {
            return Err(WireError::Protocol(
                "calendar attendees must contain at most one organizer".to_owned(),
            ));
        }
        let attendee_actor_ids = self
            .attendees
            .iter()
            .map(|attendee| attendee.actor_id.clone())
            .collect::<Vec<_>>();
        require_unique("calendar attendees actor_id", &attendee_actor_ids)?;
        Ok(())
    }

    /// Canonical RSVP instance key for `occurrence`, or `None` for the whole
    /// series.
    ///
    /// Series is JSON `null` on the wire and `None` here; there is no `"series"`
    /// sentinel, because the signed composite cell subject keeps a real JSON
    /// null and a sentinel string would address a different cell.
    pub fn canonical_occurrence_key(&self, occurrence: Option<&str>) -> Result<Option<String>> {
        let Some(occurrence) = occurrence else {
            return Ok(None);
        };
        if self.all_day {
            let date = parse_calendar_date(occurrence, "calendar occurrence")?;
            return Ok(Some(date.strftime("%Y-%m-%d").to_string()));
        }
        let (local, zone) = split_bracketed_occurrence(occurrence)?;
        if zone != self.timezone {
            return Err(WireError::Protocol(
                "calendar occurrence zone must equal the signed calendar timezone".to_owned(),
            ));
        }
        Ok(Some(format!(
            "{}[{}]",
            local.strftime("%Y-%m-%dT%H:%M:%S"),
            self.timezone
        )))
    }

    /// Base interval length. Recurring timed events reuse this elapsed duration
    /// for every occurrence; v1 has no ISO duration wire field, so an
    /// implementation MUST NOT pick between elapsed and wall-clock deltas.
    pub fn base_duration(&self) -> Result<jiff::SignedDuration> {
        let timezone = parse_calendar_timezone(&self.timezone)?;
        if self.all_day {
            let start = parse_calendar_date(&self.start, "calendar start")?;
            let end = parse_calendar_date(&self.end, "calendar end")?;
            return Ok(jiff::SignedDuration::from_hours(
                (end.duration_since(start).as_hours() / 24) * 24,
            ));
        }
        let start = resolve_local_to_instant(
            parse_calendar_local_date_time(&self.start, "calendar start")?,
            &timezone,
        )?;
        let end = resolve_local_to_instant(
            parse_calendar_local_date_time(&self.end, "calendar end")?,
            &timezone,
        )?;
        Ok(end - start)
    }
}

/// Flat schedule keys and activation impostors that MUST NOT appear at
/// the `metadata.fields` root. `strand.schema.json` rejects them on the wire;
/// this list lets reducers produce the same decision without re-running the
/// full JSON Schema.
pub const FORBIDDEN_CALENDAR_METADATA_FIELD_KEYS: &[&str] = &[
    "all_day",
    "attendees",
    "end",
    "profile",
    "profile_refs",
    "recurrence",
    "start",
    "timezone",
];

/// Reads the Calendar schedule subtree from Strand `metadata.fields`.
///
/// The single activation path is `schema_refs` containing
/// `ak.schema.calendar_event.v1` plus this `calendar` namespace; the two MUST
/// co-occur in both directions on the post-patch object. This helper only sees
/// `fields`, so it reports whether the subtree is present and well-formed —
/// the co-presence half is enforced by the caller that also holds
/// `schema_refs`.
pub fn calendar_event_fields_from_metadata_fields(
    fields: &BTreeMap<String, Value>,
) -> Result<Option<CalendarEventFields>> {
    for key in FORBIDDEN_CALENDAR_METADATA_FIELD_KEYS {
        if fields.contains_key(*key) {
            return Err(WireError::Protocol(format!(
                "metadata.fields.{key} is a forbidden calendar activation impostor; the canonical path is metadata.fields.{CALENDAR_METADATA_FIELDS_NAMESPACE}"
            )));
        }
    }
    let Some(subtree) = fields.get(CALENDAR_METADATA_FIELDS_NAMESPACE) else {
        return Ok(None);
    };
    let parsed = serde_json::from_value::<CalendarEventFields>(subtree.clone())
        .map_err(|error| WireError::Protocol(format!("calendar event fields invalid: {error}")))?;
    Ok(Some(parsed))
}

pub fn validate_calendar_event_metadata_fields(fields: &BTreeMap<String, Value>) -> Result<()> {
    if let Some(calendar_fields) = calendar_event_fields_from_metadata_fields(fields)? {
        calendar_fields.validate()?;
    }
    Ok(())
}

/// Producer-side canonicalization of an RSVP occurrence key.
///
/// Receivers MUST NOT call this to repair a signed value: a non-canonical key
/// on the wire is rejected with `rsvp_occurrence_not_canonical`, because the
/// cell subject derives from the signed bytes.
pub fn canonical_calendar_rsvp_occurrence_key(
    fields: &BTreeMap<String, Value>,
    occurrence: Option<&str>,
) -> Result<Option<String>> {
    let Some(calendar_fields) = calendar_event_fields_from_metadata_fields(fields)? else {
        return Err(WireError::Protocol(
            "rsvp event_ref must reference a calendar event".to_owned(),
        ));
    };
    calendar_fields.validate()?;
    calendar_fields.canonical_occurrence_key(occurrence)
}

/// Receiver-side syntax check for a signed `payload.occurrence`.
pub fn validate_canonical_occurrence_key(occurrence: &str) -> Result<()> {
    if parse_calendar_date(occurrence, "calendar occurrence").is_ok() {
        return Ok(());
    }
    let (local, zone) = split_bracketed_occurrence(occurrence)?;
    let rendered = format!("{}[{}]", local.strftime("%Y-%m-%dT%H:%M:%S"), zone);
    if rendered != occurrence {
        return Err(WireError::Protocol(
            "calendar occurrence key is not canonical".to_owned(),
        ));
    }
    Ok(())
}
