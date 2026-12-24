// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/account-blocklist.schema.json
// Input: schemas/calendar-event.schema.json
// Input: schemas/encrypted-envelope.schema.json
// Input: schemas/event-payload.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `account-blocklist.schema.json`.
/// Decrypted plaintext value of the holder-private `ak.account.blocklist`
/// account-data key, written only through `ak.account_data.set` under its
/// `expected_server_revision` CAS; the value carries no revision of its own.
///
/// Spec: `account-blocklist.schema.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBlocklistValue {
    pub entries: Vec<AccountBlocklistEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
}

/// Counterpart: `calendar-event.schema.json`.
/// Calendar schedule subtree carried at `metadata.fields.calendar` and
/// activated by `ak.schema.calendar_event.v1` in `Strand.schema_refs`.
///
/// The schedule never carries an absolute instant: timed events use a
/// whole-second RFC 8984 `LocalDateTime` resolved through `timezone` plus
/// `tzdb_version`. Field order mirrors `calendar-event.schema.json`.
///
/// [`Self::validate`] covers every rule expressible without the TZDB registry.
/// Resolving `timezone` to the canonical Zone of the pinned release requires
/// that registry, so it lives in `arkret-schema`, which is the layer that
/// embeds spec artifacts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarEventFields {
    pub start: String,
    pub end: String,
    pub timezone: String,
    pub tzdb_version: String,
    pub all_day: bool,
    pub status: CalendarStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub recurrence: Option<CalendarRecurrence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub location: Option<CalendarEventLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub call_id: Option<CallId>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub attendees: arkret_canonical::OptionalField<Vec<CalendarAttendee>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub occurrence_overrides: Option<Vec<CalendarOccurrenceOverride>>,
}

/// Counterpart: `calendar-event.schema.json#/$defs/occurrence_override/properties/status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CalendarOccurrenceOverrideStatus {
    #[serde(rename = "cancelled")]
    Cancelled,
    #[serde(rename = "rescheduled")]
    Rescheduled,
}

/// Counterpart: `calendar-event.schema.json#/$defs/occurrence_override`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarOccurrenceOverride {
    pub occurrence_key: String,
    pub status: CalendarOccurrenceOverrideStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub end: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub location: Option<CalendarEventLocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub call_id: Option<CallId>,
}
