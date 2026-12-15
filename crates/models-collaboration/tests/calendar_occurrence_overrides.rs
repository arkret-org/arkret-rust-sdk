use arkret_models_collaboration::objects::calendar_recurrence::{
    CalendarExpansionInput, EXECUTABLE_CALENDAR_TZDB_VERSION,
};
use arkret_models_collaboration::objects::productivity::CalendarEventFields;
use arkret_wire::Hash;
use serde_json::json;

fn schedule(overrides: serde_json::Value) -> CalendarEventFields {
    serde_json::from_value(json!({"start":"2026-12-01","end":"2026-12-02","timezone":"Etc/UTC","tzdb_version":EXECUTABLE_CALENDAR_TZDB_VERSION,
        "all_day":true,"status":"confirmed","recurrence":{"frequency":"daily","count":10},"occurrence_overrides":overrides})).unwrap()
}

#[test]
fn moves_crossing_the_display_range_keep_the_original_rsvp_identity() {
    let value = schedule(json!([
        {"occurrence_key":"2026-12-02","status":"cancelled"},
        {"occurrence_key":"2026-12-09","status":"rescheduled","start":"2026-12-02","end":"2026-12-03"}
    ]));
    let page = value
        .expand_occurrences(&CalendarExpansionInput {
            range_start: "2026-12-02".into(),
            range_end: "2026-12-03".into(),
            limit: 10,
            schedule_revision_heads: vec![
                Hash::new(format!("sha256:{}", "11".repeat(32))).unwrap(),
            ],
            continuation: None,
        })
        .unwrap();
    assert_eq!(page.occurrences.len(), 1);
    assert_eq!(page.occurrences[0].occurrence, "2026-12-09");
    assert_eq!(page.occurrences[0].local_start, "2026-12-02");
    let mut invalid = value;
    invalid.occurrence_overrides.as_mut().unwrap()[1].occurrence_key = "2026-12-11".into();
    assert!(invalid.validate().is_err());
}

#[test]
fn timed_calendar_projection_preserves_original_key_after_move() {
    let value: CalendarEventFields = serde_json::from_value(json!({
        "start":"2026-12-01T10:00:00","end":"2026-12-01T11:00:00","timezone":"Etc/UTC",
        "tzdb_version":EXECUTABLE_CALENDAR_TZDB_VERSION,"all_day":false,"status":"confirmed",
        "recurrence":{"frequency":"daily","count":5},
        "occurrence_overrides":[
            {"occurrence_key":"2026-12-02T10:00:00[Etc/UTC]","status":"cancelled"},
            {"occurrence_key":"2026-12-03T10:00:00[Etc/UTC]","status":"rescheduled",
             "start":"2026-12-04T14:00:00","end":"2026-12-04T15:00:00"}
        ]
    }))
    .unwrap();
    let page = value
        .expand_occurrences(&CalendarExpansionInput {
            range_start: "2026-12-01T00:00:00".into(),
            range_end: "2026-12-06T00:00:00".into(),
            limit: 10,
            schedule_revision_heads: vec![
                Hash::new(format!("sha256:{}", "22".repeat(32))).unwrap(),
            ],
            continuation: None,
        })
        .unwrap();
    let mut moved = page
        .occurrences
        .iter()
        .filter(|entry| entry.occurrence == "2026-12-03T10:00:00[Etc/UTC]");
    assert_eq!(
        moved.next().unwrap().start_instant.unwrap(),
        "2026-12-04T14:00:00Z"
            .parse::<chrono::DateTime<chrono::Utc>>()
            .unwrap()
    );
    assert!(moved.next().is_none());
    assert!(
        page.occurrences
            .iter()
            .all(|entry| entry.occurrence != "2026-12-02T10:00:00[Etc/UTC]")
    );
}

#[test]
fn cancellation_does_not_accept_replacement_fields_or_duplicate_original_keys() {
    let mut value = schedule(json!([{ "occurrence_key":"2026-12-02","status":"cancelled" }]));
    let entry = value
        .occurrence_overrides
        .as_mut()
        .unwrap()
        .first_mut()
        .unwrap();
    entry.start = Some("2026-12-03".into());
    assert!(value.validate().is_err());
    entry_reset(&mut value);
    let duplicate = value.occurrence_overrides.as_ref().unwrap()[0].clone();
    value.occurrence_overrides.as_mut().unwrap().push(duplicate);
    assert!(value.validate().is_err());
}

fn entry_reset(value: &mut CalendarEventFields) {
    value.occurrence_overrides.as_mut().unwrap()[0].start = None;
}

#[test]
fn an_override_preserves_unaffected_instance_and_series_responses() {
    use arkret_models_collaboration::objects::calendar_projection::{
        CalendarRsvpWinner, RsvpBasisClass,
    };
    let before = schedule(json!([]));
    let after = schedule(json!([{ "occurrence_key":"2026-12-02","status":"cancelled" }]));
    let basis = arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]);
    let known = [basis.event_digest()];
    assert_eq!(
        CalendarRsvpWinner::classify_for_schedule(
            std::slice::from_ref(&basis),
            &known,
            Some("2026-12-02"),
            &before,
            &after
        ),
        RsvpBasisClass::Cancelled
    );
    assert_eq!(
        CalendarRsvpWinner::classify_for_schedule(
            std::slice::from_ref(&basis),
            &known,
            Some("2026-12-03"),
            &before,
            &after
        ),
        RsvpBasisClass::Current
    );
    assert_eq!(
        CalendarRsvpWinner::classify_for_schedule(&[basis], &known, None, &before, &after),
        RsvpBasisClass::Current
    );
}
