use arkret_canonical::DigestSuite;
use arkret_models_collaboration::objects::productivity::{
    PinAddPayload, PinApplyError, PinCurrentValue, PinEntry, PinOperation, PinRemovePayload,
    PinReorderPayload,
};
use arkret_models_crypto::EncryptedEnvelope;
use arkret_wire::{
    CommittedEventRef, CurrentRevision, Event, EventId, PinScope, RealmId, StreamCommitId,
    StreamRef,
};
use serde_json::json;

const A: &str = "ak:message:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9";
const B: &str = "ak:message:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

fn realm() -> RealmId {
    RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap()
}

fn source(position: u8) -> CommittedEventRef {
    CommittedEventRef {
        event_id: EventId::from_digest(DigestSuite::Sha256, [position; 32]),
        commit_id: StreamCommitId::from_digest([position; 32]),
        stream_ref: StreamRef::Realm { realm_id: realm() },
        stream_position: position.into(),
    }
}

fn add(target: &str, rank: &str, note: Option<EncryptedEnvelope>) -> PinOperation {
    PinOperation::Add(Box::new(PinAddPayload {
        pin_scope: PinScope::Realm { id: realm() },
        target_ref: target.into(),
        rank: rank.into(),
        note: None,
        encrypted_note: note,
    }))
}

fn remove(target: &str, expected: Option<&str>) -> PinOperation {
    PinOperation::Remove(PinRemovePayload {
        pin_scope: PinScope::Realm { id: realm() },
        target_ref: target.into(),
        expected_rank: expected.map(str::to_owned),
    })
}

fn reorder(target: &str, rank: &str, expected: Option<&str>) -> PinOperation {
    PinOperation::Reorder(PinReorderPayload {
        pin_scope: PinScope::Realm { id: realm() },
        target_ref: target.into(),
        rank: rank.into(),
        expected_rank: expected.map(str::to_owned),
    })
}

fn entry(target: &str, rank: &str) -> PinEntry {
    PinEntry {
        target_ref: target.into(),
        rank: rank.into(),
        note_source: None,
    }
}

#[test]
fn committed_add_replaces_the_entry_and_reorder_preserves_its_note() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let mut note: EncryptedEnvelope =
        serde_json::from_value(fixture["kat"]["envelope"].clone()).unwrap();
    assert!(note.validate_pin_note().is_err());
    note.content_type = "text/plain".into();
    note.validate_pin_note().unwrap();
    let mut current = PinCurrentValue::default();
    current
        .apply(&add(B, "z", Some(note.clone())), &source(1))
        .unwrap();
    current.apply(&add(A, "a", None), &source(2)).unwrap();
    current
        .apply(&reorder(B, "a", Some("z")), &source(3))
        .unwrap();
    let mut noted_b = entry(B, "a");
    noted_b.note_source = Some(source(1));
    assert_eq!(current.entries(), &[entry(A, "a"), noted_b.clone()]);
    current.apply(&add(B, "a", Some(note)), &source(4)).unwrap();
    noted_b.note_source = Some(source(4));
    assert_eq!(current.entries()[1], noted_b);
    current.apply(&add(B, "3", None), &source(5)).unwrap();
    assert_eq!(current.entries(), &[entry(B, "3"), entry(A, "a")]);
    current.apply(&remove(B, Some("3")), &source(6)).unwrap();
    current.apply(&remove(B, None), &source(7)).unwrap();
    current.apply(&remove(A, None), &source(8)).unwrap();
    assert_eq!(
        serde_json::to_value(&current).unwrap(),
        json!({"entries":[]})
    );
}

#[test]
fn failed_guards_or_invalid_operations_have_no_effect() {
    let mut current = PinCurrentValue::new(vec![entry(A, "a")]).unwrap();
    let before = current.clone();
    for operation in [
        remove(B, Some("a")),
        remove(A, Some("z")),
        reorder(A, "b", Some("z")),
    ] {
        assert!(matches!(
            current.apply(&operation, &source(4)),
            Err(PinApplyError::ExpectedRankMismatch)
        ));
        assert_eq!(current, before);
    }
    for expected in [None, Some("a")] {
        assert!(matches!(
            current.apply(&reorder(B, "b", expected), &source(4)),
            Err(PinApplyError::TargetNotPinned)
        ));
        assert_eq!(current, before);
    }
    for operation in [
        add(B, "!", None),
        remove(A, Some("")),
        reorder("invalid", "c", None),
    ] {
        assert!(matches!(
            current.apply(&operation, &source(4)),
            Err(PinApplyError::Invalid(_))
        ));
        assert_eq!(current, before);
    }
}

#[test]
fn current_is_closed_unique_and_ordered_and_note_sources_bind_to_the_row() {
    let with_note = PinEntry {
        note_source: Some(source(2)),
        ..entry(B, "a")
    };
    let current = PinCurrentValue::new(vec![entry(A, "a"), with_note]).unwrap();
    let wire = serde_json::to_value(&current).unwrap();
    assert_eq!(
        serde_json::from_value::<PinCurrentValue>(wire).unwrap(),
        current
    );
    for invalid in [
        json!({"assertions":[]}),
        json!({"entries":[entry(B,"a"),entry(A,"a")]}),
        json!({"entries":[entry(A,"a"),entry(A,"b")]}),
        json!({"entries":[{"target_ref":A,"rank":"a","note_source":null}]}),
        json!({"entries":[{"target_ref":A,"rank":"a","extra":0}]}),
        json!({"entries":[entry("invalid","a")]}),
        json!({"entries":[entry(A,"a-0")]}),
    ] {
        assert!(serde_json::from_value::<PinCurrentValue>(invalid).is_err());
    }
    for non_ascii in ["did:example:e\u{301}", "did:example:\u{e9}"] {
        assert!(PinCurrentValue::new(vec![entry(non_ascii, "a")]).is_err());
    }
    let earlier = entry("did:example:a:1", "a");
    let later = entry("did:example:a_1", "a");
    PinCurrentValue::new(vec![earlier.clone(), later.clone()]).unwrap();
    assert!(PinCurrentValue::new(vec![later, earlier]).is_err());
    let stream = source(2).stream_ref;
    let revision = |position: u8, commit: u8| CurrentRevision {
        stream_position: position.into(),
        commit_id: StreamCommitId::from_digest([commit; 32]),
    };
    current.validate_at(&stream, &revision(2, 2)).unwrap();
    current.validate_at(&stream, &revision(5, 5)).unwrap();
    assert!(current.validate_at(&stream, &revision(1, 1)).is_err());
    assert!(current.validate_at(&stream, &revision(2, 3)).is_err());
    let foreign = StreamRef::Realm {
        realm_id: RealmId::from_event_id(&source(7).event_id),
    };
    assert!(current.validate_at(&foreign, &revision(5, 5)).is_err());
}

#[test]
fn two_disclosures_of_the_same_revision_preserve_overlapping_facts() {
    let a = PinEntry {
        note_source: Some(source(1)),
        ..entry(A, "a")
    };
    let original = PinCurrentValue::new(vec![a.clone(), entry(B, "b")]).unwrap();
    let narrowed = PinCurrentValue::new(vec![entry(A, "a")]).unwrap();
    narrowed.validate_disclosure_change(&original).unwrap();
    original.validate_disclosure_change(&narrowed).unwrap();
    for changed in [
        PinEntry {
            rank: "b".into(),
            ..a.clone()
        },
        PinEntry {
            note_source: Some(source(4)),
            ..a
        },
    ] {
        let changed = PinCurrentValue::new(vec![changed]).unwrap();
        assert!(changed.validate_disclosure_change(&original).is_err());
    }
}

#[test]
fn add_and_reorder_with_identical_payloads_use_the_signed_event_kind() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let mut value = fixture["kat"]["outer_event"].clone();
    value["event_id"] = json!(source(1).event_id);
    value["payload"] =
        json!({"pin_scope": PinScope::Realm { id: realm() }, "target_ref": A, "rank":"a"});
    value["kind"] = json!("ak.pin.add");
    let event: Event = serde_json::from_value(value.clone()).unwrap();
    assert!(matches!(
        PinOperation::from_event(&event).unwrap(),
        PinOperation::Add(_)
    ));
    value["kind"] = json!("ak.pin.reorder");
    let event: Event = serde_json::from_value(value).unwrap();
    assert!(matches!(
        PinOperation::from_event(&event).unwrap(),
        PinOperation::Reorder(_)
    ));
}

#[test]
fn pin_note_plaintext_is_utf8_and_bounded_by_code_points() {
    assert_eq!(PinAddPayload::decode_note_text(b"").unwrap(), "");
    let text = "\u{1f4cc}".repeat(2048);
    assert_eq!(
        PinAddPayload::decode_note_text(text.as_bytes()).unwrap(),
        text
    );
    assert!(PinAddPayload::decode_note_text(format!("{text}x").as_bytes()).is_err());
    assert!(PinAddPayload::decode_note_text(&[0xff]).is_err());
}
