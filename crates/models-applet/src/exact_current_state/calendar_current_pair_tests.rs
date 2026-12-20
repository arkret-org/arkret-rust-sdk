use arkret_wire::{
    ActorId, CalendarScheduleSourceValue, CommittedEventRef, CurrentSelector, CurrentState,
    EventId, ScopeRef, StrandId,
};
use serde_json::json;

use super::*;
fn event(byte: u8) -> EventId {
    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32])
}
fn rows() -> (RealmId, Vec<CurrentState>) {
    let realm = RealmId::from_event_id(&event(1));
    let id = StrandId::from_event_id(&event(2));
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let revision = CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([5; 32]),
        stream_position: 5,
    };
    let mut strand = arkret_models_collaboration::objects::strand::Strand::discussion(
        id.clone(),
        realm.clone(),
        "calendar",
        ActorId::service(arkret_wire::DidCoreId::new("ak:did_core:web:calendar.example").unwrap()),
    );
    strand.metadata.as_mut().unwrap().fields.insert("calendar".into(), json!({"start":"2026-10-07","end":"2026-10-08","timezone":"UTC","tzdb_version":"2025b","all_day":true,"status":"confirmed"}));
    let source = CalendarScheduleSourceValue {
        effective_scope: ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        source: Some(CommittedEventRef {
            event_id: event(3),
            commit_id: arkret_wire::StreamCommitId::from_digest([3; 32]),
            stream_ref: stream,
            stream_position: 3,
        }),
        strand_revision: revision.clone(),
        metadata_context: None,
    };
    (
        realm,
        vec![
            CurrentState::Value {
                selector: CurrentSelector::Strand {
                    strand_id: id.clone(),
                },
                revision: revision.clone(),
                value: serde_json::to_value(strand).unwrap(),
            },
            CurrentState::Value {
                selector: CurrentSelector::CalendarScheduleSource { strand_id: id },
                revision,
                value: serde_json::to_value(source).unwrap(),
            },
        ],
    )
}
#[test]
fn calendar_source_reconstructs_below_floor_and_rejects_missing_or_mismatched_pair() {
    let (realm, rows) = rows();
    validate_calendar_current_pairs(&realm, &rows).unwrap();
    assert!(validate_calendar_current_pairs(&realm, &rows[..1]).is_err());
    assert!(validate_calendar_current_pairs(&realm, &rows[1..]).is_err());
    let mut bad = rows.clone();
    let CurrentState::Value { revision, .. } = &mut bad[1];
    revision.stream_position += 1;
    assert!(validate_calendar_current_pairs(&realm, &bad).is_err());
    let mut bad = rows.clone();
    let CurrentState::Value { value, .. } = &mut bad[1];
    value["source"]["stream_position"] = json!(6);
    assert!(validate_calendar_current_pairs(&realm, &bad).is_err());
    let mut bad = rows;
    let CurrentState::Value { value, .. } = &mut bad[1];
    value["effective_scope"]["realm_id"] = json!(RealmId::from_event_id(&event(9)));
    assert!(validate_calendar_current_pairs(&realm, &bad).is_err());
}
#[test]
fn encrypted_calendar_context_binds_ciphertext_kind_and_unique_pair() {
    let (realm, mut rows) = rows();
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../arkret/spec/v1/artifacts/fixtures/content-history-fixture.json"
    ))
    .unwrap();
    let mut envelope: arkret_models_crypto::EncryptedEnvelope =
        serde_json::from_value(fixture["kat"]["envelope"].clone()).unwrap();
    envelope.content_type = "application/vnd.arkret.strand-metadata+json".into();
    let CurrentState::Value { value, .. } = &mut rows[0];
    value.as_object_mut().unwrap().remove("metadata");
    value["encrypted_metadata"] = serde_json::to_value(&envelope).unwrap();
    let CurrentState::Value { value, .. } = &mut rows[1];
    value["metadata_context"] = json!({"source":value["source"],"event_kind":"ak.strand.update","signer_actor_id":ActorId::service(arkret_wire::DidCoreId::new("ak:did_core:web:calendar.example").unwrap()),"payload_digest":envelope.payload_digest().unwrap()});
    validate_calendar_current_pairs(&realm, &rows).unwrap();
    for (field, replacement) in [
        (
            "payload_digest",
            json!(arkret_wire::Hash::new(format!("sha256:{}", "11".repeat(32))).unwrap()),
        ),
        ("event_kind", json!("ak.message.create")),
        (
            "signer_actor_id",
            json!({"kind":"service","service_id":"invalid"}),
        ),
    ] {
        let mut bad = rows.clone();
        let CurrentState::Value { value, .. } = &mut bad[1];
        value["metadata_context"][field] = replacement;
        assert!(validate_calendar_current_pairs(&realm, &bad).is_err());
    }
    let mut duplicate = rows.clone();
    duplicate.push(rows[1].clone());
    assert!(validate_calendar_current_pairs(&realm, &duplicate).is_err());
}
#[test]
fn calendar_nullable_source_and_context_are_required_closed_members() {
    let (_, rows) = rows();
    let CurrentState::Value { value, .. } = &rows[1];
    for member in ["source", "metadata_context"] {
        let mut bad = value.clone();
        bad.as_object_mut().unwrap().remove(member);
        assert!(serde_json::from_value::<CalendarScheduleSourceValue>(bad).is_err());
    }
    let mut empty = value.clone();
    empty["source"] = json!(null);
    serde_json::from_value::<CalendarScheduleSourceValue>(empty).unwrap();
}
