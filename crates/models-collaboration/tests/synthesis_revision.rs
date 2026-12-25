use arkret_models_collaboration::events_payloads::StrandPatchPayload;
use arkret_models_collaboration::objects::strand::Strand;
use arkret_wire::{CurrentRevision, ObjectState, Patch, StrandId, StreamCommitId};
use serde_json::json;

#[test]
fn independent_slot_baselines_survive_card_edits_and_reject_competing_publications() {
    let strand_id = StrandId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [11; 32],
    ));
    let realm = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [14; 32],
    ));
    let actor = serde_json::from_value(json!({"kind":"account","account_id":{"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:station.example"}})).unwrap();
    let mut current = Strand::new_create(realm, "card", actor);
    current.id = Some(strand_id.clone());
    current.state = Some(ObjectState::Active);
    current.synthesis_revision = Some(CurrentRevision {
        commit_id: StreamCommitId::from_digest([12; 32]),
        stream_position: 10,
    });
    let mut patch = Patch::new();
    patch
        .insert(
            "tracks.synthesis.content",
            json!({"kind":"ak.content.text","body":"draft"}),
        )
        .unwrap();
    let draft = StrandPatchPayload::for_synthesis(
        strand_id.clone(),
        patch.clone(),
        Some(
            current
                .synthesis_revision
                .as_ref()
                .unwrap()
                .commit_id
                .clone(),
        ),
    )
    .unwrap();
    draft.validate_synthesis_update(&current).unwrap();
    current.metadata.as_mut().unwrap().title = Some("renamed card".into());
    draft.validate_synthesis_update(&current).unwrap();
    current.synthesis_revision.as_mut().unwrap().commit_id = StreamCommitId::from_digest([13; 32]);
    assert!(draft.validate_synthesis_update(&current).is_err());
    let strand_commit = StreamCommitId::from_digest([21; 32]);
    assert!(
        StrandPatchPayload::for_strand(strand_id.clone(), patch, strand_commit.clone()).is_err()
    );
    let mut ordinary = Patch::new();
    ordinary
        .insert("metadata.title", json!("another title"))
        .unwrap();
    let mut ordinary = StrandPatchPayload::for_strand(strand_id, ordinary, strand_commit).unwrap();
    ordinary.expected_synthesis_commit_id = Some(None);
    assert!(ordinary.validate().is_err());
}
