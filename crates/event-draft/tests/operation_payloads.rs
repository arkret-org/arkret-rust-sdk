#![cfg(feature = "extension")]

use arkret_canonical::canonical;
use arkret_event_draft::StrandCreateObject;
use arkret_models_collaboration::events_payloads::StrandPatchPayload;
use arkret_models_collaboration::objects::profiles::StrandTrack;
use arkret_models_kernel::events_payloads::object::ObjectCreatePayload;
use arkret_schema_conformance::event_payload_validator_catalog;
use arkret_wire::{ActorId, DidCoreId, Patch, RealmId, SchemaId, StrandId};
use serde_json::json;

#[test]
fn object_create_payload_wraps_strand_draft() {
    let actor = DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap();
    let realm_id = RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
    // A create object carries no id: the Strand id is derived from the create
    // Event's own `event_id` (spec `zh/models/common-fields.md` section 6.0).
    let strand = StrandCreateObject::new(realm_id, ActorId::service(actor))
        .with_metadata_title("Incident")
        .with_track("discussion", StrandTrack::discussion_primary());
    let payload = ObjectCreatePayload::new(strand).to_value().unwrap();
    assert!(payload["object"].get("id").is_none());
    assert_eq!(payload["object"]["schema"], SchemaId::STRAND_V1);
    assert!(payload["object"].get("stage").is_none());
    event_payload_validator_catalog()
        .unwrap()
        .validate_payload("ak.strand.create", &payload)
        .unwrap();
    assert_eq!(payload["object"]["metadata"]["title"], "Incident");
    canonical::validate_timestamp_canonical(payload["object"]["created_at"].as_str().unwrap())
        .unwrap();
}

#[test]
fn strand_tracks_update_accepts_configuration_leaf_patch() {
    let strand_id =
        StrandId::new("ak:strand:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1").unwrap();
    let patch: Patch = serde_json::from_value(json!({
        "tracks.discussion.primary": {"$op": "set", "value": true}
    }))
    .unwrap();
    // Track configuration belongs to the dedicated operation only.
    assert!(StrandPatchPayload::for_strand(strand_id.clone(), patch.clone()).is_err());
    let mut configuration = StrandPatchPayload {
        strand_id,
        patch,
        expected_state_digest: None,
        expected_synthesis_commit_id: None,
        participant_authority_digest: None,
        audience_revision: None,
    };
    configuration.validate_tracks_update().unwrap();
    let payload = serde_json::to_value(&configuration).unwrap();
    configuration.patch = serde_json::from_value(json!({
        "tracks.synthesis.content": {"$op":"unset"}
    }))
    .unwrap();
    assert!(configuration.validate_tracks_update().is_err());

    assert_eq!(
        payload["strand_id"],
        "ak:strand:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1"
    );
    assert!(payload.get("target_ref").is_none());
    assert!(payload.get("tracks").is_none());
    assert!(payload.get("patch").is_some());
    event_payload_validator_catalog()
        .unwrap()
        .validate_payload("ak.strand.tracks.update", &payload)
        .unwrap();
}
