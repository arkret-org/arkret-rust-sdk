//! Content-address and pagination tests. Signature verification belongs to the caller.

use arkret_event_draft::PcrContentCoverage;
use arkret_wire::{CommittedEventFullView, CommittedEventRef, Event, RealmCommitId, ScopeRef};

fn chain(n: usize) -> Vec<CommittedEventFullView> {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/published-did-registration-fixture.json",
    )
    .unwrap();
    let pair = &fixture["request"]["published_identity"]["pcr_genesis_unit"]["events"];
    let genesis: Event = serde_json::from_value(pair[0].clone()).unwrap();
    let successor = arkret_wire::test_support::raw_event_for_actor_at(
        "ak.device.authorize",
        ScopeRef::Realm {
            realm_id: genesis.realm_id.clone(),
        },
        genesis.actor_id.clone(),
        pair[1]["payload"].clone(),
        genesis.created_at + chrono::TimeDelta::seconds(1),
    )
    .unwrap();
    let mut previous = None;
    (0..n)
        .map(|i| {
            let mut event = if i == 0 {
                genesis.clone()
            } else {
                successor.clone()
            };
            if i > 1 {
                event.created_at += chrono::TimeDelta::seconds(i as i64);
                event
                    .refresh_content_bound_identity_with_digest_suite(
                        arkret_canonical::DigestSuite::Sha256,
                    )
                    .unwrap();
            }
            let mut commit = arkret_wire::test_support::structural_realm_commit_at(
                &event,
                genesis.realm_id.clone(),
                i as u64,
                arkret_wire::DidUrl::new("did:web:station.example#notary").unwrap(),
                event.created_at,
            );
            commit.previous_commit_ref = previous.take();
            commit.commit_id = RealmCommitId::from_digest(arkret_canonical::sha256_bytes(
                &commit.canonical_id_bytes().unwrap(),
            ));
            previous = Some(commit.commit_id.clone());
            CommittedEventFullView { event, commit }
        })
        .collect()
}

fn cut(row: &CommittedEventFullView) -> CommittedEventRef {
    CommittedEventRef {
        event_id: row.event.event_id.clone(),
        commit_id: row.commit.commit_id.clone(),
        stream_ref: row.commit.stream_ref.clone(),
        stream_position: row.commit.stream_position,
    }
}

#[test]
fn encrypted_profile_preserves_its_public_avatar_in_the_same_entry() {
    let genesis = chain(1).pop().unwrap();
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let avatar = arkret_wire::BlobRef::from_bytes(b"public avatar");
    let event = arkret_wire::test_support::raw_event_for_actor_at(
        "ak.profile.create",
        ScopeRef::Realm {
            realm_id: genesis.event.realm_id.clone(),
        },
        genesis.event.actor_id.clone(),
        serde_json::json!({"object":{
            "principal_id":genesis.event.actor_id.as_account_id().unwrap().principal_id,
            "actor_kind":"user","display_name":"Recovered","avatar_blob_ref":avatar,
            "encrypted_private_fields":fixture["kat"]["envelope"],
        }}),
        genesis.event.created_at + chrono::TimeDelta::seconds(1),
    )
    .unwrap();
    let mut commit = arkret_wire::test_support::structural_realm_commit_at(
        &event,
        genesis.event.realm_id.clone(),
        1,
        arkret_wire::DidUrl::new("did:web:station.example#notary").unwrap(),
        event.created_at,
    );
    commit.previous_commit_ref = Some(genesis.commit.commit_id.clone());
    commit.commit_id = RealmCommitId::from_digest(arkret_canonical::sha256_bytes(
        &commit.canonical_id_bytes().unwrap(),
    ));
    let profile = CommittedEventFullView { event, commit };
    let mut coverage =
        PcrContentCoverage::new(genesis.event.event_id.clone(), cut(&profile)).unwrap();
    coverage.append(&genesis).unwrap();
    coverage.append(&profile).unwrap();
    let page = coverage.finish().unwrap().pop().unwrap();
    assert!(page.entries[1].blob_refs.contains(&avatar));
    assert!(!page.entries[1].root_refs.is_empty());
    assert!(!page.backup_refs.is_empty());
}

#[test]
fn trusted_cut_fixes_page_sizes_digests_and_the_last_original() {
    let originals = chain(257);
    for count in [1, 255, 256, 257] {
        let cut = cut(&originals[count - 1]);
        let mut inventory =
            PcrContentCoverage::new(originals[0].event.event_id.clone(), cut.clone()).unwrap();
        for original in &originals[..count] {
            inventory.append(original).unwrap();
        }
        let pages = inventory.finish().unwrap();
        assert_eq!(pages.len(), count.div_ceil(256));
        let mut previous = None;
        for (i, page) in pages.iter().enumerate() {
            assert_eq!(page.entries.len(), (count - i * 256).min(256));
            assert_eq!(page.cut, cut);
            assert_eq!(page.previous_page_digest, previous);
            let mut wire = serde_json::to_value(page).unwrap();
            wire.as_object_mut().unwrap().remove("page_digest");
            assert_eq!(
                arkret_canonical::canonical_sha256(&wire).unwrap(),
                page.page_digest.as_str()
            );
            previous = Some(page.page_digest.clone());
        }
        assert_eq!(pages.last().unwrap().entries.last().unwrap().source, cut);
    }
}

#[test]
fn missing_repeated_forked_or_foreign_original_never_completes_the_cut() {
    let originals = chain(257);
    let genesis = &originals[0].event.event_id;
    let current = cut(originals.last().unwrap());
    let start = || PcrContentCoverage::new(genesis.clone(), current.clone()).unwrap();
    let mut inventory = start();
    for row in &originals[..256] {
        inventory.append(row).unwrap();
    }
    assert!(inventory.finish().is_err());
    let mut inventory = start();
    inventory.append(&originals[0]).unwrap();
    assert!(inventory.append(&originals[0]).is_err());
    assert!(inventory.append(&originals[2]).is_err());
    let mut foreign = originals[1].clone();
    foreign.event.scope_ref = ScopeRef::RealmGenesis;
    assert!(inventory.append(&foreign).is_err());
    let mut fork = originals[1].clone();
    fork.commit.previous_commit_ref = Some(current.commit_id.clone());
    fork.commit.commit_id = RealmCommitId::from_digest(arkret_canonical::sha256_bytes(
        &fork.commit.canonical_id_bytes().unwrap(),
    ));
    assert!(inventory.append(&fork).is_err());
    for row in &originals[1..] {
        inventory.append(row).unwrap();
    }
    assert_eq!(inventory.finish().unwrap().len(), 2);
}
