//! Writer matching binds one retained original to its exact selector. These
//! tests do not replace independent original signature or current-row checks.

use arkret_canonical::DigestSuite;
use arkret_models_applet::{
    RealmActorArchiveInventoryEntry, RealmActorArchiveInventoryManifest,
    realm_actor_selector_subject, validate_realm_actor_current_writer,
};
use arkret_models_kernel::events_payloads::key_backup::KeyBackupActiveSeries;
use arkret_schema_conformance::spec_json_artifact;
use arkret_wire::{
    ActorId, CurrentSelector, DidCoreId, Event, EventId, EventKind, GrantId, RealmActorBackupKind,
    ScopeRef,
};
use serde_json::json;

fn native_series() -> (Event, CurrentSelector) {
    let fixture = spec_json_artifact("fixtures/realm-actor-content-backup-fixture.json").unwrap();
    let manifest: RealmActorArchiveInventoryManifest =
        serde_json::from_value(fixture["archive_inventory"].clone()).unwrap();
    let event = manifest
        .entries
        .into_iter()
        .find_map(|entry| match entry {
            RealmActorArchiveInventoryEntry::Series(entry) => Some(entry.source.event),
            _ => None,
        })
        .unwrap();
    let record: KeyBackupActiveSeries =
        serde_json::from_value(serde_json::to_value(&event.payload).unwrap()).unwrap();
    let selector = CurrentSelector::RealmActorKeyBackupActiveSeries {
        actor_id: record.actor_id,
        effective_scope: record.effective_scope.unwrap(),
        backup_kind: RealmActorBackupKind::SecretStorage,
    };
    (event, selector)
}

#[test]
fn manager_change_writes_recovery_for_its_own_actor_and_realm() {
    let (series, selector) = native_series();
    let actor = realm_actor_selector_subject(&selector).unwrap().clone();
    let mut event = arkret_wire::test_support::raw_event_for_actor_at(
        EventKind::RealmActorManagerChange.as_str(),
        series.scope_ref,
        actor.clone(),
        json!({}),
        series.created_at,
    )
    .unwrap();
    let recovery = CurrentSelector::RealmActorRecovery {
        actor_id: actor.clone(),
    };
    validate_realm_actor_current_writer(&recovery, &event).unwrap();
    assert!(
        validate_realm_actor_current_writer(
            &CurrentSelector::RealmActorIdentity {
                actor_id: actor.clone()
            },
            &event
        )
        .is_err()
    );
    let mut other = actor;
    let ActorId::Realm { realm_actor_id } = &mut other else {
        unreachable!()
    };
    *realm_actor_id = arkret_wire::RealmActorId::new(
        realm_actor_id.realm_id.clone(),
        DidCoreId::new("ak:did_core:webvh:QmTnpRaadxso9gmuqCaoT54ib4kWKNt1F5UuqXN6i5hwey").unwrap(),
    )
    .unwrap();
    assert!(
        validate_realm_actor_current_writer(
            &CurrentSelector::RealmActorRecovery { actor_id: other },
            &event
        )
        .is_err()
    );
    event.scope_ref = ScopeRef::RealmControl {
        realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
            DigestSuite::Sha256,
            [97; 32],
        )),
    };
    assert!(validate_realm_actor_current_writer(&recovery, &event).is_err());
}

#[test]
fn native_series_original_matches_only_its_registered_selector() {
    let (event, selector) = native_series();
    validate_realm_actor_current_writer(&selector, &event).unwrap();
    let actor_id = realm_actor_selector_subject(&selector).unwrap().clone();
    for unrelated in [
        CurrentSelector::RealmActorIdentity {
            actor_id: actor_id.clone(),
        },
        CurrentSelector::RealmActorManager {
            actor_id: actor_id.clone(),
        },
        CurrentSelector::RealmActorRecovery { actor_id },
    ] {
        assert!(validate_realm_actor_current_writer(&unrelated, &event).is_err());
    }
}

#[test]
fn native_series_writer_binds_complete_actor_and_scope() {
    let (event, selector) = native_series();
    let CurrentSelector::RealmActorKeyBackupActiveSeries {
        actor_id,
        effective_scope,
        ..
    } = &selector
    else {
        unreachable!()
    };
    let mut another_actor = actor_id.clone();
    let ActorId::Realm { realm_actor_id } = &mut another_actor else {
        unreachable!()
    };
    *realm_actor_id = arkret_wire::RealmActorId::new(
        realm_actor_id.realm_id.clone(),
        DidCoreId::new("ak:did_core:webvh:QmTnpRaadxso9gmuqCaoT54ib4kWKNt1F5UuqXN6i5hwey").unwrap(),
    )
    .unwrap();
    let wrong_actor = CurrentSelector::RealmActorKeyBackupActiveSeries {
        actor_id: another_actor,
        effective_scope: effective_scope.clone(),
        backup_kind: RealmActorBackupKind::SecretStorage,
    };
    assert!(validate_realm_actor_current_writer(&wrong_actor, &event).is_err());
    let foreign = ScopeRef::Realm {
        realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
            DigestSuite::Sha256,
            [97; 32],
        )),
    };
    let foreign_selector = CurrentSelector::RealmActorKeyBackupActiveSeries {
        actor_id: actor_id.clone(),
        effective_scope: foreign.clone(),
        backup_kind: RealmActorBackupKind::SecretStorage,
    };
    assert!(validate_realm_actor_current_writer(&foreign_selector, &event).is_err());
    let mut rebound = event.clone();
    rebound
        .payload
        .insert("effective_scope".into(), json!(foreign));
    assert!(validate_realm_actor_current_writer(&foreign_selector, &rebound).is_err());
    let mut wrong_target = event;
    wrong_target.payload.insert(
        "actor_id".into(),
        json!(realm_actor_selector_subject(&wrong_actor).unwrap()),
    );
    assert!(validate_realm_actor_current_writer(&selector, &wrong_target).is_err());
}

#[test]
fn native_series_writer_requires_its_service_control_branch() {
    let (event, selector) = native_series();
    for case in [
        "kind",
        "actor",
        "realm",
        "scope",
        "applet",
        "authorization",
        "executed_by",
    ] {
        let mut wrong = event.clone();
        match case {
            "kind" => wrong.kind = EventKind::RealmActorCreate,
            "actor" => wrong.actor_id = realm_actor_selector_subject(&selector).unwrap().clone(),
            "realm" => {
                wrong.scope_ref = ScopeRef::RealmControl {
                    realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                        DigestSuite::Sha256,
                        [99; 32],
                    )),
                };
            }
            "scope" => {
                wrong.scope_ref = ScopeRef::Realm {
                    realm_id: wrong.require_realm_id().unwrap(),
                };
            }
            "applet" => wrong.applet_id = None,
            "authorization" => {
                wrong.authorization_ref = Some(
                    GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [98; 32]))
                        .into(),
                );
            }
            "executed_by" => wrong.executed_by = Some(event.actor_id.clone()),
            _ => unreachable!(),
        }
        assert!(
            validate_realm_actor_current_writer(&selector, &wrong).is_err(),
            "{case} cannot supply the native current writer"
        );
    }
}

#[test]
fn native_series_writer_uses_current_v1_typed_record_validation() {
    let (event, selector) = native_series();
    for case in [
        "schema",
        "class",
        "zero_version",
        "scope",
        "manager",
        "device_proof",
        "extra",
    ] {
        let mut wrong = event.clone();
        match case {
            "schema" => {
                wrong.payload.insert(
                    "schema".into(),
                    json!("ak.schema.key_backup_active_series.v0"),
                );
            }
            "class" => {
                wrong.payload.insert("backup_kind".into(), json!("other"));
            }
            "zero_version" => {
                wrong
                    .payload
                    .insert("series_pointer_revision".into(), json!("0"));
            }
            "scope" => {
                wrong.payload.insert(
                    "effective_scope".into(),
                    json!(ScopeRef::RealmControl {
                        realm_id: wrong.require_realm_id().unwrap(),
                    }),
                );
            }
            "manager" => {
                wrong.payload.remove("manager_ref");
            }
            "device_proof" => {
                let proof = wrong.payload.get_mut("signature_proof").unwrap();
                proof["device_authorize_event_id"] = json!(event.event_id);
            }
            "extra" => {
                wrong
                    .payload
                    .insert("target_actor_id".into(), json!(event.actor_id));
            }
            _ => unreachable!(),
        }
        assert!(
            validate_realm_actor_current_writer(&selector, &wrong).is_err(),
            "{case} must fail the existing typed native record contract"
        );
    }
}
