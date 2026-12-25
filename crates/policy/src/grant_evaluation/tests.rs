use arkret_canonical::Timestamp;
use arkret_models_kernel::governance::grant_constraint::{
    CapabilityGrant, GrantConstraint, GrantConstraintEffect, GrantConstraintKind,
    GrantConstraintRecurrence, GrantConstraintRecurrenceDay, GrantConstraintRecurrenceFrequency,
    GrantConstraintScope, GrantConstraintSubkind,
};
use arkret_wire::{ActorId, CapabilityActionId, EvaluationClass, WireResourceSelector};
use jiff::SignedDuration;

use super::*;

const REALM: &str = "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru";
const STRAND_A: &str = "ak:strand:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv";
const STRAND_B: &str = "ak:strand:Aa-h0nYxlvhQk1U9H0yQTY4hZEVTz0be75pj6U70n7qy";
const LIST_A: &str = "ak:space:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7";
const LIST_B: &str = "ak:space:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv";

#[test]
fn action_requirements_keep_admission_and_description_exercise_aligned() {
    let action = "ak.strand.update";
    let resources = [realm()];
    assert!(!capability_grant_action_requirements_declared(
        action,
        &resources,
        &[]
    ));
    let mut fields = constraint(
        GrantConstraintKind::FieldAccess,
        GrantConstraintEffect::Allow,
    );
    assert!(!capability_grant_action_requirements_declared(
        action,
        &resources,
        &[fields.clone()]
    ));
    fields.allowed_write_fields = vec!["content".into(), "encrypted_content".into()];
    assert!(capability_grant_action_requirements_declared(
        action,
        &resources,
        &[fields.clone()]
    ));
    let grants = [grant(211, &[action], realm_wide(), vec![fields.clone()])];
    let target = strand(STRAND_A);
    let mut facts = OperationFacts {
        write_fields: Some(vec!["encrypted_content".into()]),
        ..Default::default()
    };
    assert!(allowed(&evaluate(
        &grants,
        action,
        &target,
        &facts,
        at("2026-10-01T00:00:00.000Z")
    )));
    facts.write_fields = Some(vec!["tracks.synthesis.encrypted_content".into()]);
    assert!(!allowed(&evaluate(
        &grants,
        action,
        &target,
        &facts,
        at("2026-10-01T00:00:00.000Z")
    )));
    fields.applies_to_actions = vec!["ak.space.update".into()];
    assert!(!capability_grant_action_requirements_declared(
        action,
        &resources,
        &[fields.clone()]
    ));
    fields.applies_to_actions.clear();
    fields.constraint_kind = GrantConstraintKind::Temporal;
    assert!(!capability_grant_action_requirements_declared(
        action,
        &resources,
        &[fields.clone()]
    ));
    fields.constraint_kind = GrantConstraintKind::FieldAccess;
    fields.effect = GrantConstraintEffect::Deny;
    assert!(!capability_grant_action_requirements_declared(
        action,
        &resources,
        &[fields]
    ));
}

#[test]
fn action_requirements_preserve_closed_selector_and_unbounded_window_exceptions() {
    assert!(capability_grant_action_requirements_declared(
        "ak.sidecar.write",
        &[strand(STRAND_A)],
        &[]
    ));
    assert!(capability_grant_action_requirements_declared(
        "ak.sidecar.write",
        &[realm()],
        &[]
    ));
    assert!(capability_grant_action_requirements_declared(
        "ak.message.revise.own",
        &[realm()],
        &[]
    ));
    assert!(!capability_grant_action_requirements_declared(
        "ak.unregistered.action",
        &[realm()],
        &[]
    ));
}

#[test]
fn action_requirements_need_a_global_expiry_not_a_local_or_refusal_window() {
    let action = "ak.message.mention.broadcast";
    let mut expiry = window(None, Some("2026-10-06T00:00:00.000Z"));
    let quota = rate(GrantConstraintScope::PerActor);
    assert!(capability_grant_action_requirements_declared(
        action,
        &[realm()],
        &[expiry.clone(), quota.clone()]
    ));
    assert_eq!(
        capability_constraints_expires_at(&[expiry.clone()]),
        expiry.expires_at
    );
    expiry.applies_to_actions = vec![action.into()];
    assert!(!capability_grant_action_requirements_declared(
        action,
        &[realm()],
        &[expiry.clone(), quota.clone()]
    ));
    assert!(capability_constraints_expires_at(&[expiry.clone()]).is_none());
    expiry.applies_to_actions.clear();
    expiry.effect = GrantConstraintEffect::Deny;
    assert!(!capability_grant_action_requirements_declared(
        action,
        &[realm()],
        &[expiry.clone(), quota.clone()]
    ));
    expiry.effect = GrantConstraintEffect::Allow;
    expiry.recurrence = Some(GrantConstraintRecurrence {
        frequency: Some(GrantConstraintRecurrenceFrequency::Daily),
        timezone: Some("UTC".into()),
        ..Default::default()
    });
    assert!(!capability_grant_action_requirements_declared(
        action,
        &[realm()],
        &[expiry, quota]
    ));
}

#[test]
fn applet_authority_requires_exact_service_and_registration_epoch() {
    let applet = arkret_wire::AppletId::new_v7_at(1_790_876_000_000);
    let executor = ActorId::service("ak:did_core:web:bridge.example".parse().unwrap());
    let epoch: arkret_wire::Hash = format!("sha256:{}", "1".repeat(64)).parse().unwrap();
    let grants = [grant(
        1,
        &["ak.message.create"],
        realm_wide(),
        vec![GrantConstraint::applet_authority(
            applet.clone(),
            executor.clone(),
            epoch.clone(),
        )],
    )];
    let mut facts = OperationFacts {
        applet_id: Some(applet.to_string()),
        executed_by: Some(executor),
        registration_epoch: Some(epoch.to_string()),
        ..Default::default()
    };
    let now = at("2026-10-01T18:41:32.000Z");
    assert!(allowed(&evaluate(
        &grants,
        "ak.message.create",
        &realm(),
        &facts,
        now
    )));
    facts.registration_epoch = Some(format!("sha256:{}", "2".repeat(64)));
    assert!(!allowed(&evaluate(
        &grants,
        "ak.message.create",
        &realm(),
        &facts,
        now
    )));
    facts.registration_epoch = Some(epoch.to_string());
    facts.executed_by = None;
    assert!(!allowed(&evaluate(
        &grants,
        "ak.message.create",
        &realm(),
        &facts,
        now
    )));
}

fn actor() -> ActorId {
    ActorId::account(arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:reader.example").unwrap(),
        arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ))
}

fn root_ref() -> serde_json::Value {
    serde_json::json!({
        "kind": "realm_root",
        "realm_id": REALM,
        "authority_event_id": arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x55; 32],
        ),
        "authority_generation": "0"
    })
}

fn grant(
    seed: u8,
    actions: &[&str],
    resources: serde_json::Value,
    constraints: Vec<GrantConstraint>,
) -> CapabilityGrant {
    let id = GrantId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [seed; 32],
    ));
    let mut grant: CapabilityGrant = serde_json::from_value(serde_json::json!({
        "id": id,
        "schema": "ak.schema.capability.v1",
        "realm_id": REALM,
        "issuer_actor_id": actor(),
        "subject": actor(),
        "actions": actions,
        "resources": resources,
        "issuer_authority_refs": [root_ref()],
        "authority_depth": 1,
        "authority_root_ref": root_ref(),
        "issued_at": "2026-09-21T00:00:00.000Z",
        "status": "active"
    }))
    .unwrap();
    grant.constraints = constraints.into();
    grant
}

fn realm_wide() -> serde_json::Value {
    serde_json::json!([{"kind": "realm", "realm_id": REALM}])
}

fn selector(value: serde_json::Value) -> WireResourceSelector {
    serde_json::from_value(value).unwrap()
}

fn realm() -> WireResourceSelector {
    selector(serde_json::json!({"kind": "realm", "realm_id": REALM}))
}

fn strand(id: &str) -> WireResourceSelector {
    selector(serde_json::json!({"kind": "strand", "realm_id": REALM, "strand_id": id}))
}

fn at(value: &str) -> Timestamp {
    value.parse::<arkret_canonical::Timestamp>().unwrap()
}

fn evaluate<'g>(
    grants: &'g [CapabilityGrant],
    action: &str,
    target: &WireResourceSelector,
    facts: &OperationFacts,
    now: Timestamp,
) -> GrantEvaluation<'g> {
    let actor = actor();
    evaluate_grants(
        &AuthorizationOperation {
            actor: &actor,
            actions: &[action],
            target,
            at: now,
            facts,
        },
        grants.iter(),
    )
}

fn allowed(evaluation: &GrantEvaluation<'_>) -> bool {
    !evaluation.unreserved().is_empty()
}

fn verdict_name(evaluation: &GrantEvaluation<'_>) -> &'static str {
    match evaluation {
        GrantEvaluation::Allowed(_) => "Allowed",
        GrantEvaluation::Denied => "Denied",
        GrantEvaluation::Quarantined => "Quarantined",
        GrantEvaluation::RequiresReview => "RequiresReview",
        GrantEvaluation::Unsatisfied => "Unsatisfied",
        GrantEvaluation::Unnamed => "Unnamed",
    }
}

#[test]
fn formal_constraint_matrix_preserves_unknown_refusals() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/constraint-evaluation-fixture.json",
    )
    .expect("the pinned normative constraint fixture must be available");
    let cases = fixture["schema_validation_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 44);
    let target = realm();
    for case in cases {
        let name = case["case_id"].as_str().unwrap();
        let action = case["action"].as_str().unwrap();
        assert!(case["facts"].as_object().unwrap().is_empty(), "{name}");
        let facts = OperationFacts::default();
        let constraint = serde_json::from_value(case["instance"].clone()).unwrap();
        let mut grants = vec![grant(91, &[action], realm_wide(), vec![constraint])];
        for (expected_key, unrestricted) in [
            ("expected_single_grant", false),
            ("expected_with_unrestricted_grant", true),
        ] {
            if unrestricted {
                grants.push(grant(92, &[action], realm_wide(), vec![]));
            }
            let result = evaluate(
                &grants,
                action,
                &target,
                &facts,
                at(case["verification_time"].as_str().unwrap()),
            );
            assert_eq!(
                verdict_name(&result),
                case[expected_key].as_str().unwrap(),
                "{name}: {expected_key}"
            );
        }
    }
}

#[test]
fn an_uninterpretable_object_window_is_unknown_for_every_effect() {
    for effect in [
        GrantConstraintEffect::Allow,
        GrantConstraintEffect::Deny,
        GrantConstraintEffect::Quarantine,
        GrantConstraintEffect::RequireReview,
    ] {
        let mut constraint = edit_window(&[CapabilityActionId::MESSAGE_REVISE_OWN], Some(0), None);
        constraint.effect = effect;
        let grants = [grant(
            93,
            &[CapabilityActionId::MESSAGE_REVISE_OWN],
            realm_wide(),
            vec![constraint],
        )];
        let facts = OperationFacts {
            target_created_at: Some(now()),
            ..OperationFacts::default()
        };
        let result = evaluate(
            &grants,
            CapabilityActionId::MESSAGE_REVISE_OWN,
            &realm(),
            &facts,
            now(),
        );
        let expected = match effect {
            GrantConstraintEffect::Allow => "Unsatisfied",
            GrantConstraintEffect::Deny => "Denied",
            GrantConstraintEffect::Quarantine => "Quarantined",
            GrantConstraintEffect::RequireReview => "RequiresReview",
        };
        assert_eq!(verdict_name(&result), expected);
    }
}

#[test]
fn an_unresolved_yesterday_does_not_hide_a_proven_window_today() {
    for instant in ["2026-03-09T07:00:00Z", "2026-11-02T06:45:00Z"] {
        let grants = recurring(GrantConstraintRecurrence {
            window_start: Some(
                if instant.contains("03-09") {
                    "02:30"
                } else {
                    "01:30"
                }
                .into(),
            ),
            window_end: Some(
                if instant.contains("03-09") {
                    "03:30"
                } else {
                    "02:30"
                }
                .into(),
            ),
            timezone: Some("America/New_York".into()),
            ..GrantConstraintRecurrence::default()
        });
        assert!(recurrence_allows(&grants, instant), "{instant}");
    }
}

#[test]
fn temporal_arithmetic_overflow_does_not_panic_or_drop_refusals() {
    let mut constraint = window(None, None);
    constraint.effect = GrantConstraintEffect::Deny;
    let grants = [
        grant(
            94,
            &[CapabilityActionId::MESSAGE_CREATE],
            realm_wide(),
            vec![constraint],
        ),
        grant(
            95,
            &[CapabilityActionId::MESSAGE_CREATE],
            realm_wide(),
            vec![],
        ),
    ];
    assert!(matches!(
        evaluate(
            &grants,
            CapabilityActionId::MESSAGE_CREATE,
            &realm(),
            &OperationFacts::default(),
            arkret_canonical::Timestamp::MAX,
        ),
        GrantEvaluation::Denied
    ));
}

fn constraint(kind: GrantConstraintKind, effect: GrantConstraintEffect) -> GrantConstraint {
    GrantConstraint::new(kind, effect)
}

fn now() -> Timestamp {
    at("2026-09-21T12:00:00Z")
}

#[test]
fn placement_grant_checks_both_resolved_containers() {
    let mut scope = constraint(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Allow,
    );
    scope.allowed_from_container_refs = vec![LIST_A.to_owned()];
    scope.allowed_to_container_refs = vec![LIST_B.to_owned()];
    let grants = [grant(
        19,
        &[CapabilityActionId::STRAND_MOVE],
        realm_wide(),
        vec![scope],
    )];
    let mut facts = OperationFacts {
        strand_id: Some(STRAND_A.to_owned()),
        from_container_id: Some(LIST_A.to_owned()),
        to_container_id: Some(LIST_B.to_owned()),
        ..OperationFacts::default()
    };
    assert!(allowed(&evaluate(
        &grants,
        CapabilityActionId::STRAND_MOVE,
        &strand(STRAND_A),
        &facts,
        now()
    )));
    facts.from_container_id = None;
    assert!(!allowed(&evaluate(
        &grants,
        CapabilityActionId::STRAND_MOVE,
        &strand(STRAND_A),
        &facts,
        now()
    )));
    facts.from_container_id = Some(LIST_B.to_owned());
    assert!(!allowed(&evaluate(
        &grants,
        CapabilityActionId::STRAND_MOVE,
        &strand(STRAND_A),
        &facts,
        now()
    )));
    facts.from_container_id = Some(LIST_A.to_owned());
    facts.to_container_id = Some(LIST_A.to_owned());
    assert!(!allowed(&evaluate(
        &grants,
        CapabilityActionId::STRAND_MOVE,
        &strand(STRAND_A),
        &facts,
        now()
    )));
}

#[test]
fn a_refusal_of_any_named_grant_cannot_be_bleached_by_another_grant() {
    let facts = OperationFacts::default();
    let mut deny = constraint(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Deny,
    );
    deny.denied_strand_ids = vec![STRAND_A.to_owned()];
    let grants = [
        grant(
            1,
            &[CapabilityActionId::MESSAGE_CREATE],
            realm_wide(),
            Vec::new(),
        ),
        grant(
            2,
            &[CapabilityActionId::MESSAGE_CREATE],
            realm_wide(),
            vec![deny],
        ),
    ];
    assert!(matches!(
        evaluate(
            &grants,
            CapabilityActionId::MESSAGE_CREATE,
            &strand(STRAND_A),
            &facts,
            now()
        ),
        GrantEvaluation::Denied
    ));
    assert!(allowed(&evaluate(
        &grants,
        CapabilityActionId::MESSAGE_CREATE,
        &strand(STRAND_B),
        &facts,
        now()
    )));
    // A Realm-wide target may be the denied Strand: undecidable matches.
    assert!(matches!(
        evaluate(
            &grants,
            CapabilityActionId::MESSAGE_CREATE,
            &realm(),
            &facts,
            now()
        ),
        GrantEvaluation::Denied
    ));
}

#[test]
fn refusal_effects_short_circuit_in_registered_order() {
    let facts = OperationFacts::default();
    let mut quarantine = constraint(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Quarantine,
    );
    quarantine.allowed_strand_ids = vec![STRAND_A.to_owned()];
    let mut review = constraint(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::RequireReview,
    );
    review.allowed_strand_ids = vec![STRAND_A.to_owned(), STRAND_B.to_owned()];
    let grants = [grant(
        1,
        &[CapabilityActionId::MESSAGE_CREATE],
        realm_wide(),
        vec![review, quarantine],
    )];
    assert!(matches!(
        evaluate(
            &grants,
            CapabilityActionId::MESSAGE_CREATE,
            &strand(STRAND_A),
            &facts,
            now()
        ),
        GrantEvaluation::Quarantined
    ));
    assert!(matches!(
        evaluate(
            &grants,
            CapabilityActionId::MESSAGE_CREATE,
            &strand(STRAND_B),
            &facts,
            now()
        ),
        GrantEvaluation::RequiresReview
    ));
}

#[test]
fn allow_constraints_of_one_grant_do_not_restrict_another() {
    let facts = OperationFacts {
        track: Some("discussion".to_owned()),
        ..OperationFacts::default()
    };
    let mut synthesis_only = constraint(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Allow,
    );
    synthesis_only.allowed_tracks = vec!["synthesis".to_owned()];
    let narrow = [grant(
        1,
        &[CapabilityActionId::MESSAGE_CREATE],
        realm_wide(),
        vec![synthesis_only],
    )];
    assert!(matches!(
        evaluate(
            &narrow,
            CapabilityActionId::MESSAGE_CREATE,
            &strand(STRAND_A),
            &facts,
            now()
        ),
        GrantEvaluation::Unsatisfied
    ));
    let mut both = narrow.to_vec();
    both.push(grant(
        2,
        &[CapabilityActionId::MESSAGE_CREATE],
        realm_wide(),
        Vec::new(),
    ));
    let evaluation = evaluate(
        &both,
        CapabilityActionId::MESSAGE_CREATE,
        &strand(STRAND_A),
        &facts,
        now(),
    );
    assert_eq!(evaluation.unreserved().len(), 1);
    assert_eq!(evaluation.unreserved()[0].id, both[1].id);
}

fn window(not_before: Option<&str>, expires_at: Option<&str>) -> GrantConstraint {
    let mut constraint = constraint(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    constraint.not_before = not_before.map(at);
    constraint.expires_at = expires_at.map(at);
    constraint
}

#[test]
fn validity_window_boundaries_follow_the_registered_tolerance() {
    let facts = OperationFacts::default();
    let skew = SignedDuration::from_millis(
        arkret_identifiers::protocol_time_tolerance_scenario_descriptor(
            arkret_identifiers::ProtocolTimeToleranceScenario::TemporalConstraint,
        )
        .tolerance_ms(),
    );
    let expires = at("2026-09-21T12:00:00Z");
    let grants = [grant(
        1,
        &[CapabilityActionId::REALM_ADMIN],
        realm_wide(),
        vec![window(None, Some("2026-09-21T12:00:00Z"))],
    )];
    let check = |instant| {
        allowed(&evaluate(
            &grants,
            CapabilityActionId::REALM_ADMIN,
            &realm(),
            &facts,
            instant,
        ))
    };
    assert!(check(expires - SignedDuration::from_millis(1)));
    assert!(!check(expires));
    assert!(!check(expires + skew));
    let starts = [grant(
        2,
        &[CapabilityActionId::REALM_ADMIN],
        realm_wide(),
        vec![window(Some("2026-09-21T12:00:00Z"), None)],
    )];
    let check = |instant| {
        allowed(&evaluate(
            &starts,
            CapabilityActionId::REALM_ADMIN,
            &realm(),
            &facts,
            instant,
        ))
    };
    assert!(check(expires - skew));
    assert!(!check(expires - skew - SignedDuration::from_millis(1)));
}

fn recurring(recurrence: GrantConstraintRecurrence) -> [CapabilityGrant; 1] {
    let mut constraint = window(None, None);
    constraint.constraint_subkind = Some(GrantConstraintSubkind::Window);
    constraint.recurrence = Some(recurrence);
    [grant(
        1,
        &[CapabilityActionId::REALM_ADMIN],
        realm_wide(),
        vec![constraint],
    )]
}

fn recurrence_allows(grants: &[CapabilityGrant], instant: &str) -> bool {
    allowed(&evaluate(
        grants,
        CapabilityActionId::REALM_ADMIN,
        &realm(),
        &OperationFacts::default(),
        at(instant),
    ))
}

#[test]
fn signed_audit_horizon_stops_at_recurring_and_physical_boundaries() {
    let mut grants = recurring(GrantConstraintRecurrence {
        frequency: Some(GrantConstraintRecurrenceFrequency::Weekly),
        days: vec![GrantConstraintRecurrenceDay::Mon].into(),
        window_start: Some("09:00:00".into()),
        window_end: Some("17:00:30".into()),
        timezone: Some("Asia/Shanghai".into()),
        ..Default::default()
    });
    let now = at("2026-09-21T09:00:00Z");
    assert_eq!(
        capability_grant_temporal_horizon(&grants[0], now, now + SignedDuration::from_secs(60)),
        at("2026-09-21T09:00:30Z")
    );
    grants[0].constraints.make_present()[0].expires_at = Some(at("2026-09-21T09:00:12.123Z"));
    assert_eq!(
        capability_grant_temporal_horizon(&grants[0], now, now + SignedDuration::from_secs(60)),
        at("2026-09-21T09:00:12.123Z")
    );
    let before_start = at("2026-09-21T00:59:00Z");
    grants[0].constraints.make_present()[0].expires_at = None;
    assert_eq!(
        capability_grant_temporal_horizon(
            &grants[0],
            before_start,
            before_start + SignedDuration::from_secs(60)
        ),
        at("2026-09-21T00:59:30Z")
    );
}

#[test]
fn weekly_windows_match_local_days_hours_and_midnight_crossings() {
    // 2026-09-21 is a Monday.
    let office = recurring(GrantConstraintRecurrence {
        frequency: Some(GrantConstraintRecurrenceFrequency::Weekly),
        days: vec![GrantConstraintRecurrenceDay::Mon].into(),
        window_start: Some("09:00".to_owned()),
        window_end: Some("17:00:00".to_owned()),
        timezone: Some("Asia/Shanghai".to_owned()),
        ..GrantConstraintRecurrence::default()
    });
    assert!(recurrence_allows(&office, "2026-09-21T01:00:00Z"));
    assert!(!recurrence_allows(&office, "2026-09-21T09:30:00Z"));
    // Within the tolerance before the start and before the end.
    assert!(recurrence_allows(&office, "2026-09-21T00:59:30Z"));
    assert!(!recurrence_allows(&office, "2026-09-21T00:59:29.999Z"));
    assert!(recurrence_allows(&office, "2026-09-21T08:59:00Z"));
    assert!(!recurrence_allows(&office, "2026-09-21T09:00:00Z"));
    // Tuesday is not listed.
    assert!(!recurrence_allows(&office, "2026-09-22T01:00:00Z"));

    let night = recurring(GrantConstraintRecurrence {
        days: vec![GrantConstraintRecurrenceDay::Mon].into(),
        window_start: Some("22:00".to_owned()),
        window_end: Some("02:00".to_owned()),
        ..GrantConstraintRecurrence::default()
    });
    assert!(recurrence_allows(&night, "2026-09-21T23:00:00Z"));
    assert!(recurrence_allows(&night, "2026-09-22T01:00:00Z"));
    assert!(!recurrence_allows(&night, "2026-09-21T01:00:00Z"));

    let daily = recurring(GrantConstraintRecurrence::default());
    assert!(recurrence_allows(&daily, "2026-09-24T03:00:00Z"));
}

#[test]
fn unregistered_recurrence_forms_fail_closed() {
    for recurrence in [
        GrantConstraintRecurrence {
            frequency: Some(GrantConstraintRecurrenceFrequency::Monthly),
            ..GrantConstraintRecurrence::default()
        },
        GrantConstraintRecurrence {
            frequency: Some(GrantConstraintRecurrenceFrequency::Weekly),
            ..GrantConstraintRecurrence::default()
        },
        GrantConstraintRecurrence {
            timezone: Some("Mars/Olympus".to_owned()),
            ..GrantConstraintRecurrence::default()
        },
        GrantConstraintRecurrence {
            window_start: Some("09:00".to_owned()),
            ..GrantConstraintRecurrence::default()
        },
        // 02:30 does not exist in New York on 2026-03-08.
        GrantConstraintRecurrence {
            window_start: Some("02:30".to_owned()),
            window_end: Some("03:30".to_owned()),
            timezone: Some("America/New_York".to_owned()),
            ..GrantConstraintRecurrence::default()
        },
    ] {
        let grants = recurring(recurrence.clone());
        assert!(
            !recurrence_allows(&grants, "2026-03-08T07:45:00Z"),
            "{recurrence:?}"
        );
    }
}

fn edit_window(actions: &[&str], edit: Option<u64>, redact: Option<u64>) -> GrantConstraint {
    let mut constraint = window(None, None);
    constraint.constraint_subkind = Some(GrantConstraintSubkind::EditWindow);
    constraint.applies_to_actions = actions.iter().map(|action| (*action).to_owned()).collect();
    constraint.message_edit_window_ms = edit;
    constraint.message_redact_window_ms = redact;
    constraint
}

fn own(grants: &[CapabilityGrant], action: &str, created: &str, instant: &str) -> bool {
    let facts = OperationFacts {
        target_created_at: Some(at(created)),
        ..OperationFacts::default()
    };
    allowed(&evaluate(grants, action, &realm(), &facts, at(instant)))
}

#[test]
fn self_service_windows_follow_their_own_action() {
    let revise = CapabilityActionId::MESSAGE_REVISE_OWN;
    let redact = CapabilityActionId::MESSAGE_REDACT_OWN;
    let grants = [grant(
        1,
        &[revise, redact],
        realm_wide(),
        vec![edit_window(&[revise], Some(900_000), None)],
    )];
    assert!(own(
        &grants,
        revise,
        "2026-09-21T12:00:00Z",
        "2026-09-21T12:14:59.999Z"
    ));
    assert!(!own(
        &grants,
        revise,
        "2026-09-21T12:00:00Z",
        "2026-09-21T12:15:00Z"
    ));
    // A window gated to another action is neutral.
    assert!(own(
        &grants,
        redact,
        "2026-09-21T12:00:00Z",
        "2026-09-23T12:00:00Z"
    ));

    // Redact shares a window that gates it unless it opts out.
    let mut shared = edit_window(&[revise, redact], Some(900_000), None);
    let grants = [grant(2, &[redact], realm_wide(), vec![shared.clone()])];
    assert!(!own(
        &grants,
        redact,
        "2026-09-21T12:00:00Z",
        "2026-09-21T13:00:00Z"
    ));
    shared.redact_after_window_allowed = Some(true);
    let grants = [grant(3, &[redact], realm_wide(), vec![shared.clone()])];
    assert!(own(
        &grants,
        redact,
        "2026-09-21T12:00:00Z",
        "2026-09-22T12:00:00Z"
    ));
    shared.message_redact_window_ms = Some(3_600_000);
    let grants = [grant(4, &[redact], realm_wide(), vec![shared])];
    assert!(!own(
        &grants,
        redact,
        "2026-09-21T12:00:00Z",
        "2026-09-21T13:06:00Z"
    ));

    // No verified target time, or a window without its action gate, fails.
    let grants = [grant(
        5,
        &[revise],
        realm_wide(),
        vec![edit_window(&[revise], Some(900_000), None)],
    )];
    assert!(!allowed(&evaluate(
        &grants,
        revise,
        &realm(),
        &OperationFacts::default(),
        now()
    )));
    let grants = [grant(
        6,
        &[revise],
        realm_wide(),
        vec![edit_window(&[], Some(900_000), None)],
    )];
    assert!(!own(
        &grants,
        revise,
        "2026-09-21T12:00:00Z",
        "2026-09-21T12:01:00Z"
    ));
}

#[test]
fn registered_windows_reject_out_of_range_millisecond_durations() {
    let start = at("2026-09-21T12:00:00Z");
    assert_eq!(
        budget_deadline(start, 900_000),
        Some(at("2026-09-21T12:15:00Z"))
    );
    assert_eq!(budget_deadline(start, 0), Some(start));
    assert_eq!(budget_deadline(start, MAX_DURATION_MS + 1), None);
    assert_eq!(budget_deadline(start, u64::MAX), None);
}

fn rate(scope: GrantConstraintScope) -> GrantConstraint {
    let mut constraint = constraint(GrantConstraintKind::Quota, GrantConstraintEffect::Allow);
    constraint.constraint_subkind = Some(GrantConstraintSubkind::Rate);
    constraint.max_operation_count = Some(3);
    constraint.period_ms = Some(3_600_000);
    constraint.constraint_scope = Some(scope);
    constraint
}

fn bounded<'g>(
    agents: &'g [CapabilityGrant],
    parents: &[CapabilityGrant],
    actions: &[&str],
    facts: &OperationFacts,
) -> GrantEvaluation<'g> {
    let agent = actor();
    let controller = ActorId::account(arkret_wire::AccountId::new(
        "ak:did_core:web:controller.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    ));
    evaluate_controller_bounded_grants(
        &AuthorizationOperation {
            actor: &agent,
            actions,
            target: &strand(STRAND_A),
            at: now(),
            facts,
        },
        &agents.iter().collect::<Vec<_>>(),
        &controller,
        &parents.iter().collect::<Vec<_>>(),
        &[],
        false,
    )
}

#[test]
fn controller_bound_execution_loses_authority_without_revoking_agent_grant() {
    let agents = [grant(1, &["ak.message.create"], realm_wide(), vec![])];
    let parents = [grant(2, &["ak.message.create"], realm_wide(), vec![])];
    let facts = OperationFacts::default();
    assert!(allowed(&bounded(
        &agents,
        &parents,
        &["ak.message.create"],
        &facts
    )));
    assert!(matches!(
        bounded(&agents, &[], &["ak.message.create"], &facts),
        GrantEvaluation::Unsatisfied
    ));
    assert!(allowed(&bounded(
        &agents,
        &parents,
        &["ak.message.create"],
        &facts
    )));
}

#[test]
fn controller_own_mapping_keeps_actual_author_and_global_refusals() {
    use arkret_models_kernel::governance::grant_constraint::{
        GrantConstraintCondition, GrantConstraintConditionKind,
    };
    let mut own = constraint(
        GrantConstraintKind::FieldAccess,
        GrantConstraintEffect::Allow,
    );
    own.allowed_write_fields = vec!["body".to_owned()];
    own.condition = Some(GrantConstraintCondition {
        kind: GrantConstraintConditionKind::ObjectIsOwnedByActor,
    });
    let mut agents = [grant(
        1,
        &["ak.message.revise.own"],
        realm_wide(),
        vec![own.clone()],
    )];
    let mut parents = vec![grant(
        2,
        &["ak.message.revise.own"],
        realm_wide(),
        vec![own.clone()],
    )];
    let mut facts = OperationFacts {
        target_owner: Some(actor()),
        target_created_at: Some(now()),
        write_fields: Some(vec!["body".to_owned()]),
        ..Default::default()
    };
    assert!(allowed(&bounded(
        &agents,
        &parents,
        &["ak.message.revise.own"],
        &facts
    )));
    let author = facts.target_owner.clone();
    own.effect = GrantConstraintEffect::Deny;
    own.allowed_write_fields.clear();
    own.denied_write_fields = vec!["body".to_owned()];
    parents.push(grant(
        3,
        &["ak.message.revise.own"],
        realm_wide(),
        vec![own],
    ));
    assert!(matches!(
        bounded(&agents, &parents, &["ak.message.revise.own"], &facts),
        GrantEvaluation::Denied
    ));
    assert_eq!(facts.target_owner, author);
    parents.pop();
    facts.target_owner = Some(ActorId::account(arkret_wire::AccountId::new(
        "ak:did_core:web:controller.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    )));
    assert!(!allowed(&bounded(
        &agents,
        &parents,
        &["ak.message.revise.own"],
        &facts
    )));
    agents[0].actions.push("ak.message.revise".to_owned());
    parents[0].actions.push("ak.message.revise".to_owned());
    assert!(allowed(&bounded(
        &agents,
        &parents,
        &["ak.message.revise.own", "ak.message.revise"],
        &facts
    )));
    facts.target_owner = None;
    assert!(!allowed(&bounded(
        &agents,
        &parents,
        &["ak.message.revise.own"],
        &facts
    )));
}

#[test]
fn controller_bound_execution_never_splices_action_and_resource_paths() {
    let agents = [grant(1, &["ak.message.create"], realm_wide(), vec![])];
    let parents = [
        grant(2, &["ak.reaction.add"], realm_wide(), vec![]),
        grant(
            3,
            &["ak.message.create"],
            serde_json::json!([{"kind":"strand","realm_id":REALM,"strand_id":STRAND_B}]),
            vec![],
        ),
    ];
    assert!(matches!(
        bounded(
            &agents,
            &parents,
            &["ak.message.create", "ak.reaction.add"],
            &OperationFacts::default()
        ),
        GrantEvaluation::Unsatisfied
    ));
}

#[test]
fn controller_bound_execution_preserves_global_refusals() {
    let agents = [grant(1, &["ak.message.create"], realm_wide(), vec![])];
    for effect in [
        GrantConstraintEffect::Deny,
        GrantConstraintEffect::Quarantine,
        GrantConstraintEffect::RequireReview,
    ] {
        let mut refusal = window(None, Some("2026-10-21T00:00:00Z"));
        refusal.effect = effect;
        let parents = [
            grant(2, &["ak.message.create"], realm_wide(), vec![]),
            grant(3, &["ak.message.create"], realm_wide(), vec![refusal]),
        ];
        assert!(
            bounded(
                &agents,
                &parents,
                &["ak.message.create"],
                &OperationFacts::default()
            )
            .is_refusal()
        );
    }
}

#[test]
fn controller_bound_quotas_keep_original_parent_keys_and_agent_limits() {
    let agents = [grant(
        1,
        &["ak.message.create"],
        realm_wide(),
        vec![rate(GrantConstraintScope::PerActor)],
    )];
    let parents = [grant(
        2,
        &["ak.message.create"],
        realm_wide(),
        vec![rate(GrantConstraintScope::PerActor)],
    )];
    let facts = OperationFacts::default();
    let GrantEvaluation::Allowed(paths) =
        bounded(&agents, &parents, &["ak.message.create"], &facts)
    else {
        panic!("both paths satisfy")
    };
    assert_eq!(paths[0].reservations.len(), 2);
    let parent_counter = paths[0]
        .reservations
        .iter()
        .find(|row| row.grant_id == parents[0].id)
        .unwrap();
    assert!(parent_counter.counter_key.contains("controller.example"));
    assert!(!parent_counter.counter_key.contains("reader.example"));
    let controller = ActorId::account(arkret_wire::AccountId::new(
        "ak:did_core:web:controller.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    ));
    let GrantEvaluation::Allowed(owner_paths) = evaluate_grants(
        &AuthorizationOperation {
            actor: &controller,
            actions: &["ak.message.create"],
            target: &strand(STRAND_A),
            at: now(),
            facts: &facts,
        },
        parents.iter(),
    ) else {
        panic!("controller path satisfies")
    };
    assert_eq!(*parent_counter, owner_paths[0].reservations[0]);
}

#[test]
fn controller_bound_parent_selection_is_canonical_not_quota_free_first() {
    let agents = [grant(1, &["ak.message.create"], realm_wide(), vec![])];
    let mut parents = [
        grant(
            2,
            &["ak.message.create"],
            realm_wide(),
            vec![rate(GrantConstraintScope::PerActor)],
        ),
        grant(3, &["ak.message.create"], realm_wide(), vec![]),
    ];
    parents.sort_by(|a, b| a.id.cmp(&b.id));
    parents[0].constraints = vec![rate(GrantConstraintScope::PerActor)].into();
    parents[1].constraints.make_present().clear();
    let GrantEvaluation::Allowed(paths) = bounded(
        &agents,
        &parents,
        &["ak.message.create"],
        &OperationFacts::default(),
    ) else {
        panic!("two parent paths")
    };
    assert_eq!(paths.len(), 2);
    assert_eq!(paths[0].reservations[0].grant_id, parents[0].id);
    assert!(paths[1].reservations.is_empty());
}

#[test]
fn controller_bound_execution_cannot_borrow_agent_runtime_evidence() {
    let applet = arkret_wire::AppletId::new_v7_at(1_790_876_000_000);
    let executor = ActorId::service("ak:did_core:web:bridge.example".parse().unwrap());
    let epoch: arkret_wire::Hash = format!("sha256:{}", "1".repeat(64)).parse().unwrap();
    let agents = [grant(1, &["ak.message.create"], realm_wide(), vec![])];
    let parents = [grant(
        2,
        &["ak.message.create"],
        realm_wide(),
        vec![GrantConstraint::applet_authority(
            applet.clone(),
            executor.clone(),
            epoch.clone(),
        )],
    )];
    let facts = OperationFacts {
        applet_id: Some(applet.to_string()),
        executed_by: Some(executor),
        registration_epoch: Some(epoch.to_string()),
        ..Default::default()
    };
    assert!(matches!(
        bounded(&agents, &parents, &["ak.message.create"], &facts),
        GrantEvaluation::Unsatisfied
    ));
}

#[test]
fn a_rate_quota_is_owed_as_a_reservation_and_is_required_for_broadcast() {
    let broadcast = CapabilityActionId::MESSAGE_MENTION_BROADCAST;
    let facts = OperationFacts::default();
    let quota = rate(GrantConstraintScope::PerRealm);
    let grants = [grant(
        1,
        &[broadcast],
        realm_wide(),
        vec![window(None, Some("2026-10-21T00:00:00Z")), quota.clone()],
    )];
    let evaluation = evaluate(&grants, broadcast, &strand(STRAND_A), &facts, now());
    let GrantEvaluation::Allowed(satisfied) = &evaluation else {
        panic!("a quota grant is allowed subject to its reservation");
    };
    assert!(evaluation.unreserved().is_empty());
    let reservation = &satisfied[0].reservations[0];
    assert_eq!(reservation.grant_id, grants[0].id);
    assert_eq!(reservation.max_operation_count, 3);
    assert_eq!(reservation.period_ms, 3_600_000);
    assert_eq!(reservation.window_id, now().as_millisecond() / 3_600_000);
    assert_eq!(
        reservation.counter_key,
        serde_json::to_string(&["per_realm", actor().to_string().as_str(), REALM]).unwrap()
    );
    assert_eq!(reservation.constraint_key, constraint_key(&quota).unwrap());

    // The broadcast grant without its registered quota is never sufficient.
    let unquoted = [grant(
        2,
        &[broadcast],
        realm_wide(),
        vec![window(None, Some("2026-10-21T00:00:00Z"))],
    )];
    assert!(matches!(
        evaluate(&unquoted, broadcast, &strand(STRAND_A), &facts, now()),
        GrantEvaluation::Unsatisfied
    ));

    // A per-Space quota needs the operation's Space.
    let per_space = [grant(
        3,
        &[CapabilityActionId::MESSAGE_CREATE],
        realm_wide(),
        vec![rate(GrantConstraintScope::PerSpace)],
    )];
    assert!(matches!(
        evaluate(
            &per_space,
            CapabilityActionId::MESSAGE_CREATE,
            &strand(STRAND_A),
            &facts,
            now()
        ),
        GrantEvaluation::Unsatisfied
    ));
}

#[test]
fn field_access_admits_listed_paths_and_denies_touched_ones() {
    let mut allow = constraint(
        GrantConstraintKind::FieldAccess,
        GrantConstraintEffect::Allow,
    );
    allow.allowed_write_fields = vec!["metadata.fields".to_owned()];
    let mut deny = constraint(
        GrantConstraintKind::FieldAccess,
        GrantConstraintEffect::Deny,
    );
    deny.denied_write_fields = vec!["metadata.fields.secret".to_owned()];
    let grants = [grant(
        1,
        &[CapabilityActionId::STRAND_UPDATE],
        realm_wide(),
        vec![allow, deny],
    )];
    let write = |fields: Option<Vec<&str>>| OperationFacts {
        write_fields: fields.map(|fields| fields.into_iter().map(str::to_owned).collect()),
        ..OperationFacts::default()
    };
    let target = strand(STRAND_A);
    let action = CapabilityActionId::STRAND_UPDATE;
    assert!(allowed(&evaluate(
        &grants,
        action,
        &target,
        &write(Some(vec!["metadata.fields.calendar"])),
        now()
    )));
    assert!(matches!(
        evaluate(
            &grants,
            action,
            &target,
            &write(Some(vec!["metadata.title"])),
            now()
        ),
        GrantEvaluation::Unsatisfied
    ));
    assert!(matches!(
        evaluate(
            &grants,
            action,
            &target,
            &write(Some(vec!["metadata.fields.secret.value"])),
            now()
        ),
        GrantEvaluation::Denied
    ));
    // Unknown written fields may touch the denied one.
    assert!(matches!(
        evaluate(&grants, action, &target, &write(None), now()),
        GrantEvaluation::Denied
    ));
    // `ak.strand.update` requires `allowed_write_fields`.
    let bare = [grant(2, &[action], realm_wide(), Vec::new())];
    assert!(matches!(
        evaluate(
            &bare,
            action,
            &target,
            &write(Some(vec!["metadata.title"])),
            now()
        ),
        GrantEvaluation::Unsatisfied
    ));
}

#[test]
fn kind_restriction_reads_the_target_object_kind() {
    let mut kinds = constraint(
        GrantConstraintKind::KindRestriction,
        GrantConstraintEffect::Allow,
    );
    kinds.allowed_object_kinds = vec!["strand".to_owned()];
    let grants = [grant(
        1,
        &[CapabilityActionId::MESSAGE_CREATE],
        realm_wide(),
        vec![kinds],
    )];
    let facts = OperationFacts::default();
    assert!(allowed(&evaluate(
        &grants,
        CapabilityActionId::MESSAGE_CREATE,
        &strand(STRAND_A),
        &facts,
        now()
    )));
    assert!(!allowed(&evaluate(
        &grants,
        CapabilityActionId::MESSAGE_CREATE,
        &realm(),
        &facts,
        now()
    )));
}

#[test]
fn undeclared_families_and_mismatched_classes_fail_closed() {
    let facts = OperationFacts::default();
    let target = strand(STRAND_A);
    let action = CapabilityActionId::MESSAGE_CREATE;
    let mut claim = constraint(
        GrantConstraintKind::ClaimBased,
        GrantConstraintEffect::Allow,
    );
    claim.constraint_subkind = Some(GrantConstraintSubkind::Claim);
    let mut kanban = constraint(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Allow,
    );
    kanban.allowed_relation_kinds = vec!["contains".to_owned()];
    let mut lying = serde_json::to_value(window(None, None)).unwrap();
    lying["evaluation_class"] = serde_json::json!("external");
    assert!(serde_json::from_value::<GrantConstraint>(lying).is_err());
    let regrant = GrantConstraint::authority_control(1, true);
    let mut guardian = constraint(
        GrantConstraintKind::ClaimBased,
        GrantConstraintEffect::RequireReview,
    );
    guardian.constraint_subkind = Some(GrantConstraintSubkind::Approval);
    guardian.approval_required = Some(true);
    guardian.approval_relation =
        Some(arkret_models_kernel::governance::grant_constraint::GrantApprovalRelation::Guardian);
    assert_eq!(
        canonical_evaluation_class(&guardian),
        Some(EvaluationClass::External)
    );
    for (seed, constraints, admitted) in [
        (1, vec![claim], false),
        (2, vec![kanban], false),
        (4, vec![regrant], true),
    ] {
        let grants = [grant(seed, &[action], realm_wide(), constraints)];
        assert_eq!(
            allowed(&evaluate(&grants, action, &target, &facts, now())),
            admitted,
            "{seed}"
        );
    }
    // An approval gate with no approval evidence carrier requires review.
    let mut approval = constraint(
        GrantConstraintKind::ClaimBased,
        GrantConstraintEffect::RequireReview,
    );
    approval.constraint_subkind = Some(GrantConstraintSubkind::Approval);
    approval.approval_required = Some(true);
    let grants = [grant(5, &[action], realm_wide(), vec![approval])];
    assert!(matches!(
        evaluate(&grants, action, &target, &facts, now()),
        GrantEvaluation::RequiresReview
    ));
}

#[test]
fn verified_approvals_discharge_only_the_exact_grant_constraint_and_action() {
    let action = CapabilityActionId::STRAND_MOVE;
    let subject = actor();
    let target = strand(STRAND_A);
    let facts = OperationFacts::default();
    let operation = AuthorizationOperation {
        actor: &subject,
        actions: &[action],
        target: &target,
        at: now(),
        facts: &facts,
    };
    let mut approval = constraint(
        GrantConstraintKind::ClaimBased,
        GrantConstraintEffect::RequireReview,
    );
    approval.constraint_subkind = Some(GrantConstraintSubkind::Approval);
    approval.approval_required = Some(true);
    let no_roster = grant(91, &[action], realm_wide(), vec![approval.clone()]);
    let no_roster_proof = VerifiedGrantApproval {
        grant_id: no_roster.id.clone(),
        constraint_digest: arkret_canonical::canonical_sha256(&approval).unwrap(),
        action: CapabilityActionId::StrandMove,
    };
    assert!(matches!(
        evaluate_grants_with_verified_approvals(&operation, &[no_roster], &[no_roster_proof]),
        GrantEvaluation::RequiresReview
    ));
    approval.approval_principal_ids = vec!["ak:did_core:web:approver.example".parse().unwrap()];
    let mut grants = vec![grant(91, &[action], realm_wide(), vec![approval.clone()])];
    let proof = VerifiedGrantApproval {
        grant_id: grants[0].id.clone(),
        constraint_digest: arkret_canonical::canonical_sha256(&approval).unwrap(),
        action: CapabilityActionId::StrandMove,
    };
    assert!(allowed(&evaluate_grants_with_verified_approvals(
        &operation,
        &grants,
        std::slice::from_ref(&proof)
    )));
    let mut wrong = proof.clone();
    wrong.constraint_digest.push('0');
    assert!(matches!(
        evaluate_grants_with_verified_approvals(&operation, &grants, &[wrong]),
        GrantEvaluation::RequiresReview
    ));
    let mut wrong = proof.clone();
    wrong.action = CapabilityActionId::StrandReorder;
    assert!(matches!(
        evaluate_grants_with_verified_approvals(&operation, &grants, &[wrong]),
        GrantEvaluation::RequiresReview
    ));
    grants.push(grant(92, &[action], realm_wide(), vec![approval]));
    assert!(matches!(
        evaluate_grants_with_verified_approvals(&operation, &grants, std::slice::from_ref(&proof)),
        GrantEvaluation::RequiresReview
    ));
    let mut deny = constraint(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Deny,
    );
    deny.denied_strand_ids = vec![STRAND_A.to_owned()];
    grants[1].constraints = vec![deny].into();
    assert!(matches!(
        evaluate_grants_with_verified_approvals(&operation, &grants, &[proof]),
        GrantEvaluation::Denied
    ));
}

#[test]
fn false_grant_approval_requirement_withdraws_only_its_own_review() {
    let subject = actor();
    let target = strand(STRAND_A);
    let facts = OperationFacts::default();
    let operation = AuthorizationOperation {
        actor: &subject,
        actions: &[CapabilityActionId::STRAND_MOVE],
        target: &target,
        at: now(),
        facts: &facts,
    };
    let mut approval = constraint(
        GrantConstraintKind::ClaimBased,
        GrantConstraintEffect::RequireReview,
    );
    approval.constraint_subkind = Some(GrantConstraintSubkind::Approval);
    approval.approval_required = Some(false);
    let mut grants = vec![grant(
        93,
        &[CapabilityActionId::STRAND_MOVE],
        realm_wide(),
        vec![approval],
    )];
    assert!(allowed(&evaluate_grants_with_verified_approvals(
        &operation,
        &grants,
        &[]
    )));
    grants[0].constraints.make_present().push(constraint(
        GrantConstraintKind::Confidentiality,
        GrantConstraintEffect::RequireReview,
    ));
    assert!(matches!(
        evaluate_grants_with_verified_approvals(&operation, &grants, &[]),
        GrantEvaluation::RequiresReview
    ));
}

#[test]
fn approval_proof_never_discharges_mixed_predicates() {
    let subject = actor();
    let target = strand(STRAND_A);
    let facts = OperationFacts::default();
    let operation = AuthorizationOperation {
        actor: &subject,
        actions: &[CapabilityActionId::STRAND_MOVE],
        target: &target,
        at: now(),
        facts: &facts,
    };
    for (field, value) in [
        (
            "not_before",
            serde_json::json!(arkret_canonical::canonical::format_timestamp_canonical(
                now() + jiff::SignedDuration::from_hours((1) * 24)
            )),
        ),
        (
            "expires_at",
            serde_json::json!(arkret_canonical::canonical::format_timestamp_canonical(
                now() - jiff::SignedDuration::from_hours((1) * 24)
            )),
        ),
        ("max_resource_count", serde_json::json!(0)),
        ("allowed_space_ids", serde_json::json!([LIST_B])),
        ("accountability_required", serde_json::json!(true)),
        ("condition", serde_json::json!({"kind":"always"})),
        ("x_unregistered_predicate", serde_json::json!(true)),
    ] {
        for effect in [
            GrantConstraintEffect::Allow,
            GrantConstraintEffect::RequireReview,
        ] {
            for required in [true, false] {
                let mut raw =
                    serde_json::to_value(constraint(GrantConstraintKind::ClaimBased, effect))
                        .unwrap();
                raw["constraint_subkind"] = serde_json::json!("approval");
                raw["approval_required"] = serde_json::json!(required);
                raw[field] = value.clone();
                if field == "accountability_required" {
                    assert!(serde_json::from_value::<GrantConstraint>(raw).is_err());
                    continue;
                }
                let mixed: GrantConstraint = serde_json::from_value(raw).unwrap();
                let grants = [grant(
                    94,
                    &[CapabilityActionId::STRAND_MOVE],
                    realm_wide(),
                    vec![mixed.clone()],
                )];
                let proof = VerifiedGrantApproval {
                    grant_id: grants[0].id.clone(),
                    constraint_digest: arkret_canonical::canonical_sha256(&mixed).unwrap(),
                    action: CapabilityActionId::StrandMove,
                };
                let result = evaluate_grants_with_verified_approvals(&operation, &grants, &[proof]);
                assert!(
                    !allowed(&result),
                    "{field}: {effect:?}, required={required}"
                );
            }
        }
    }
}

fn managed_control(regrant: bool, depth: u64) -> GrantConstraint {
    let mut c = constraint(
        GrantConstraintKind::AuthorityControl,
        GrantConstraintEffect::Allow,
    );
    c.authority_regrant_allowed = Some(regrant);
    c.max_authority_depth = Some(depth);
    c.allowed_managed_actor_roles =
        vec![arkret_models_kernel::governance::grant_constraint::ManagedActorRole::Bot];
    c
}
fn typed_managed_parent(seed: u8, actions: &[&str]) -> CapabilityGrant {
    let mut p = grant(seed, actions, realm_wide(), vec![managed_control(false, 1)]);
    let service = ActorId::service("ak:did_core:web:bridge.example".parse().unwrap());
    p.subject = arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(
        service.clone(),
    );
    p.constraints
        .make_present()
        .push(GrantConstraint::applet_authority(
            "ak:applet:019d10e0-0000-7000-8000-000000000001"
                .parse()
                .unwrap(),
            service,
            format!("sha256:{}", "1".repeat(64)).parse().unwrap(),
        ));
    p
}
fn typed_managed_child(
    parents: &[&CapabilityGrant],
) -> arkret_models_kernel::events_payloads::CapabilityGrantCreateBody {
    use arkret_models_kernel::governance::grant_constraint::{
        CapabilitySubject, IssuerAuthorityRef,
    };
    let CapabilitySubject::Actor(service) = &parents[0].subject else {
        panic!("Service source")
    };
    let subject = ActorId::realm(
        arkret_wire::RealmActorId::new(
            parents[0].realm_id.clone().unwrap(),
            "ak:bot:AXrw54_r8iPVFSBGJhTZduzx5vRg62wu8bdDrUhCm9hR"
                .parse()
                .unwrap(),
        )
        .unwrap(),
    );
    let mut constraints = parents[0].constraints.clone().into_value();
    for c in &mut constraints {
        if c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority) {
            c.executed_by = Some(subject.clone());
        } else if c.constraint_kind == GrantConstraintKind::AuthorityControl {
            c.allowed_managed_actor_roles.clear();
            c.authority_regrant_allowed = Some(false);
            c.max_authority_depth = Some(0);
        }
    }
    arkret_models_kernel::events_payloads::CapabilityGrantCreateBody {
        schema: parents[0].schema.clone(),
        realm_id: parents[0].realm_id.clone(),
        issuer_id: service.clone(),
        subject: CapabilitySubject::Actor(subject),
        actions: parents
            .iter()
            .flat_map(|p| p.actions.iter().cloned())
            .collect(),
        resources: parents[0].resources.clone(),
        constraints: constraints.into(),
        issuer_authority_refs: parents
            .iter()
            .map(|p| IssuerAuthorityRef::Grant {
                grant_id: p.id.clone(),
            })
            .collect(),
        issued_at: at("2026-10-01T18:41:32.000Z"),
    }
}
#[test]
fn managed_source_contributions_cover_actions_resources_and_full_identity() {
    use arkret_models_kernel::governance::grant_constraint::{CapabilitySubject, ManagedActorRole};

    use crate::grant_authority::{AuthorityError, validate_managed_service_sources as validate};
    let a = typed_managed_parent(201, &["ak.message.create"]);
    let b = typed_managed_parent(202, &["ak.event.read"]);
    let mut c = typed_managed_child(&[&a, &b]);
    assert!(validate(&c, &[&a, &b], ManagedActorRole::Bot).is_ok());
    for flag in [None, Some(false), Some(true)] {
        let mut exhausted = a.clone();
        exhausted.constraints.make_present()[0].max_authority_depth = Some(0);
        exhausted.constraints.make_present()[0].authority_regrant_allowed = flag;
        assert_eq!(
            validate(&c, &[&exhausted, &b], ManagedActorRole::Bot),
            Err(AuthorityError::Regrant)
        );
    }
    let mut lookup = a.clone();
    lookup.actions = vec!["ak.realm.ghost.resolve".into()];
    assert_eq!(
        validate(&c, &[&lookup, &b], ManagedActorRole::Bot),
        Err(AuthorityError::Regrant)
    );
    let original_subject = c.subject.clone();
    c.subject = CapabilitySubject::Actor(actor());
    assert_eq!(
        validate(&c, &[&a, &b], ManagedActorRole::Bot),
        Err(AuthorityError::Coverage)
    );
    c.subject = CapabilitySubject::Actor(ActorId::realm(
        arkret_wire::RealmActorId::new(
            "ak:realm:AT2LoQ65P6bU2ZDxq9XbubTSMDrqzlK8EFJNmM_pxt62"
                .parse()
                .unwrap(),
            "ak:bot:AXrw54_r8iPVFSBGJhTZduzx5vRg62wu8bdDrUhCm9hR"
                .parse()
                .unwrap(),
        )
        .unwrap(),
    ));
    assert_eq!(
        validate(&c, &[&a, &b], ManagedActorRole::Bot),
        Err(AuthorityError::Coverage)
    );
    c.subject = original_subject;
    c.actions.push("ak.strand.create".into());
    assert_eq!(
        validate(&c, &[&a, &b], ManagedActorRole::Bot),
        Err(AuthorityError::Coverage)
    );
    c.actions.pop();
    c.resources = vec![WireResourceSelector::realm(
        "ak:realm:AT2LoQ65P6bU2ZDxq9XbubTSMDrqzlK8EFJNmM_pxt62"
            .parse()
            .unwrap(),
    )];
    assert_eq!(
        validate(&c, &[&a, &b], ManagedActorRole::Bot),
        Err(AuthorityError::Coverage)
    );
    c.resources = a.resources.clone();
    let mut other = b.clone();
    other.subject = CapabilitySubject::Actor(actor());
    assert_eq!(
        validate(&c, &[&a, &other], ManagedActorRole::Bot),
        Err(AuthorityError::Coverage)
    );
    c.constraints
        .make_present()
        .iter_mut()
        .find(|v| v.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority))
        .unwrap()
        .executed_by = Some(c.issuer_id.clone());
    assert_eq!(
        validate(&c, &[&a, &b], ManagedActorRole::Bot),
        Err(AuthorityError::Constraints)
    );
}
#[test]
fn managed_window_hygiene_uses_each_actions_contributors() {
    use arkret_models_kernel::governance::grant_constraint::ManagedActorRole;

    use crate::grant_authority::{AuthorityError, validate_managed_service_sources as validate};
    let mut a = typed_managed_parent(203, &["ak.message.create"]);
    let mut b = typed_managed_parent(204, &["ak.event.read"]);
    let temporal = |from, until| {
        let mut c = constraint(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
        c.not_before = Some(at(from));
        c.expires_at = Some(at(until));
        c
    };
    a.constraints.make_present().push(temporal(
        "2026-10-01T00:00:00.000Z",
        "2026-10-05T00:00:00.000Z",
    ));
    b.constraints.make_present().push(temporal(
        "2026-10-03T00:00:00.000Z",
        "2026-10-07T00:00:00.000Z",
    ));
    let mut c = typed_managed_child(&[&a, &b]);
    assert_eq!(
        validate(&c, &[&a, &b], ManagedActorRole::Bot),
        Err(AuthorityError::Window)
    );
    let t = c
        .constraints
        .make_present()
        .iter_mut()
        .find(|c| c.constraint_kind == GrantConstraintKind::Temporal)
        .unwrap();
    t.not_before = Some(at("2026-10-03T00:00:00.000Z"));
    assert!(validate(&c, &[&a, &b], ManagedActorRole::Bot).is_ok());
    c.constraints
        .make_present()
        .iter_mut()
        .find(|c| c.constraint_kind == GrantConstraintKind::Temporal)
        .unwrap()
        .expires_at = Some(at("2026-10-06T00:00:00.000Z"));
    assert_eq!(
        validate(&c, &[&a, &b], ManagedActorRole::Bot),
        Err(AuthorityError::Window)
    );
}
#[test]
fn current_authority_is_action_local_and_deduplicates_shared_ancestors() {
    use arkret_models_kernel::governance::grant_constraint::{
        CapabilityGrantStatus, CapabilitySubject, IssuerAuthorityRef,
    };

    use crate::grant_authority::{AuthorityError, current_sources};
    let mut ancestor = grant(
        205,
        &["ak.message.create", "ak.event.read"],
        realm_wide(),
        vec![managed_control(true, 2)],
    );
    ancestor.subject = CapabilitySubject::Actor(actor());
    let mut a = typed_managed_parent(206, &["ak.message.create"]);
    let mut b = typed_managed_parent(207, &["ak.event.read"]);
    a.issuer_authority_refs = vec![IssuerAuthorityRef::Grant {
        grant_id: ancestor.id.clone(),
    }];
    b.issuer_authority_refs = a.issuer_authority_refs.clone();
    a.authority_depth = 2;
    b.authority_depth = 2;
    let mut child = grant(
        208,
        &["ak.message.create", "ak.event.read"],
        realm_wide(),
        vec![],
    );
    let CapabilitySubject::Actor(service) = &a.subject else {
        panic!("Service source")
    };
    child.issuer_id = service.clone();
    child.authority_depth = 3;
    child.issuer_authority_refs = vec![
        IssuerAuthorityRef::Grant {
            grant_id: a.id.clone(),
        },
        IssuerAuthorityRef::Grant {
            grant_id: b.id.clone(),
        },
    ];
    b.status = CapabilityGrantStatus::Revoked;
    let mut grants = std::collections::BTreeMap::from([
        (a.id.clone(), a.clone()),
        (b.id.clone(), b.clone()),
        (ancestor.id.clone(), ancestor.clone()),
        (child.id.clone(), child.clone()),
    ]);
    let now = at("2026-10-01T18:41:32.000Z");
    let target = realm();
    let sources =
        current_sources(&child, "ak.message.create", &target, &grants, now, |_| true).unwrap();
    assert_eq!(sources.len(), 2);
    assert!(sources.iter().any(|s| s.id == ancestor.id));
    assert!(matches!(
        current_sources(&child, "ak.event.read", &target, &grants, now, |_| true),
        Err(AuthorityError::Closed)
    ));
    assert!(matches!(
        current_sources(&child, "ak.message.create", &target, &grants, now, |_| {
            false
        }),
        Err(AuthorityError::Closed)
    ));
    b.status = CapabilityGrantStatus::Active;
    b.actions = vec!["ak.message.create".into()];
    grants.insert(b.id.clone(), b);
    assert_eq!(
        current_sources(&child, "ak.message.create", &target, &grants, now, |_| true)
            .unwrap()
            .len(),
        3
    );
    grants.get_mut(&ancestor.id).unwrap().issuer_authority_refs = vec![IssuerAuthorityRef::Grant {
        grant_id: ancestor.id.clone(),
    }];
    assert!(current_sources(&child, "ak.message.create", &target, &grants, now, |_| true).is_err());
}
#[test]
fn authority_source_evaluation_keeps_the_original_service_quota_key() {
    let mut parent = typed_managed_parent(209, &["ak.realm.owner"]);
    parent.constraints = vec![rate(GrantConstraintScope::PerRealm)].into();
    let arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(service) =
        &parent.subject
    else {
        panic!("Service")
    };
    let target = realm();
    let facts = OperationFacts::default();
    let actions = ["ak.message.create"];
    let operation = AuthorizationOperation {
        actor: service,
        actions: &actions,
        target: &target,
        at: at("2026-10-01T18:41:32.000Z"),
        facts: &facts,
    };
    let GrantEvaluation::Allowed(satisfied) =
        evaluate_authority_sources_with_verified_approvals(&operation, [&parent], &[])
    else {
        panic!("implied source action")
    };
    assert_eq!(satisfied[0].grant.id, parent.id);
    assert_eq!(satisfied[0].reservations[0].grant_id, parent.id);
    assert!(
        satisfied[0].reservations[0]
            .counter_key
            .contains(service.signing_principal_id().unwrap().as_str())
    );
    assert!(matches!(
        evaluate_grants(&operation, [&parent]),
        GrantEvaluation::Unnamed
    ));
}

#[test]
fn managed_sources_split_resources_without_joining_unrelated_current_fences() {
    use arkret_models_kernel::governance::grant_constraint::{
        CapabilityGrantStatus, CapabilitySubject, IssuerAuthorityRef, ManagedActorRole,
    };

    use crate::grant_authority::{
        AuthorityError, current_sources, validate_managed_service_sources,
    };
    let mut a = typed_managed_parent(210, &["ak.message.create"]);
    let mut b = typed_managed_parent(211, &["ak.message.create"]);
    a.resources = vec![strand(STRAND_A)];
    b.resources = vec![strand(STRAND_B)];
    let mut body = typed_managed_child(&[&a, &b]);
    body.actions = vec!["ak.message.create".into()];
    body.resources.extend(b.resources.clone());
    assert!(validate_managed_service_sources(&body, &[&a, &b], ManagedActorRole::Bot).is_ok());
    let mut child = grant(
        212,
        &["ak.message.create"],
        realm_wide(),
        body.constraints.clone().into_value(),
    );
    child.issuer_id = body.issuer_id;
    child.subject = body.subject;
    child.resources = body.resources;
    child.issuer_authority_refs = body.issuer_authority_refs;
    child.authority_depth = 2;
    b.status = CapabilityGrantStatus::Revoked;
    let rows = std::collections::BTreeMap::from([(a.id.clone(), a.clone()), (b.id.clone(), b)]);
    assert_eq!(
        current_sources(
            &child,
            "ak.message.create",
            &strand(STRAND_A),
            &rows,
            now(),
            |_| true
        )
        .unwrap()
        .len(),
        1
    );
    assert!(matches!(
        current_sources(
            &child,
            "ak.message.create",
            &strand(STRAND_B),
            &rows,
            now(),
            |_| true
        ),
        Err(AuthorityError::Closed)
    ));
    let mut wrong = a;
    wrong.subject = CapabilitySubject::Actor(ActorId::account(arkret_wire::AccountId::new(
        actor().signing_principal_id().unwrap().clone(),
        "ak:did_core:web:other-station.example".parse().unwrap(),
    )));
    let mut ordinary = grant(
        213,
        &["ak.message.create"],
        realm_wide(),
        vec![managed_control(false, 0)],
    );
    ordinary.issuer_authority_refs = vec![IssuerAuthorityRef::Grant {
        grant_id: wrong.id.clone(),
    }];
    ordinary.authority_depth = 2;
    let rows = std::collections::BTreeMap::from([(wrong.id.clone(), wrong)]);
    assert!(matches!(
        current_sources(
            &ordinary,
            "ak.message.create",
            &strand(STRAND_A),
            &rows,
            now(),
            |_| true
        ),
        Err(AuthorityError::Coverage)
    ));
}
#[test]
fn current_source_graph_accepts_four_levels_and_rejects_a_fifth() {
    use arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef;

    use crate::grant_authority::{AuthorityError, current_sources};
    let mut rows = std::collections::BTreeMap::new();
    let mut previous = None;
    for index in 0..5 {
        let mut node = grant(
            214 + index,
            &["ak.message.create"],
            realm_wide(),
            vec![managed_control(true, 4)],
        );
        if let Some(id) = previous {
            node.issuer_authority_refs = vec![IssuerAuthorityRef::Grant { grant_id: id }];
        }
        node.authority_depth = u64::from(index) + 1;
        previous = Some(node.id.clone());
        rows.insert(node.id.clone(), node.clone());
        let result = current_sources(&node, "ak.message.create", &realm(), &rows, now(), |_| true);
        if index < 4 {
            assert_eq!(result.unwrap().len(), usize::from(index));
        } else {
            assert!(matches!(result, Err(AuthorityError::Depth)));
        }
    }
}

#[test]
fn a_missing_global_refusal_source_is_not_a_known_revocation() {
    use arkret_models_kernel::governance::grant_constraint::{
        CapabilityGrantStatus, CapabilitySubject, IssuerAuthorityRef,
    };

    use crate::grant_authority::{AuthorityError, current_subject_grants};
    let allow = typed_managed_parent(220, &["ak.message.create"]);
    let CapabilitySubject::Actor(service) = &allow.subject else {
        panic!("Service")
    };
    let mut ancestor = grant(
        221,
        &["ak.message.create"],
        realm_wide(),
        vec![managed_control(true, 2)],
    );
    let mut deny = typed_managed_parent(222, &["ak.message.create"]);
    let mut constraint = constraint(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Deny,
    );
    constraint.denied_strand_ids = vec![STRAND_A.into()];
    deny.constraints.make_present().push(constraint);
    deny.issuer_authority_refs = vec![IssuerAuthorityRef::Grant {
        grant_id: ancestor.id.clone(),
    }];
    deny.authority_depth = 2;
    let mut rows = std::collections::BTreeMap::from([
        (allow.id.clone(), allow.clone()),
        (deny.id.clone(), deny.clone()),
    ]);
    assert!(matches!(
        current_subject_grants(
            service,
            "ak.message.create",
            &strand(STRAND_A),
            &rows,
            now(),
            |_| true
        ),
        Err(AuthorityError::UnprovedPath)
    ));
    ancestor.status = CapabilityGrantStatus::Revoked;
    rows.insert(ancestor.id.clone(), ancestor.clone());
    assert_eq!(
        current_subject_grants(
            service,
            "ak.message.create",
            &strand(STRAND_A),
            &rows,
            now(),
            |_| true
        )
        .unwrap()
        .len(),
        1
    );
    ancestor.status = CapabilityGrantStatus::Active;
    rows.insert(ancestor.id.clone(), ancestor);
    let current = current_subject_grants(
        service,
        "ak.message.create",
        &strand(STRAND_A),
        &rows,
        now(),
        |_| true,
    )
    .unwrap();
    let facts = OperationFacts::default();
    let target = strand(STRAND_A);
    let actions = ["ak.message.create"];
    let operation = AuthorizationOperation {
        actor: service,
        actions: &actions,
        target: &target,
        at: now(),
        facts: &facts,
    };
    assert!(matches!(
        evaluate_authority_sources_with_verified_approvals(&operation, current, &[]),
        GrantEvaluation::Denied
    ));
}

#[test]
fn member_read_source_requires_explicit_managed_role_and_exact_applet_binding() {
    use arkret_models_kernel::governance::grant_constraint::{CapabilitySubject, ManagedActorRole};

    use crate::grant_authority::managed_service_source;
    let mut source = typed_managed_parent(223, &["ak.event.read"]);
    let CapabilitySubject::Actor(service) = source.subject.clone() else {
        panic!("Service")
    };
    let binding = source
        .constraints
        .iter()
        .find(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority))
        .unwrap();
    let applet = binding.applet_id.clone().unwrap();
    let epoch = binding.registration_epoch.clone().unwrap();
    assert!(managed_service_source(
        &source,
        &service,
        &applet,
        &epoch,
        ManagedActorRole::Bot,
        "ak.event.read"
    ));
    assert!(!managed_service_source(
        &source,
        &service,
        &applet,
        &epoch,
        ManagedActorRole::Bot,
        "ak.object.read_content"
    ));
    let wrong = format!("sha256:{}", "2".repeat(64)).parse().unwrap();
    assert!(!managed_service_source(
        &source,
        &service,
        &applet,
        &wrong,
        ManagedActorRole::Bot,
        "ak.event.read"
    ));
    source
        .constraints
        .make_present()
        .retain(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority));
    assert!(!managed_service_source(
        &source,
        &service,
        &applet,
        &epoch,
        ManagedActorRole::Bot,
        "ak.event.read"
    ));
}

#[test]
fn scoped_constraint_identifiers_fail_closed_before_effect_filters_or_quota_keys() {
    for literal in [
        " ".to_owned(),
        "é".to_owned(),
        "🦀".repeat(256),
        String::new(),
        "ak:constraint:invalid".into(),
        "🦀".repeat(257),
    ] {
        let valid = arkret_wire::validate_bounded_non_typed_identifier(&literal, 256).is_ok();
        let mut source = constraint(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
        source.constraint_key = Some(literal.clone());
        assert_eq!(
            constraint_key(&source),
            valid.then(|| format!("id:{literal}"))
        );
        // A malformed identifier must not be skipped even on a constraint that
        // does not apply to this action or cannot match a deny condition.
        for session_carrier in [false, true] {
            let mut source = source.clone();
            if session_carrier {
                source.constraint_key = None;
                source.allowed_session_chain_handles = vec![literal.clone()];
                let expected = arkret_canonical::canonical_json_bytes(&source)
                    .ok()
                    .filter(|_| valid)
                    .map(|bytes| format!("sha256:{}", arkret_canonical::sha256_digest(bytes)));
                assert_eq!(constraint_key(&source), expected);
                assert_eq!(source.allowed_session_chain_handles[0], literal);
            }
            source.applies_to_actions = vec!["ak.message.revise".into()];
            let grants = [grant(
                251,
                &["ak.message.create"],
                realm_wide(),
                vec![source.clone()],
            )];
            let result = evaluate(
                &grants,
                "ak.message.create",
                &realm(),
                &OperationFacts::default(),
                at("2026-10-01T00:00:00.000Z"),
            );
            if !valid {
                assert!(matches!(result, GrantEvaluation::Unsatisfied));
            }
            let actor = actor();
            let target = realm();
            let facts = OperationFacts::default();
            let operation = AuthorizationOperation {
                actor: &actor,
                actions: &["ak.message.create"],
                target: &target,
                at: at("2026-10-01T00:00:00.000Z"),
                facts: &facts,
            };
            if !valid {
                assert!(matches!(
                    evaluate_constraint_ceiling(&operation, &[source]),
                    GrantEvaluation::Unsatisfied
                ));
            }
        }
    }
}

#[test]
fn original_realm_acceptance_bounds_all_effects_without_session_or_clock_fallback() {
    let action = "ak.message.create";
    let target = strand(STRAND_A);
    let start = at("2024-01-31T12:00:00.000Z");
    let end = at("2024-03-01T12:00:00.000Z");
    let duration_ms = 30 * 86_400_000;
    assert_eq!(budget_deadline(start, duration_ms), Some(end));
    assert_eq!(budget_deadline(start, 0), Some(start));
    for invalid in [MAX_DURATION_MS + 1, u64::MAX] {
        assert!(budget_deadline(start, invalid).is_none());
    }
    for effect in [
        GrantConstraintEffect::Allow,
        GrantConstraintEffect::Deny,
        GrantConstraintEffect::Quarantine,
        GrantConstraintEffect::RequireReview,
    ] {
        let mut budget = constraint(GrantConstraintKind::Temporal, effect);
        budget.max_duration_ms = Some(duration_ms);
        assert_eq!(
            canonical_evaluation_class(&budget),
            Some(EvaluationClass::RealmState)
        );
        let grants = [grant(99, &[action], realm_wide(), vec![budget.clone()])];
        let mut facts = OperationFacts::default();
        let id = &grants[0].id;
        let check = |facts: &OperationFacts, now| {
            let op = AuthorizationOperation {
                actor: &actor(),
                actions: &[action],
                target: &target,
                at: now,
                facts,
            };
            temporal_matches(&op, action, &budget, Some(id))
        };
        assert!(matches!(check(&facts, start), Tri::Unknown));
        std::sync::Arc::make_mut(&mut facts.grant_accepted_at).insert(id.clone(), start);
        assert!(matches!(
            check(&facts, start - SignedDuration::from_millis(1)),
            Tri::Unknown
        ));
        assert!(matches!(
            check(&facts, end - SignedDuration::from_millis(1)),
            Tri::Yes
        ));
        assert!(matches!(check(&facts, end), Tri::No));
        let before = evaluate(&grants, action, &target, &facts, start);
        assert!(match effect {
            GrantConstraintEffect::Allow => allowed(&before),
            GrantConstraintEffect::Deny => matches!(before, GrantEvaluation::Denied),
            GrantConstraintEffect::Quarantine => matches!(before, GrantEvaluation::Quarantined),
            GrantConstraintEffect::RequireReview =>
                matches!(before, GrantEvaluation::RequiresReview),
        });
        assert_eq!(
            capability_grant_temporal_horizon(&grants[0], start, end),
            start
        );
        budget.max_session_duration_ms = Some(1_800_000);
        assert_eq!(
            canonical_evaluation_class(&budget),
            Some(EvaluationClass::External)
        );
    }
}

#[test]
fn issuer_session_limit_requires_a_current_anchor_and_excludes_the_deadline() {
    let start = at("2026-12-01T09:00:00.000Z");
    let tick = SignedDuration::from_millis(1);
    let action = "ak.message.create";
    let mut rule = constraint(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    rule.max_session_duration_ms = Some(120_000);
    let grants = [grant(99, &[action], realm_wide(), vec![rule])];
    let permits = |session_anchor_at, now| {
        let facts = OperationFacts {
            issuer_time: arkret_models_kernel::session_grants::IssuerTimeInterval::synchronized(
                now, 0,
            )
            .map(|v| (now, v)),
            session_anchor_at,
            ..Default::default()
        };
        allowed(&evaluate(&grants, action, &strand(STRAND_A), &facts, now))
    };
    assert!(!permits(None, start));
    assert!(!permits(Some(start + tick), start));
    assert!(permits(Some(start), start));
    let deadline = start + SignedDuration::from_mins(2);
    assert!(permits(Some(start), deadline - tick));
    assert!(!permits(Some(start), deadline));
}

#[test]
fn an_anchor_alone_cannot_prove_issuer_time() {
    let start = at("2026-12-01T09:00:00.000Z");
    let action = "ak.message.create";
    let mut c = constraint(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    c.max_session_duration_ms = Some(81_000);
    let grants = [grant(99, &[action], realm_wide(), vec![c])];
    let now = start + SignedDuration::from_secs(50);
    let facts = OperationFacts {
        session_anchor_at: Some(start),
        ..Default::default()
    };
    assert!(!allowed(&evaluate(
        &grants,
        action,
        &strand(STRAND_A),
        &facts,
        now
    )));
}

#[test]
fn issuer_session_limit_expires_at_original_deadline() {
    let start = at("2026-12-01T09:00:00.000Z");
    let facts = |now| OperationFacts {
        session_anchor_at: Some(start),
        issuer_time: arkret_models_kernel::session_grants::IssuerTimeInterval::synchronized(now, 0)
            .map(|v| (now, v)),
        ..Default::default()
    };
    let action = "ak.message.create";
    let target = strand(STRAND_A);
    for effect in [
        GrantConstraintEffect::Allow,
        GrantConstraintEffect::Deny,
        GrantConstraintEffect::RequireReview,
        GrantConstraintEffect::Quarantine,
    ] {
        let mut c = constraint(GrantConstraintKind::Temporal, effect);
        c.max_session_duration_ms = Some(7_200_000);
        let grants = [grant(99, &[action], realm_wide(), vec![c])];
        let inside = evaluate(
            &grants,
            action,
            &target,
            &facts(start + SignedDuration::from_mins(40)),
            start + SignedDuration::from_mins(40),
        );
        assert!(match effect {
            GrantConstraintEffect::Allow => allowed(&inside),
            GrantConstraintEffect::Deny => matches!(inside, GrantEvaluation::Denied),
            GrantConstraintEffect::RequireReview =>
                matches!(inside, GrantEvaluation::RequiresReview),
            GrantConstraintEffect::Quarantine => matches!(inside, GrantEvaluation::Quarantined),
        });
        let expired = evaluate(
            &grants,
            action,
            &target,
            &facts(start + SignedDuration::from_hours(2)),
            start + SignedDuration::from_hours(2),
        );
        assert_eq!(allowed(&expired), effect != GrantConstraintEffect::Allow);
    }
}

#[test]
fn issuer_reservation_requires_current_matching_anchors() {
    let account = actor().as_account_id().unwrap().clone();
    let start = at("2026-12-01T09:00:00.000Z");
    let budget = IssuanceBudgetFacts {
        account,
        started_at: start,
        checked_at: start,
        expires_at: start + SignedDuration::from_mins(15),
    };
    let mut rule = constraint(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    rule.max_session_duration_ms = Some(120_000);
    let grants = [grant(99, &["ak.message.create"], realm_wide(), vec![rule])];
    let permits = |budget, now| {
        allowed(&evaluate(
            &grants,
            "ak.message.create",
            &strand(STRAND_A),
            &OperationFacts {
                issuance_budget: Some(budget),
                ..Default::default()
            },
            now,
        ))
    };
    assert!(permits(budget.clone(), start));
    assert!(permits(
        budget.clone(),
        start - SignedDuration::from_secs(1)
    ));
    let mut expired = budget.clone();
    expired.checked_at = start + SignedDuration::from_mins(2);
    assert!(!permits(expired, start));
    let mut malformed = budget.clone();
    malformed.expires_at = start;
    assert!(!permits(malformed, start));
    let mut wrong = budget.clone();
    wrong.account.principal_id = wrong.account.station_id.clone();
    assert!(!permits(wrong, start));
    let mut unordered = budget;
    unordered.started_at += SignedDuration::from_secs(1);
    assert!(!permits(unordered, start));
}

#[test]
fn read_with_unknown_paths_preserves_read_refusals() {
    let mut rule = constraint(
        GrantConstraintKind::FieldAccess,
        GrantConstraintEffect::Deny,
    );
    rule.denied_read_fields = vec!["metadata.title".into()];
    let actor = actor();
    let target = strand(STRAND_A);
    let field_match = |read_fields| {
        let facts = OperationFacts {
            read_fields,
            ..Default::default()
        };
        field_access_matches(
            &AuthorizationOperation {
                actor: &actor,
                actions: &["ak.object.read_content"],
                target: &target,
                at: at("2026-10-01T00:00:00.000Z"),
                facts: &facts,
            },
            &rule,
        )
    };
    assert_eq!(field_match(Some(ReadFieldSet::Unknown)), Tri::Unknown);
    assert_eq!(
        field_match(Some(ReadFieldSet::Paths(vec!["metadata.title".into()]))),
        Tri::Yes
    );
    assert_eq!(
        field_match(Some(ReadFieldSet::Paths(vec!["metadata.topic".into()]))),
        Tri::No
    );
    assert_eq!(field_match(None), Tri::No);
}

#[test]
fn conditions_are_bound_to_the_actual_message_or_realm_target() {
    use GrantConstraintConditionKind::{ActorIsController, ObjectIsEncrypted, ObjectIsUnencrypted};
    let actor = actor();
    let realm = realm();
    let id = arkret_wire::MessageId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [11; 32],
    ));
    let mut message = realm.clone();
    message.kind = ResourceSelectorKind::Message;
    message.message_id = Some(id.clone());
    let realm_id = realm.realm_id.clone().unwrap();
    let facts = OperationFacts {
        realm_controller: Some((realm_id.clone(), actor.clone())),
        message_encrypted: Some((realm_id, id, true)),
        ..OperationFacts::default()
    };
    let matches = |target, kind| {
        condition_holds(
            &AuthorizationOperation {
                actor: &actor,
                actions: &["ak.object.read_content"],
                target,
                at: at("2026-10-01T00:00:00.000Z"),
                facts: &facts,
            },
            kind,
        )
    };
    assert_eq!(matches(&message, ObjectIsEncrypted), Tri::Yes);
    assert_eq!(matches(&message, ObjectIsUnencrypted), Tri::No);
    assert_eq!(matches(&realm, ObjectIsEncrypted), Tri::Unknown);
    assert_eq!(matches(&realm, ActorIsController), Tri::Yes);
    assert_eq!(matches(&message, ActorIsController), Tri::Unknown);
}

#[test]
fn registered_sessionless_branch_skips_only_its_own_session_budget() {
    let actor = actor();
    let target = strand(STRAND_A);
    let facts = OperationFacts {
        sessionless_operation: Some((
            actor.clone(),
            CapabilityActionId::MessageCreate,
            target.clone(),
        )),
        ..Default::default()
    };
    let op = AuthorizationOperation {
        actor: &actor,
        target: &target,
        actions: &["ak.message.create"],
        at: at("2026-10-01T00:00:00.000Z"),
        facts: &facts,
    };
    let mut rule = constraint(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    rule.max_session_duration_ms = Some(0);
    assert_eq!(
        temporal_matches(&op, "ak.message.create", &rule, None),
        Tri::Yes
    );
    assert_eq!(
        temporal_matches(&op, "ak.message.revise", &rule, None),
        Tri::Unknown
    );
    rule.effect = GrantConstraintEffect::Deny;
    assert_eq!(
        temporal_matches(&op, "ak.message.create", &rule, None),
        Tri::No
    );
    rule.max_duration_ms = Some(3_600_000);
    assert_eq!(
        temporal_matches(&op, "ak.message.create", &rule, None),
        Tri::Unknown
    );
}

#[test]
fn ghost_channel_pairs_are_indivisible_at_issue_and_use() {
    use arkret_models_kernel::governance::grant_constraint::{
        GhostChannelBinding, ManagedActorRole,
    };

    use crate::grant_authority::validate_managed_service_sources;
    let channel = |location: &str, id: &str| GhostChannelBinding {
        protocol: "chat".into(),
        external_instance_id: "west".into(),
        external_location_id: location.into(),
        strand_id: id.parse().unwrap(),
    };
    let a = channel("news", STRAND_A);
    let b = channel("ops", STRAND_B);
    let crossed = channel("ops", STRAND_A);
    let mut parent = typed_managed_parent(201, &["ak.message.create"]);
    let binding = parent
        .constraints
        .make_present()
        .iter_mut()
        .find(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority))
        .unwrap();
    binding.allowed_channel_bindings = Some(vec![a.clone(), b.clone()]);
    let authority = binding.clone();
    let mut child = typed_managed_child(&[&parent]);
    for (requested, valid) in [
        (vec![a.clone()], true),
        (vec![b], true),
        (vec![crossed.clone()], false),
        (vec![a.clone(), a.clone()], false),
        (vec![], false),
    ] {
        child
            .constraints
            .make_present()
            .iter_mut()
            .find(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority))
            .unwrap()
            .allowed_channel_bindings = Some(requested);
        assert_eq!(
            validate_managed_service_sources(&child, &[&parent], ManagedActorRole::Bot).is_ok(),
            valid
        );
    }
    let mut facts = OperationFacts {
        applet_id: authority.applet_id.as_ref().map(ToString::to_string),
        executed_by: authority.executed_by.clone(),
        registration_epoch: authority
            .registration_epoch
            .as_ref()
            .map(ToString::to_string),
        ..Default::default()
    };
    let grants = [grant(
        1,
        &["ak.message.create"],
        realm_wide(),
        vec![authority],
    )];
    let now = at("2026-10-01T18:41:32.000Z");
    for (binding, valid) in [(Some(a), true), (Some(crossed), false), (None, false)] {
        facts.ghost_channel = binding;
        assert_eq!(
            allowed(&evaluate(
                &grants,
                "ak.message.create",
                &strand(STRAND_A),
                &facts,
                now
            )),
            valid
        );
    }
}

#[test]
fn ghost_lookup_requires_one_whole_pair_in_one_live_service_grant() {
    use arkret_models_kernel::events_payloads::GhostExternalNamespace;
    use arkret_models_kernel::governance::grant_constraint::CapabilitySubject;
    let actor =
        ActorId::service(arkret_wire::DidCoreId::new("ak:did_core:web:bridge.example").unwrap());
    let applet =
        arkret_wire::AppletId::new("ak:applet:01904100-0000-7000-8000-000000000001").unwrap();
    let epoch = arkret_wire::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    let action = CapabilityActionId::REALM_GHOST_RESOLVE;
    let pair = |protocol: &str, instance: &str| GhostExternalNamespace {
        protocol: protocol.to_owned(),
        external_instance_id: instance.to_owned(),
    };
    let make = |id, namespace| {
        let mut constraint =
            GrantConstraint::applet_authority(applet.clone(), actor.clone(), epoch.clone());
        constraint.ghost_lookup_namespaces = Some(vec![namespace]);
        let mut row = grant(id, &[action], realm_wide(), vec![constraint]);
        row.subject = CapabilitySubject::Actor(actor.clone());
        row
    };
    let grants = [make(1, pair("slack", "A")), make(2, pair("matrix", "B"))];
    let target = realm();
    for (requested, expected) in [
        (Some(pair("slack", "A")), true),
        (Some(pair("slack", "B")), false),
        (None, false),
    ] {
        let facts = OperationFacts {
            applet_id: Some(applet.to_string()),
            executed_by: Some(actor.clone()),
            registration_epoch: Some(epoch.to_string()),
            ghost_external_namespace: requested,
            ..Default::default()
        };
        assert_eq!(
            allowed(&evaluate_grants(
                &AuthorizationOperation {
                    actor: &actor,
                    actions: &[action],
                    target: &target,
                    facts: &facts,
                    at: at("2026-10-01T18:41:32.000Z")
                },
                grants.iter()
            )),
            expected
        );
    }
}
