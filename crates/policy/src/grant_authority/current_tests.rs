//! Actual current-candidate and positive-source boundaries, without I/O.
use arkret_canonical::DigestSuite;
use arkret_wire::{AccountId, CapabilityActionId, EventId, RealmId};
use jiff::SignedDuration;

use super::*;
use crate::grant_evaluation::{
    AuthorizationOperation, GrantEvaluation, OperationFacts, evaluate_grants,
};

const ACTION: &str = CapabilityActionId::CALL_RECORD;

fn at(minute: i64) -> Timestamp {
    "2026-11-01T00:00:00.000Z".parse::<Timestamp>().unwrap() + SignedDuration::from_mins(minute)
}

fn actor(name: &str) -> ActorId {
    ActorId::account(AccountId::new(
        format!("ak:did_core:web:{name}.example").parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    ))
}

fn realm() -> RealmId {
    RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [240; 32]))
}

fn root_source() -> IssuerAuthorityRef {
    IssuerAuthorityRef::RealmRoot {
        realm_id: realm(),
        authority_event_ref: EventId::from_digest(DigestSuite::Sha256, [241; 32]),
        authority_generation: 0,
    }
}

fn root_current(source: &IssuerAuthorityRef) -> bool {
    source == &root_source()
}

fn temporal(
    effect: GrantConstraintEffect,
    action: Option<&str>,
    from: Option<i64>,
    until: Option<i64>,
) -> GrantConstraint {
    let mut constraint = GrantConstraint::new(GrantConstraintKind::Temporal, effect);
    constraint.applies_to_actions = action.into_iter().map(str::to_owned).collect();
    constraint.not_before = from.map(at);
    constraint.expires_at = until.map(at);
    constraint
}

fn grant(seed: u8, subject: ActorId, constraints: Vec<GrantConstraint>) -> CapabilityGrant {
    let root = AuthorityRootRef::RealmRoot {
        realm_id: realm(),
        authority_event_ref: EventId::from_digest(DigestSuite::Sha256, [241; 32]),
        authority_generation: 0,
    };
    serde_json::from_value(serde_json::json!({
        "id": GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256,[seed;32])),
        "schema":"ak.schema.capability.v1", "realm_id":realm(),
        "issuer_actor_id":actor("owner"), "subject":subject,
        "actions":[ACTION,CapabilityActionId::CALL_JOIN],
        "resources":[WireResourceSelector::realm(realm())], "constraints":constraints,
        "issuer_authority_refs":[root_source()], "authority_depth":1,
        "authority_root_ref":root, "issued_at":"2026-11-01T00:00:00.000Z",
        "status":"active"
    }))
    .unwrap()
}

fn global_window() -> GrantConstraint {
    temporal(GrantConstraintEffect::Allow, None, None, Some(120))
}

fn evaluate<'g>(
    subject: &ActorId,
    candidates: impl IntoIterator<Item = &'g CapabilityGrant>,
    time: Timestamp,
) -> GrantEvaluation<'g> {
    evaluate_grants(
        &AuthorizationOperation {
            actor: subject,
            actions: &[ACTION],
            target: &WireResourceSelector::realm(realm()),
            at: time,
            facts: &OperationFacts::default(),
        },
        candidates,
    )
}

#[test]
fn a_terminal_allow_window_cannot_erase_its_current_refusals() {
    let subject = actor("holder");
    let target = WireResourceSelector::realm(realm());
    for (effect, expected) in [
        (GrantConstraintEffect::Deny, 0),
        (GrantConstraintEffect::Quarantine, 1),
        (GrantConstraintEffect::RequireReview, 2),
    ] {
        for (from, until) in [(Some(60), None), (None, Some(20))] {
            let refusal = grant(
                242,
                subject.clone(),
                vec![
                    global_window(),
                    temporal(effect, Some(ACTION), Some(0), None),
                    temporal(GrantConstraintEffect::Allow, Some(ACTION), from, until),
                ],
            );
            let positive = grant(243, subject.clone(), vec![global_window()]);
            let rows = BTreeMap::from([
                (refusal.id.clone(), refusal.clone()),
                (positive.id.clone(), positive.clone()),
            ]);
            assert!(matches!(
                current_sources(&refusal, ACTION, &target, &rows, at(30), root_current),
                Err(AuthorityError::Closed)
            ));
            assert!(
                current_candidate_sources(&refusal, ACTION, &target, &rows, at(30), root_current)
                    .is_ok()
            );
            let candidates =
                current_subject_grants(&subject, ACTION, &target, &rows, at(30), root_current)
                    .unwrap();
            assert_eq!(candidates.len(), 2);
            match (expected, evaluate(&subject, candidates, at(30))) {
                (0, GrantEvaluation::Denied)
                | (1, GrantEvaluation::Quarantined)
                | (2, GrantEvaluation::RequiresReview) => {}
                (_, other) => panic!("a terminal allow cannot erase {effect:?}: {other:?}"),
            }
            assert!(
                current_sources(&positive, ACTION, &target, &rows, at(30), root_current).is_ok()
            );
        }
    }
}

#[test]
fn retained_candidates_are_not_positive_paths_and_real_global_expiry_still_closes_them() {
    let subject = actor("holder");
    let target = WireResourceSelector::realm(realm());
    let mut future = grant(
        242,
        subject.clone(),
        vec![
            global_window(),
            temporal(GrantConstraintEffect::Allow, Some(ACTION), Some(60), None),
        ],
    );
    let positive = grant(243, subject.clone(), vec![global_window()]);
    let rows = BTreeMap::from([
        (future.id.clone(), future.clone()),
        (positive.id.clone(), positive.clone()),
    ]);
    let candidates =
        current_subject_grants(&subject, ACTION, &target, &rows, at(30), root_current).unwrap();
    let GrantEvaluation::Allowed(paths) = evaluate(&subject, candidates, at(30)) else {
        panic!("another independently satisfied source remains usable")
    };
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].grant.id, positive.id);
    assert!(matches!(
        evaluate(&subject, [&future], at(30)),
        GrantEvaluation::Unsatisfied
    ));
    future.constraints.make_present()[0].not_before = Some(at(60));
    assert!(matches!(
        current_candidate_sources(&future, ACTION, &target, &rows, at(30), root_current),
        Err(AuthorityError::Closed)
    ));
    future.constraints.make_present()[0].not_before = None;
    assert!(matches!(
        current_candidate_sources(&future, ACTION, &target, &rows, at(120), root_current),
        Err(AuthorityError::Closed)
    ));
}

fn delegated_pair() -> (CapabilityGrant, CapabilityGrant) {
    let issuer = actor("delegate");
    let mut parent = grant(
        244,
        issuer.clone(),
        vec![
            global_window(),
            temporal(GrantConstraintEffect::Allow, Some(ACTION), None, Some(20)),
            temporal(GrantConstraintEffect::Deny, Some(ACTION), Some(0), None),
            GrantConstraint::authority_control(1, true),
        ],
    );
    parent.actions = vec![ACTION.into()];
    let mut child = grant(
        245,
        actor("holder"),
        vec![
            global_window(),
            temporal(GrantConstraintEffect::Allow, Some(ACTION), None, Some(20)),
            parent.constraints[2].clone(),
            GrantConstraint::authority_control(0, false),
        ],
    );
    child.issuer_id = issuer;
    child.authority_depth = 2;
    child.issuer_authority_refs = vec![IssuerAuthorityRef::Grant {
        grant_id: parent.id.clone(),
    }];
    (parent, child)
}

#[test]
fn every_contributing_ancestor_keeps_its_actual_action_window() {
    let (mut parent, child) = delegated_pair();
    let target = WireResourceSelector::realm(realm());
    for (from, until) in [(None, Some(20)), (Some(60), None)] {
        parent.constraints.make_present()[1].not_before = from.map(at);
        parent.constraints.make_present()[1].expires_at = until.map(at);
        let rows = BTreeMap::from([
            (parent.id.clone(), parent.clone()),
            (child.id.clone(), child.clone()),
        ]);
        assert!(matches!(
            current_candidate_sources(&child, ACTION, &target, &rows, at(30), root_current),
            Err(AuthorityError::Closed)
        ));
        assert!(matches!(
            current_sources(&child, ACTION, &target, &rows, at(30), root_current),
            Err(AuthorityError::Closed)
        ));
        // Parent's own refusal is still current for its own subject, but it
        // no longer supplies action authority to a delegated child's refusal.
        assert!(
            current_candidate_sources(&parent, ACTION, &target, &rows, at(30), root_current)
                .is_ok()
        );
        let CapabilitySubject::Actor(issuer) = &parent.subject else {
            unreachable!()
        };
        let own =
            current_subject_grants(issuer, ACTION, &target, &rows, at(30), root_current).unwrap();
        assert!(matches!(
            evaluate(issuer, own, at(30)),
            GrantEvaluation::Denied
        ));
        let CapabilitySubject::Actor(holder) = &child.subject else {
            unreachable!()
        };
        assert!(
            current_subject_grants(holder, ACTION, &target, &rows, at(30), root_current)
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn ghost_creation_keeps_the_explicit_admin_source_current() {
    let admin = CapabilityActionId::REALM_ADMIN;
    let create = CapabilityActionId::REALM_GHOST_CREATE;
    let target = WireResourceSelector::realm(realm());
    let (mut parent, mut child) = delegated_pair();
    parent.actions = vec![admin.into()];
    parent.constraints = vec![
        temporal(GrantConstraintEffect::Allow, Some(admin), None, Some(20)),
        GrantConstraint::authority_control(1, true),
    ]
    .into();
    child.actions = vec![create.into()];
    child.constraints = vec![GrantConstraint::authority_control(0, false)].into();
    let mut rows = BTreeMap::from([(parent.id.clone(), parent.clone())]);
    assert_eq!(
        current_sources(&child, create, &target, &rows, at(10), root_current).unwrap()[0].id,
        parent.id
    );
    assert!(matches!(
        current_candidate_sources(&child, create, &target, &rows, at(30), root_current),
        Err(AuthorityError::Closed)
    ));
    rows.get_mut(&parent.id).unwrap().status = CapabilityGrantStatus::Revoked;
    assert!(matches!(
        current_sources(&child, create, &target, &rows, at(10), root_current),
        Err(AuthorityError::Closed)
    ));
    parent.actions = vec![CapabilityActionId::REALM_OWNER.into()];
    rows.insert(parent.id.clone(), parent);
    assert!(matches!(
        current_sources(&child, create, &target, &rows, at(10), root_current),
        Err(AuthorityError::Coverage)
    ));
    child.issuer_authority_refs = vec![root_source()];
    child.authority_depth = 1;
    assert!(matches!(
        current_sources(&child, create, &target, &rows, at(10), root_current),
        Err(AuthorityError::Coverage)
    ));
}

#[test]
fn candidate_lineage_never_downgrades_unknown_or_invalid_sources_to_absence() {
    let (mut parent, child) = delegated_pair();
    parent.constraints.make_present()[1].expires_at = Some(at(90));
    let target = WireResourceSelector::realm(realm());
    let mut rows = BTreeMap::from([
        (parent.id.clone(), parent.clone()),
        (child.id.clone(), child.clone()),
    ]);
    assert!(
        current_candidate_sources(&child, ACTION, &target, &rows, at(30), root_current).is_ok()
    );
    assert!(matches!(
        current_candidate_sources(&child, ACTION, &target, &rows, at(30), |_| false),
        Err(AuthorityError::Closed)
    ));
    rows.get_mut(&parent.id).unwrap().status = CapabilityGrantStatus::Revoked;
    assert!(matches!(
        current_candidate_sources(&child, ACTION, &target, &rows, at(30), root_current),
        Err(AuthorityError::Closed)
    ));
    rows.insert(parent.id.clone(), parent.clone());
    rows.get_mut(&parent.id).unwrap().constraints.make_present()[0].expires_at = Some(at(20));
    assert!(matches!(
        current_candidate_sources(&child, ACTION, &target, &rows, at(30), root_current),
        Err(AuthorityError::Closed)
    ));
    rows.insert(parent.id.clone(), parent.clone());
    rows.get_mut(&parent.id).unwrap().authority_depth = 2;
    assert!(matches!(
        current_candidate_sources(&child, ACTION, &target, &rows, at(30), root_current),
        Err(AuthorityError::Depth)
    ));
    rows.remove(&parent.id);
    let positive = grant(243, actor("holder"), vec![global_window()]);
    rows.insert(positive.id.clone(), positive);
    let CapabilitySubject::Actor(holder) = &child.subject else {
        unreachable!()
    };
    assert_eq!(
        current_subject_grants(holder, ACTION, &target, &rows, at(30), root_current).unwrap_err(),
        AuthorityError::UnprovedPath
    );
}

#[test]
fn current_action_windows_preserve_registered_local_temporal_boundaries() {
    let skew = SignedDuration::from_millis(
        arkret_identifiers::protocol_time_tolerance_scenario_descriptor(
            arkret_identifiers::ProtocolTimeToleranceScenario::TemporalConstraint,
        )
        .tolerance_ms(),
    );
    let subject = actor("holder");
    let target = WireResourceSelector::realm(realm());
    for (from, until, time, expected) in [
        (Some(60), None, at(60) - skew, true),
        (
            Some(60),
            None,
            at(60) - skew - SignedDuration::from_millis(1),
            false,
        ),
        (
            None,
            Some(60),
            at(60) - SignedDuration::from_millis(1),
            true,
        ),
        (None, Some(60), at(60), false),
    ] {
        let source = grant(
            246,
            subject.clone(),
            vec![
                global_window(),
                temporal(GrantConstraintEffect::Allow, Some(ACTION), from, until),
            ],
        );
        let rows = BTreeMap::from([(source.id.clone(), source.clone())]);
        assert_eq!(
            matches!(
                evaluate(&subject, [&source], time),
                GrantEvaluation::Allowed(_)
            ),
            expected,
        );
        assert_eq!(
            current_action_window_is_open(&source, ACTION, time),
            expected
        );
        assert_eq!(
            current_sources(&source, ACTION, &target, &rows, time, root_current).is_ok(),
            expected,
        );
        // A terminal local allow never changes the separate refusal set.
        assert!(
            current_candidate_sources(&source, ACTION, &target, &rows, time, root_current).is_ok()
        );
    }
}

#[test]
fn current_local_tolerance_does_not_change_global_lifecycle_or_admission_geometry() {
    let mut global = global_window();
    global.not_before = Some(at(20));
    let source = grant(
        247,
        actor("holder"),
        vec![
            global,
            temporal(
                GrantConstraintEffect::Allow,
                Some(ACTION),
                Some(60),
                Some(90),
            ),
        ],
    );
    assert!(!current_action_window_is_open(
        &source,
        ACTION,
        at(20) - SignedDuration::from_millis(1),
    ));
    assert!(!current_action_window_is_open(&source, ACTION, at(120)));
    assert!(current_action_window_is_open(
        &source,
        ACTION,
        at(60) - SignedDuration::from_millis(1),
    ));
    // Admission continues to use its original exact interval and geometry.
    assert!(!active(
        &source,
        at(60) - SignedDuration::from_millis(1),
        ACTION
    ));
    assert_eq!(window(&source, ACTION), (Some(at(60)), Some(at(90))));
    let unbounded = grant(248, actor("holder"), Vec::new());
    // Start-only tolerance cannot underflow at the earliest timestamp.
    assert!(current_action_window_is_open(
        &unbounded,
        ACTION,
        Timestamp::MIN,
    ));
    assert!(!current_action_window_is_open(
        &unbounded,
        ACTION,
        Timestamp::MAX,
    ));
}

#[test]
fn delegated_current_candidates_keep_the_same_local_temporal_tolerance() {
    let skew = SignedDuration::from_millis(
        arkret_identifiers::protocol_time_tolerance_scenario_descriptor(
            arkret_identifiers::ProtocolTimeToleranceScenario::TemporalConstraint,
        )
        .tolerance_ms(),
    );
    let (mut parent, mut child) = delegated_pair();
    parent.constraints = vec![
        global_window(),
        temporal(GrantConstraintEffect::Allow, Some(ACTION), None, Some(60)),
        GrantConstraint::authority_control(1, true),
    ]
    .into();
    child.constraints = vec![
        global_window(),
        parent.constraints[1].clone(),
        GrantConstraint::authority_control(0, false),
    ]
    .into();
    let rows = BTreeMap::from([
        (parent.id.clone(), parent),
        (child.id.clone(), child.clone()),
    ]);
    let target = WireResourceSelector::realm(realm());
    for (time, expected) in [
        (at(60) - SignedDuration::from_millis(1), true),
        (at(60), false),
        (at(60) + skew, false),
    ] {
        assert_eq!(
            current_sources(&child, ACTION, &target, &rows, time, root_current).is_ok(),
            expected,
        );
        assert_eq!(
            current_candidate_sources(&child, ACTION, &target, &rows, time, root_current).is_ok(),
            expected,
        );
    }
}

#[test]
fn unresolved_ancestor_did_path_is_no_positive_source_but_retains_refusals() {
    let (mut parent, child) = delegated_pair();
    parent.constraints.make_present()[1].expires_at = Some(at(90));
    let paths = BTreeMap::from([(
        parent.id.clone(),
        vec!["ak:did_core:web:owner.example".parse().unwrap()],
    )]);
    let target = WireResourceSelector::realm(realm());
    let rows = BTreeMap::from([
        (parent.id.clone(), parent.clone()),
        (child.id.clone(), child.clone()),
    ]);
    assert!(matches!(
        current_sources_with_issuer_paths(
            &child,
            ACTION,
            &target,
            &rows,
            at(10),
            root_current,
            &paths
        ),
        Err(AuthorityError::PathMismatch)
    ));
    assert!(
        current_candidate_sources(&child, ACTION, &target, &rows, at(10), root_current).is_ok()
    );
}

#[test]
fn complete_issuer_routes_keep_repeated_dids_and_check_each_original_edge() {
    let (mut parent, mut child) = delegated_pair();
    *parent.constraints.make_present().last_mut().unwrap() =
        GrantConstraint::authority_control(2, true);
    *child.constraints.make_present().last_mut().unwrap() =
        GrantConstraint::authority_control(1, true);
    let target = WireResourceSelector::realm(realm());
    let owner = issuer_did(&parent.issuer_id).unwrap().clone();
    let issuer = issuer_did(&child.issuer_id).unwrap().clone();
    let mut terminal = child.clone();
    terminal.id = GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [17; 32]));
    let CapabilitySubject::Actor(next) = &child.subject else {
        panic!("expected actor")
    };
    terminal.issuer_id = next.clone();
    terminal.issuer_authority_refs = vec![IssuerAuthorityRef::Grant {
        grant_id: child.id.clone(),
    }];
    terminal.authority_depth = 3;
    let paths = BTreeMap::from([
        (parent.id.clone(), vec![owner.clone(), issuer.clone()]),
        (
            child.id.clone(),
            vec![owner, issuer, issuer_did(next).unwrap().clone()],
        ),
    ]);
    let mut rows = BTreeMap::from([
        (parent.id.clone(), parent.clone()),
        (child.id.clone(), child.clone()),
    ]);
    assert!(
        current_sources_with_issuer_paths(
            &terminal,
            ACTION,
            &target,
            &rows,
            at(10),
            root_current,
            &paths
        )
        .is_ok()
    );
    let mut other = parent.clone();
    other.id = GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [16; 32]));
    other.issuer_id = actor("historical-controller");
    child.issuer_authority_refs.push(IssuerAuthorityRef::Grant {
        grant_id: other.id.clone(),
    });
    rows.insert(child.id.clone(), child.clone());
    rows.insert(other.id.clone(), other.clone());
    assert!(matches!(
        current_sources_with_issuer_paths(
            &terminal,
            ACTION,
            &target,
            &rows,
            at(10),
            root_current,
            &paths
        ),
        Err(AuthorityError::PathMismatch)
    ));
    rows.get_mut(&other.id).unwrap().actions = vec![CapabilityActionId::CALL_JOIN.into()];
    assert!(
        current_sources_with_issuer_paths(
            &terminal,
            ACTION,
            &target,
            &rows,
            at(10),
            root_current,
            &paths
        )
        .is_ok()
    );
    rows.remove(&other.id);
    assert!(matches!(
        current_sources_with_issuer_paths(
            &terminal,
            ACTION,
            &target,
            &rows,
            at(10),
            root_current,
            &paths
        ),
        Err(AuthorityError::UnprovedPath)
    ));
}

#[test]
fn registered_issuer_path_vectors_run_on_current_grant_records() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/grant-lineage-lifetime-fixture.json",
    )
    .unwrap();
    let basis = &fixture["path_basis"];
    let records = basis["records"].as_object().unwrap();
    let ids = records
        .keys()
        .enumerate()
        .map(|(index, name)| {
            (
                name.as_str(),
                GrantId::from_event_id(&EventId::from_digest(
                    DigestSuite::Sha256,
                    [index as u8 + 1; 32],
                )),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let unresolved = GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [99; 32]));
    fn depth(records: &serde_json::Map<String, serde_json::Value>, name: &str) -> u64 {
        records
            .get(name)
            .and_then(|r| r["parents"].as_array())
            .into_iter()
            .flatten()
            .map(|id| depth(records, id.as_str().unwrap()))
            .max()
            .unwrap_or(0)
            + 1
    }
    let target = WireResourceSelector::realm(realm());
    let mut count = 0;
    for case in fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["operation"] == "authority_path")
    {
        let input = &case["input"];
        let mut rows = BTreeMap::new();
        let mut paths = BTreeMap::new();
        for (name, record) in records {
            let actor = |field: &str| {
                serde_json::from_value::<ActorId>(
                    basis["actors"][record[field].as_str().unwrap()].clone(),
                )
                .unwrap()
            };
            let rule = GrantConstraint::authority_control(3, true);
            if let Some(path) = input["declarations"].get(name) {
                paths.insert(
                    ids[name.as_str()].clone(),
                    serde_json::from_value(path.clone()).unwrap(),
                );
            }
            let mut row = grant(1, actor("recipient"), vec![global_window(), rule]);
            row.id = ids[name.as_str()].clone();
            row.issuer_id = actor("issuer");
            row.authority_depth = depth(records, name);
            if !record["parents"].as_array().unwrap().is_empty() {
                row.issuer_authority_refs = record["parents"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| IssuerAuthorityRef::Grant {
                        grant_id: ids.get(p.as_str().unwrap()).unwrap_or(&unresolved).clone(),
                    })
                    .collect();
            }
            // Model the fixture's single exercised action/resource pair.
            if !record["rights"]
                .as_array()
                .unwrap()
                .contains(&input["right"])
            {
                row.actions = vec![CapabilityActionId::CALL_JOIN.into()];
            }
            rows.insert(row.id.clone(), row);
        }
        let terminal = &rows[&ids[input["child"].as_str().unwrap()]];
        let result = current_sources_with_issuer_paths(
            terminal,
            ACTION,
            &target,
            &rows,
            at(10),
            root_current,
            &paths,
        );
        let outcome = match result {
            Ok(_) => "path_satisfied",
            Err(AuthorityError::Unproved | AuthorityError::UnprovedPath) => "unknown",
            Err(AuthorityError::Coverage | AuthorityError::PathMismatch) => "unsatisfied",
            Err(error) => panic!("unexpected error for {}: {error}", case["case_id"]),
        };
        assert_eq!(
            outcome,
            case["expected"]["current"].as_str().unwrap(),
            "{}",
            case["case_id"]
        );
        count += 1;
    }
    assert_eq!(count, 17);
}
