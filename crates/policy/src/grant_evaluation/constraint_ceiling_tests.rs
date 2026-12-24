use super::*;

const REALM: &str = "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru";
const OTHER_REALM: &str = "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5";
const STRAND: &str = "ak:strand:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv";

fn actor() -> ActorId {
    ActorId::account(arkret_wire::AccountId::new(
        "ak:did_core:web:agent.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    ))
}

fn at() -> Timestamp {
    "2026-10-12T12:00:00.000Z".parse().unwrap()
}

fn target(realm: &str) -> WireResourceSelector {
    WireResourceSelector::strand(realm.parse().unwrap(), STRAND.parse().unwrap())
}

fn operation<'a>(
    actor: &'a ActorId,
    target: &'a WireResourceSelector,
    facts: &'a OperationFacts,
) -> AuthorizationOperation<'a> {
    AuthorizationOperation {
        actor,
        actions: &[CapabilityActionId::MESSAGE_CREATE],
        target,
        at: at(),
        facts,
    }
}

fn accepts(verdict: &GrantEvaluation<'_>) -> bool {
    matches!(verdict, GrantEvaluation::Allowed(candidates) if candidates.is_empty())
}

#[test]
fn explicit_resource_ceiling_rejects_other_realm_and_empty_set() {
    let actor = actor();
    let target = target(REALM);
    let facts = OperationFacts::default();
    let op = operation(&actor, &target, &facts);
    let correct = WireResourceSelector::realm(REALM.parse().unwrap());
    let wrong = WireResourceSelector::realm(OTHER_REALM.parse().unwrap());
    assert!(accepts(&evaluate_resource_constraint_ceiling(
        &op,
        &[correct],
        &[]
    )));
    assert!(!accepts(&evaluate_resource_constraint_ceiling(
        &op,
        &[wrong],
        &[]
    )));
    assert!(!accepts(&evaluate_resource_constraint_ceiling(
        &op,
        &[],
        &[]
    )));
}

#[test]
fn all_allow_constraints_intersect_actual_track_and_target() {
    let actor = actor();
    let target = target(REALM);
    let mut facts = OperationFacts {
        track: Some("discussion".into()),
        ..Default::default()
    };
    let mut track = GrantConstraint::new(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Allow,
    );
    track.allowed_tracks = vec!["discussion".into()];
    let mut strand = GrantConstraint::new(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Allow,
    );
    strand.allowed_strand_ids = vec![STRAND.into()];
    assert!(accepts(&evaluate_constraint_ceiling(
        &operation(&actor, &target, &facts),
        &[track.clone(), strand.clone()]
    )));
    facts.track = Some("synthesis".into());
    assert!(!accepts(&evaluate_constraint_ceiling(
        &operation(&actor, &target, &facts),
        &[track, strand]
    )));
}

#[test]
fn temporal_ceiling_uses_actual_evaluation_time() {
    let actor = actor();
    let target = target(REALM);
    let facts = OperationFacts::default();
    let op = operation(&actor, &target, &facts);
    let mut temporal =
        GrantConstraint::new(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    temporal.expires_at = Some(at() + SignedDuration::from_hours(1));
    assert!(accepts(&evaluate_constraint_ceiling(
        &op,
        &[temporal.clone()]
    )));
    let mut own_window =
        GrantConstraint::new(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    own_window.constraint_subkind = Some(GrantConstraintSubkind::EditWindow);
    own_window.applies_to_actions = vec![CapabilityActionId::MESSAGE_REVISE_OWN.into()];
    own_window.message_edit_window_ms = Some(60_000);
    assert!(accepts(&evaluate_constraint_ceiling(
        &op,
        &[own_window.clone()]
    )));
    let all_actions = AuthorizationOperation {
        actions: &[
            CapabilityActionId::MESSAGE_CREATE,
            CapabilityActionId::MESSAGE_REVISE_OWN,
        ],
        ..op
    };
    assert!(
        matches!(
            evaluate_constraint_ceiling(&all_actions, &[own_window]),
            GrantEvaluation::Unsatisfied
        ),
        "an unrelated neutral action cannot replace a required unknown own-window fact"
    );
    temporal.expires_at = Some(at() - SignedDuration::from_hours(1));
    assert!(matches!(
        evaluate_constraint_ceiling(&op, &[temporal]),
        GrantEvaluation::Unsatisfied
    ));
}

#[test]
fn global_refusals_keep_deny_quarantine_review_priority() {
    let actor = actor();
    let target = target(REALM);
    let facts = OperationFacts {
        track: Some("discussion".into()),
        ..Default::default()
    };
    let op = operation(&actor, &target, &facts);
    let mut deny = GrantConstraint::new(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Deny,
    );
    deny.denied_tracks = vec!["discussion".into()];
    let quarantine = GrantConstraint::new(
        GrantConstraintKind::Temporal,
        GrantConstraintEffect::Quarantine,
    );
    let review = GrantConstraint::new(
        GrantConstraintKind::Temporal,
        GrantConstraintEffect::RequireReview,
    );
    assert!(matches!(
        evaluate_constraint_ceiling(&op, &[review.clone(), quarantine.clone(), deny]),
        GrantEvaluation::Denied
    ));
    assert!(matches!(
        evaluate_constraint_ceiling(&op, &[review.clone(), quarantine]),
        GrantEvaluation::Quarantined
    ));
    assert!(matches!(
        evaluate_constraint_ceiling(&op, &[review]),
        GrantEvaluation::RequiresReview
    ));
}

#[test]
fn unknown_identity_or_track_facts_cannot_discharge_constraints() {
    let actor = actor();
    let target = target(REALM);
    let facts = OperationFacts::default();
    let op = operation(&actor, &target, &facts);
    let mut track = GrantConstraint::new(
        GrantConstraintKind::ScopeLimitation,
        GrantConstraintEffect::Allow,
    );
    track.allowed_tracks = vec!["discussion".into()];
    assert!(matches!(
        evaluate_constraint_ceiling(&op, &[track]),
        GrantEvaluation::Unsatisfied
    ));
    let mut identity = GrantConstraint::new(
        GrantConstraintKind::AuthorityControl,
        GrantConstraintEffect::Allow,
    );
    identity.constraint_subkind = Some(GrantConstraintSubkind::AppletAuthority);
    assert!(matches!(
        evaluate_constraint_ceiling(&op, &[identity]),
        GrantEvaluation::Unsatisfied
    ));
}

#[test]
fn external_quota_never_gets_a_synthetic_grant_reservation() {
    let actor = actor();
    let target = target(REALM);
    let facts = OperationFacts::default();
    let op = operation(&actor, &target, &facts);
    let mut quota = GrantConstraint::new(GrantConstraintKind::Quota, GrantConstraintEffect::Allow);
    quota.constraint_subkind = Some(GrantConstraintSubkind::Rate);
    quota.constraint_scope = Some(GrantConstraintScope::PerActor);
    quota.max_operation_count = Some(3);
    quota.period_ms = Some(3_600_000);
    assert!(matches!(
        evaluate_constraint_ceiling(&op, &[quota]),
        GrantEvaluation::Unsatisfied
    ));
    let missing = AuthorizationOperation { actions: &[], ..op };
    assert!(matches!(
        evaluate_constraint_ceiling(&missing, &[]),
        GrantEvaluation::Unsatisfied
    ));
}

#[cfg(feature = "extension-agent")]
#[test]
fn agent_event_projection_ceiling_uses_exact_accepted_collection_facts() {
    use crate::agent_content_ceiling::require_key_scope_content_ceiling;
    let actor = actor();
    let mut event = WireResourceSelector::realm(REALM.parse().unwrap());
    event.kind = ResourceSelectorKind::Event;
    event.event_id = Some(
        arkret_wire::EventId::new("ak:event:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv").unwrap(),
    );
    let mut facts = OperationFacts {
        strand_id: Some(STRAND.into()),
        track: Some("discussion".into()),
        ..Default::default()
    };
    let scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope =
        serde_json::from_value(serde_json::json!({
            "actions":["ak.event.read","ak.message.create"],
            "resources":[{"kind":"strand","realm_id":REALM,"resource_ref":STRAND}]
        }))
        .unwrap();
    fn read<'a>(
        actor: &'a ActorId,
        event: &'a WireResourceSelector,
        facts: &'a OperationFacts,
    ) -> AuthorizationOperation<'a> {
        AuthorizationOperation {
            actor,
            actions: &[CapabilityActionId::EVENT_READ],
            target: event,
            at: at(),
            facts,
        }
    }
    assert!(require_key_scope_content_ceiling(&scope, &read(&actor, &event, &facts)).is_ok());
    assert!(
        !resource_selector_covers(&target(REALM), &event),
        "generic grant selector matching must remain exact"
    );
    facts.strand_id = None;
    assert!(require_key_scope_content_ceiling(&scope, &read(&actor, &event, &facts)).is_err());
    facts.strand_id = Some("ak:strand:Aa-h0nYxlvhQk1U9H0yQTY4hZEVTz0be75pj6U70n7qy".into());
    assert!(require_key_scope_content_ceiling(&scope, &read(&actor, &event, &facts)).is_err());
    facts.strand_id = Some(STRAND.into());
    let mut wrong = scope.clone();
    wrong.resources[0].realm_id = Some(OTHER_REALM.parse().unwrap());
    assert!(require_key_scope_content_ceiling(&wrong, &read(&actor, &event, &facts)).is_err());
    let write = AuthorizationOperation {
        actions: &[CapabilityActionId::MESSAGE_CREATE],
        ..read(&actor, &event, &facts)
    };
    assert!(require_key_scope_content_ceiling(&scope, &write).is_err());
    let mut bounded = scope;
    bounded.constraints = serde_json::from_value(serde_json::json!([{"constraint_kind":"scope_limitation","effect":"allow","allowed_tracks":["discussion"]}])).unwrap();
    assert!(require_key_scope_content_ceiling(&bounded, &read(&actor, &event, &facts)).is_ok());
    facts.track = None;
    assert!(require_key_scope_content_ceiling(&bounded, &read(&actor, &event, &facts)).is_err());
    facts.track = Some("discussion".into());
    bounded.constraints = serde_json::from_value(serde_json::json!([{"constraint_kind":"scope_limitation","effect":"deny","denied_tracks":["discussion"]}])).unwrap();
    assert!(require_key_scope_content_ceiling(&bounded, &read(&actor, &event, &facts)).is_err());
}

#[test]
fn actor_resource_matches_the_complete_identity() {
    let selector = |actor: ActorId| -> WireResourceSelector {
        serde_json::from_value(serde_json::json!({"kind": "actor", "actor_id": actor})).unwrap()
    };
    let identity = actor();
    let account = identity.as_account_id().unwrap();
    let other_station = ActorId::account(arkret_wire::AccountId::new(
        account.principal_id.clone(),
        "ak:did_core:web:other.example".parse().unwrap(),
    ));
    let exact = selector(identity.clone());
    assert!(resource_selector_covers(&exact, &exact));
    assert!(!resource_selector_covers(&exact, &selector(other_station)));
    assert!(!resource_selector_covers(
        &exact,
        &selector(ActorId::service(account.principal_id.clone())),
    ));
    let bare = serde_json::json!({"kind":"actor", "actor_id": account.principal_id});
    assert!(serde_json::from_value::<WireResourceSelector>(bare).is_err());

    #[cfg(feature = "extension-agent")]
    {
        let kind_only = serde_json::json!({"kind": "actor"});
        assert!(serde_json::from_value::<WireResourceSelector>(kind_only.clone()).is_err());
        let ceiling = serde_json::from_value(serde_json::json!({
            "actions": ["ak.message.create"], "resources": [kind_only]
        }))
        .unwrap();
        let facts = OperationFacts::default();
        assert!(
            crate::agent_content_ceiling::require_key_scope_content_ceiling(
                &ceiling,
                &operation(&identity, &exact, &facts),
            )
            .is_ok()
        );
        assert!(
            crate::agent_content_ceiling::require_key_scope_content_ceiling(
                &ceiling,
                &operation(&identity, &target(REALM), &facts),
            )
            .is_err()
        );
    }
}

#[cfg(feature = "extension-agent")]
#[test]
fn exact_actor_resource_ceiling_narrows_grants_keys_and_content() {
    use arkret_models_collaboration::agent_scope::{
        agent_grant_scope_within_key, agent_session_scope_within_key,
    };
    use arkret_models_collaboration::events_payloads::agent::AgentKeyScopeResource;
    use serde_json::json;

    let identity = actor();
    let account = identity.as_account_id().unwrap();
    let other = ActorId::account(arkret_wire::AccountId::new(
        account.principal_id.clone(),
        "ak:did_core:web:other.example".parse().unwrap(),
    ));
    let actions = vec![CapabilityActionId::MESSAGE_CREATE.to_owned()];
    let ceiling = |id: &ActorId| {
        serde_json::from_value(json!({
            "actions": actions,
            "resources": [{"kind": "actor", "resource_ref": id}]
        }))
        .unwrap()
    };
    let scope = ceiling(&identity);
    let facts = OperationFacts::default();
    for (id, expected) in [(&identity, true), (&other, false)] {
        let resource = serde_json::from_value(json!({"kind": "actor", "actor_id": id})).unwrap();
        let key = ceiling(id);
        assert_eq!(agent_session_scope_within_key(&scope, &key), expected);
        assert_eq!(
            agent_grant_scope_within_key(&scope, &actions, std::slice::from_ref(&resource), &[])
                .unwrap(),
            expected
        );
        assert_eq!(
            crate::agent_content_ceiling::require_key_scope_content_ceiling(
                &scope,
                &operation(&identity, &resource, &facts),
            )
            .is_ok(),
            expected
        );
    }
    for invalid in [
        json!({"kind":"actor","resource_ref":account.principal_id}),
        json!({"kind":"actor","resource_ref":STRAND}),
        json!({"kind":"strand","resource_ref":identity}),
        json!({"kind":"actor","resource_ref":null}),
    ] {
        assert!(serde_json::from_value::<AgentKeyScopeResource>(invalid).is_err());
    }
}

#[test]
fn realm_actor_resource_does_not_widen_to_ordinary_actor_or_other_realm() {
    let realm: arkret_wire::RealmId = REALM.parse().unwrap();
    let actor = |r| {
        ActorId::realm(
            arkret_wire::RealmActorId::new(
                r,
                "ak:bot:AXrw54_r8iPVFSBGJhTZduzx5vRg62wu8bdDrUhCm9hR"
                    .parse()
                    .unwrap(),
            )
            .unwrap(),
        )
    };
    let identity = actor(realm.clone());
    let ordinary: WireResourceSelector =
        serde_json::from_value(serde_json::json!({"kind": "actor", "actor_id": identity})).unwrap();
    let exact = WireResourceSelector::realm_actor(identity).unwrap();
    let other = WireResourceSelector::realm_actor(actor(OTHER_REALM.parse().unwrap())).unwrap();
    assert!(resource_selector_covers(&exact, &exact));
    assert!(!resource_selector_covers(&ordinary, &exact));
    assert!(!resource_selector_covers(&exact, &other));
    assert!(!resource_selector_covers(
        &WireResourceSelector::realm(realm),
        &exact
    ));
}

#[test]
fn blob_upload_limit_requires_the_actual_operation_realm_and_length() {
    let actor = actor();
    let realm: arkret_wire::RealmId = REALM.parse().unwrap();
    let target = WireResourceSelector::realm(realm.clone());
    let mut limit = GrantConstraint::new(GrantConstraintKind::Quota, GrantConstraintEffect::Allow);
    limit.constraint_subkind = Some(GrantConstraintSubkind::Resource);
    limit.blob_max_bytes = Some(256);
    let allows =
        |action: &str, input: Option<(arkret_wire::RealmId, u64)>, rule: &GrantConstraint| {
            let facts = OperationFacts {
                blob_upload: input,
                ..Default::default()
            };
            let op = AuthorizationOperation {
                actor: &actor,
                actions: &[action],
                target: &target,
                at: at(),
                facts: &facts,
            };
            accepts(&evaluate_constraint_ceiling(
                &op,
                std::slice::from_ref(rule),
            ))
        };
    let upload = arkret_wire::ServiceOperationId::SELF_BLOB_COMMAND_UPLOAD_V1;
    assert!(allows(upload, Some((realm.clone(), 256)), &limit));
    assert!(!allows(upload, None, &limit));
    assert!(!allows(upload, Some((realm.clone(), 257)), &limit));
    assert!(!allows(
        upload,
        Some((OTHER_REALM.parse().unwrap(), 1)),
        &limit
    ));
    assert!(!allows(
        CapabilityActionId::MESSAGE_CREATE,
        Some((realm.clone(), 1)),
        &limit
    ));
    limit.max_total_blob_bytes = Some(4096);
    assert!(!allows(upload, Some((realm, 1)), &limit));
}
