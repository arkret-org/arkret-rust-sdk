use arkret_models_kernel::governance::grant_constraint::{
    CapabilitySubject, GrantConstraint, GrantConstraintEffect, GrantConstraintKind,
};
use arkret_wire::{AccountId, CommitStreamHead, StreamCommitId, StreamRef};

use super::*;
const REALM: &str = "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru";
const STRAND: &str = "ak:strand:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv";
fn actor(station: &str) -> ActorId {
    ActorId::account(AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        station.parse().unwrap(),
    ))
}
fn at() -> Timestamp {
    "2026-10-13T15:00:00.000Z".parse().unwrap()
}
fn times() -> SignalPolicyTimes {
    SignalPolicyTimes {
        sent_at: at(),
        now: at(),
    }
}
fn material() -> RealmSignalProductAuthority {
    let sender = actor("ak:did_core:web:station-a.example");
    let grant: CapabilityGrant = serde_json::from_value(serde_json::json!({
        "id": arkret_wire::GrantId::from_event_id(&arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7;32])),
        "schema":"ak.schema.capability.v1", "realm_id":REALM, "issuer_actor_id":sender, "subject":sender,
        "actions":[CapabilityActionId::MESSAGE_STREAM_SEND, CapabilityActionId::MESSAGE_CREATE],
        "resources":[{"kind":"strand", "realm_id":REALM, "strand_id":STRAND}],
        "issuer_authority_refs":[{"kind":"realm_root", "realm_id":REALM, "authority_event_id":arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[8;32]), "authority_generation":"0"}],
        "authority_root_ref":{"kind":"realm_root", "realm_id":REALM, "authority_event_id":arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[8;32]), "authority_generation":"0"},
        "authority_depth":1, "issued_at":"2026-10-01T00:00:00.000Z", "status":"active"
    })).unwrap();
    let head = CommitStreamHead {
        stream_ref: StreamRef::Realm {
            realm_id: REALM.parse().unwrap(),
        },
        commit_id: StreamCommitId::from_digest([9; 32]),
        stream_position: 9,
    };
    RealmSignalProductAuthority {
        current_matches_historical: None,
        current_realm_head: head,
        grants: vec![grant.clone()],
        current_grants: Some(vec![grant]),
        historical_product_policies: vec![],
        current_product_policies: Some(vec![]),
        owner_actions: vec![],
        profile_actions: vec![],
        agent: None,
        applet: None,
    }
}
fn allowed(material: &RealmSignalProductAuthority) -> bool {
    message_stream_allowed(
        material,
        &actor("ak:did_core:web:station-a.example"),
        &ScopeRef::Realm {
            realm_id: REALM.parse().unwrap(),
        },
        &STRAND.parse().unwrap(),
        times(),
    )
}
fn policy(
    rules: serde_json::Value,
    default: &str,
) -> arkret_models_kernel::governance::operation_wire::Policy {
    serde_json::from_value(serde_json::json!({
        "id":"ak:policy:0198ff00-0000-7000-8000-000000000001", "schema":"ak.schema.policy.v1", "realm_id":REALM,
        "policy_kind":"access", "rules":rules, "default_effect":default,
        "created_by":actor("ak:did_core:web:station-a.example"), "created_at":"2026-10-01T00:00:00.000Z"
    })).unwrap()
}

#[test]
fn retention_policy_uses_exact_product_read_rules_and_its_own_validity_window() {
    let actor = actor("ak:did_core:web:station-a.example");
    let target = WireResourceSelector::strand(REALM.parse().unwrap(), STRAND.parse().unwrap());
    let facts = OperationFacts::default();
    let operation = AuthorizationOperation {
        actor: &actor,
        actions: &[CapabilityActionId::STRAND_READ],
        target: &target,
        at: at(),
        facts: &facts,
    };
    let mut retention = policy(
        serde_json::json!([{"rule_key":"read","kind":"action","effect":"allow","actions":[CapabilityActionId::STRAND_READ]}]),
        "deny",
    );
    retention.policy_kind = arkret_wire::PolicyKind::Retention;
    assert!(product_policies_allow(&[retention.clone()], &operation));
    retention.rules[0].effect = arkret_wire::PolicyEffect::Deny;
    retention.default_effect = arkret_wire::PolicyEffect::Allow;
    assert!(!product_policies_allow(&[retention.clone()], &operation));
    retention.not_before = Some(at() + jiff::SignedDuration::from_secs(1));
    assert!(product_policies_allow(&[retention.clone()], &operation));
    retention.not_before = None;
    retention.expires_at = Some(at());
    assert!(product_policies_allow(&[retention.clone()], &operation));
    retention.expires_at = None;
    retention.rules[0].actions = Some(vec![CapabilityActionId::MESSAGE_CREATE.into()]);
    assert!(product_policies_allow(&[retention.clone()], &operation));
    retention.rules[0].actions = Some(vec![CapabilityActionId::STRAND_READ.into()]);
    retention.rules[0].conditions = Some(
        serde_json::from_value(serde_json::json!({"unavailable_retention_fact":true})).unwrap(),
    );
    assert!(!product_policies_allow(&[retention], &operation));
}

#[test]
fn call_invitation_requires_the_exact_actor_scope_and_original_current_grant() {
    let sender = actor("ak:did_core:web:station-a.example");
    let scope = ScopeRef::Realm {
        realm_id: REALM.parse().unwrap(),
    };
    let mut evidence = material();
    evidence.grants[0].actions = vec![CapabilityActionId::CALL_SIGNAL_SEND.into()];
    evidence.grants[0].resources = vec![WireResourceSelector::realm(
        scope.require_realm_id().unwrap().clone(),
    )];
    evidence.current_grants = Some(evidence.grants.clone());
    let gate = |evidence: &RealmSignalProductAuthority| {
        call_invitation_allowed(evidence, &sender, &scope, times())
    };
    assert!(gate(&evidence));
    assert!(!call_invitation_allowed(
        &evidence,
        &actor("ak:did_core:web:station-b.example"),
        &scope,
        times()
    ));
    let mut denied = evidence.clone();
    denied.grants.clear();
    assert!(!gate(&denied));
    let mut denied = evidence.clone();
    denied.current_grants.as_mut().unwrap().clear();
    assert!(!gate(&denied));
    let mut denied = evidence.clone();
    denied.current_grants.as_mut().unwrap()[0].id = arkret_wire::GrantId::from_event_id(
        &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [22; 32]),
    );
    assert!(!gate(&denied));
    let mut denied = evidence.clone();
    denied.current_grants.as_mut().unwrap()[0].resources = vec![WireResourceSelector::realm(
        arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [23; 32],
        )),
    )];
    assert!(!gate(&denied));
    evidence.current_product_policies.as_mut().unwrap().push(policy(
        serde_json::json!([{"rule_key":"deny_call","kind":"action","effect":"deny","actions":[CapabilityActionId::CALL_SIGNAL_SEND]}]), "allow",
    ));
    assert!(!gate(&evidence));
}

#[test]
fn typing_product_policy_priority_and_parent_restrictions_do_not_grant_authority() {
    let mut evidence = material();
    evidence.grants[0].actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
    evidence.current_grants = Some(evidence.grants.clone());
    let gate = |evidence: &RealmSignalProductAuthority| {
        typing_allowed(
            evidence,
            &actor("ak:did_core:web:station-a.example"),
            &ScopeRef::Realm {
                realm_id: REALM.parse().unwrap(),
            },
            &STRAND.parse().unwrap(),
            times(),
        )
    };
    for effect in ["deny", "quarantine", "require_review"] {
        let deny = policy(
            serde_json::json!([{"rule_key":"restrict_typing","kind":"action","effect":effect,"actions":[CapabilityActionId::TYPING_BROADCAST]}]),
            "allow",
        );
        for historical in [true, false] {
            evidence.historical_product_policies.clear();
            evidence.current_product_policies.as_mut().unwrap().clear();
            if historical {
                evidence.historical_product_policies.push(deny.clone());
            } else {
                evidence
                    .current_product_policies
                    .as_mut()
                    .unwrap()
                    .push(deny.clone());
            }
            assert!(!gate(&evidence), "{effect} historical={historical}");
        }
    }
    evidence.historical_product_policies.clear();
    evidence.current_product_policies = Some(vec![policy(
        serde_json::json!([
            {"rule_key":"lower_deny","kind":"action","effect":"deny","priority":1,"actions":[CapabilityActionId::TYPING_BROADCAST]},
            {"rule_key":"higher_allow","kind":"action","effect":"allow","priority":2,"actions":[CapabilityActionId::TYPING_BROADCAST]}
        ]),
        "deny",
    )]);
    assert!(gate(&evidence));
    evidence.current_product_policies.as_mut().unwrap()[0].rules[0].priority = Some(2);
    assert!(!gate(&evidence));
    evidence.current_product_policies.as_mut().unwrap()[0]
        .rules
        .reverse();
    assert!(!gate(&evidence));
    evidence.current_product_policies.as_mut().unwrap()[0].rules[0].priority = Some(3);
    assert!(gate(&evidence));
    let allow = evidence.current_product_policies.as_mut().unwrap()[0].clone();
    evidence.historical_product_policies = vec![policy(
        serde_json::json!([{"rule_key":"parent_deny","kind":"resource","effect":"deny","resources":[{"kind":"realm","realm_id":REALM}]}]),
        "allow",
    )];
    assert!(!gate(&evidence));
    evidence.historical_product_policies.clear();
    evidence.current_product_policies = Some(vec![allow]);
    evidence.grants.clear();
    evidence.current_grants.as_mut().unwrap().clear();
    assert!(!gate(&evidence));
}

#[test]
fn typing_product_policy_target_time_and_unknown_predicates_fail_closed() {
    let mut evidence = material();
    evidence.profile_actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
    let gate = |evidence: &RealmSignalProductAuthority| {
        typing_allowed(
            evidence,
            &actor("ak:did_core:web:station-a.example"),
            &ScopeRef::Realm {
                realm_id: REALM.parse().unwrap(),
            },
            &STRAND.parse().unwrap(),
            times(),
        )
    };
    let mut unknown = policy(
        serde_json::json!([{"rule_key":"unknown","kind":"action","effect":"deny","actions":[CapabilityActionId::TYPING_BROADCAST],"conditions":{"private_quota":true}}]),
        "allow",
    );
    evidence.current_product_policies = Some(vec![unknown.clone()]);
    assert!(!gate(&evidence));
    unknown.rules[0].actions = Some(vec![CapabilityActionId::MESSAGE_CREATE.into()]);
    evidence.current_product_policies = Some(vec![unknown]);
    assert!(gate(&evidence));
    let targeted = policy(
        serde_json::json!([{"rule_key":"other_target","kind":"resource","effect":"deny","resources":[{"kind":"strand","realm_id":REALM,"resource_ref":"ak:strand:Aa-h0nYxlvhQk1U9H0yQTY4hZEVTz0be75pj6U70n7qy"}]}]),
        "allow",
    );
    evidence.current_product_policies = Some(vec![targeted]);
    assert!(gate(&evidence));
    evidence.current_product_policies.as_mut().unwrap()[0].rules[0]
        .resources
        .as_mut()
        .unwrap()[0]
        .resource_ref = Some(STRAND.into());
    assert!(!gate(&evidence));
    evidence.current_product_policies.as_mut().unwrap()[0].expires_at = Some(at());
    assert!(gate(&evidence));
    evidence.current_product_policies.as_mut().unwrap()[0].expires_at = None;
    evidence.current_product_policies.as_mut().unwrap()[0].not_before =
        Some(at() + jiff::SignedDuration::from_secs(1));
    assert!(gate(&evidence));
}

#[test]
fn typing_broadcast_cannot_override_target_read_visibility_policy() {
    let mut evidence = material();
    evidence.profile_actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
    evidence.current_product_policies = Some(vec![policy(
        serde_json::json!([{"rule_key":"hide_target","kind":"action","effect":"deny","actions":[CapabilityActionId::STRAND_READ]}]),
        "allow",
    )]);
    let sender = actor("ak:did_core:web:station-a.example");
    let scope = ScopeRef::Realm {
        realm_id: REALM.parse().unwrap(),
    };
    let strand = STRAND.parse().unwrap();
    assert!(typing_allowed(&evidence, &sender, &scope, &strand, times()));
    assert!(!typing_visible(
        &evidence,
        &sender,
        &scope,
        &strand,
        times()
    ));
    evidence.current_product_policies.as_mut().unwrap().clear();
    assert!(typing_visible(&evidence, &sender, &scope, &strand, times()));
}

#[test]
fn typing_requires_its_own_live_source_and_profile_never_bypasses_refusal() {
    let mut evidence = material();
    let gate = |evidence: &RealmSignalProductAuthority| {
        typing_allowed(
            evidence,
            &actor("ak:did_core:web:station-a.example"),
            &ScopeRef::Realm {
                realm_id: REALM.parse().unwrap(),
            },
            &STRAND.parse().unwrap(),
            times(),
        )
    };
    assert!(!gate(&evidence));
    evidence.grants[0].actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
    evidence.current_grants = Some(evidence.grants.clone());
    assert!(gate(&evidence));
    evidence.current_grants.as_mut().unwrap().clear();
    assert!(!gate(&evidence));
    evidence.current_grants = Some(evidence.grants.clone());
    evidence.current_grants.as_mut().unwrap()[0].id = arkret_wire::GrantId::from_event_id(
        &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [12; 32]),
    );
    assert!(!gate(&evidence));
    evidence.grants.clear();
    evidence.current_grants.as_mut().unwrap().clear();
    evidence.owner_actions = vec![CapabilityActionId::MESSAGE_CREATE.into()];
    assert!(!gate(&evidence));
    evidence.profile_actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
    assert!(gate(&evidence));
    let mut negative = material().grants.remove(0);
    negative.actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
    for effect in [
        GrantConstraintEffect::Deny,
        GrantConstraintEffect::Quarantine,
        GrantConstraintEffect::RequireReview,
    ] {
        negative.constraints = vec![GrantConstraint::new(
            GrantConstraintKind::ScopeLimitation,
            effect,
        )]
        .into();
        negative.constraints.make_present()[0].allowed_session_chain_handles =
            vec!["unknown-private-session".into()];
        evidence.grants = vec![negative.clone()];
        assert!(!gate(&evidence));
        evidence.grants.clear();
        evidence.current_grants = Some(vec![negative.clone()]);
        assert!(!gate(&evidence));
        evidence.current_grants.as_mut().unwrap().clear();
    }
}

#[test]
fn typing_agent_controller_management_and_key_are_independent_ceilings() {
    use arkret_models_collaboration::SignalAgentProductAuthority;
    let mut evidence = material();
    evidence.grants[0].actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
    evidence.current_grants = Some(evidence.grants.clone());
    let controller = AccountId::new(
        "ak:did_core:web:controller.example".parse().unwrap(),
        "ak:did_core:web:station-a.example".parse().unwrap(),
    );
    let mut grant = evidence.grants[0].clone();
    grant.subject = CapabilitySubject::Actor(ActorId::account(controller.clone()));
    evidence.agent = Some(SignalAgentProductAuthority { controller_account_id:controller, controller_grants:vec![grant.clone()], current_controller_grants:Some(vec![grant]), historical_controller_owner_actions:vec![], current_controller_owner_actions:Some(vec![]), historical_management_policies:vec![], current_management_policies:Some(vec![]), key_scope:serde_json::from_value(serde_json::json!({"actions":[CapabilityActionId::TYPING_BROADCAST],"resources":[{"kind":"realm","realm_id":REALM}]})).unwrap() });
    let gate = |evidence: &RealmSignalProductAuthority| {
        typing_allowed(
            evidence,
            &actor("ak:did_core:web:station-a.example"),
            &ScopeRef::Realm {
                realm_id: REALM.parse().unwrap(),
            },
            &STRAND.parse().unwrap(),
            times(),
        )
    };
    assert!(gate(&evidence));
    evidence
        .agent
        .as_mut()
        .unwrap()
        .current_controller_grants
        .as_mut()
        .unwrap()[0]
        .id = arkret_wire::GrantId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [13; 32],
    ));
    assert!(
        gate(&evidence),
        "an equivalent live controller source need not preserve its old parent ID"
    );
    let valid = evidence.clone();
    evidence
        .agent
        .as_mut()
        .unwrap()
        .current_controller_grants
        .as_mut()
        .unwrap()
        .clear();
    assert!(!gate(&evidence));
    evidence = valid.clone();
    evidence.agent.as_mut().unwrap().key_scope.actions =
        vec![CapabilityActionId::MESSAGE_CREATE.into()];
    assert!(!gate(&evidence));
    let deny: arkret_models_kernel::governance::operation_wire::Policy = serde_json::from_value(serde_json::json!({
        "id":"ak:policy:0198ff00-0000-7000-8000-000000000001", "schema":"ak.schema.policy.v1", "realm_id":REALM,
        "policy_kind":"agent", "rules":[{"rule_key":"deny_execute","kind":"agent","effect":"deny","priority":0,"agent_target":{"kind":"all"},"agent_operations":["execute"]}], "default_effect":"allow", "created_by":actor("ak:did_core:web:station-a.example"), "created_at":"2026-10-01T00:00:00.000Z"
    })).unwrap();
    evidence = valid;
    evidence
        .agent
        .as_mut()
        .unwrap()
        .historical_management_policies = vec![deny];
    assert!(!gate(&evidence));
    let agent = evidence.agent.as_mut().unwrap();
    agent.current_management_policies =
        Some(std::mem::take(&mut agent.historical_management_policies));
    assert!(!gate(&evidence));
}

#[test]
fn both_actions_exact_actor_and_target_are_required() {
    let mut evidence = material();
    assert!(allowed(&evidence));
    evidence.grants[0].actions.pop();
    assert!(!allowed(&evidence));
    let evidence = material();
    assert!(!message_stream_allowed(
        &evidence,
        &actor("ak:did_core:web:station-b.example"),
        &ScopeRef::Realm {
            realm_id: REALM.parse().unwrap()
        },
        &STRAND.parse().unwrap(),
        times()
    ));
    assert!(!message_stream_allowed(
        &evidence,
        &actor("ak:did_core:web:station-a.example"),
        &ScopeRef::Realm {
            realm_id: REALM.parse().unwrap()
        },
        &"ak:strand:Aa-h0nYxlvhQk1U9H0yQTY4hZEVTz0be75pj6U70n7qy"
            .parse()
            .unwrap(),
        times()
    ));
}
#[test]
fn revoked_source_cannot_be_replaced_by_a_new_grant() {
    let mut evidence = material();
    evidence.current_grants.as_mut().unwrap().clear();
    assert!(!allowed(&evidence));
    evidence.current_grants = material().current_grants;
    evidence.current_grants.as_mut().unwrap()[0].id = arkret_wire::GrantId::from_event_id(
        &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [11; 32]),
    );
    assert!(!allowed(&evidence));
}
#[test]
fn historical_and_current_refusals_precede_owner() {
    for historical in [true, false] {
        for effect in [
            GrantConstraintEffect::Deny,
            GrantConstraintEffect::Quarantine,
            GrantConstraintEffect::RequireReview,
        ] {
            let mut evidence = material();
            evidence.owner_actions = vec![
                CapabilityActionId::MESSAGE_CREATE.into(),
                CapabilityActionId::MESSAGE_STREAM_SEND.into(),
            ];
            let grant = if historical {
                &mut evidence.grants[0]
            } else {
                &mut evidence.current_grants.as_mut().unwrap()[0]
            };
            let mut unknown = GrantConstraint::new(GrantConstraintKind::ScopeLimitation, effect);
            unknown.allowed_session_chain_handles = vec!["private-unavailable-session".into()];
            grant.constraints.make_present().push(unknown);
            assert!(!allowed(&evidence));
        }
    }
}
#[test]
fn direct_profile_and_agent_key_controller_bounds_remain_independent() {
    use arkret_models_collaboration::SignalAgentProductAuthority;
    let mut evidence = material();
    let controller = AccountId::new(
        "ak:did_core:web:controller.example".parse().unwrap(),
        "ak:did_core:web:station-a.example".parse().unwrap(),
    );
    let mut controller_grant = evidence.grants[0].clone();
    controller_grant.subject = CapabilitySubject::Actor(ActorId::account(controller.clone()));
    evidence.agent = Some(SignalAgentProductAuthority { controller_account_id:controller, controller_grants:vec![controller_grant.clone()], current_controller_grants:Some(vec![controller_grant]), historical_controller_owner_actions:vec![], current_controller_owner_actions:Some(vec![]), historical_management_policies:vec![], current_management_policies:Some(vec![]), key_scope:serde_json::from_value(serde_json::json!({"actions":[CapabilityActionId::MESSAGE_STREAM_SEND, CapabilityActionId::MESSAGE_CREATE],"resources":[{"kind":"realm","realm_id":REALM}]})).unwrap() });
    assert!(allowed(&evidence));
    let valid = evidence.clone();
    evidence
        .agent
        .as_mut()
        .unwrap()
        .historical_controller_owner_actions = vec![CapabilityActionId::MESSAGE_CREATE.into()];
    evidence.agent.as_mut().unwrap().controller_grants[0].actions =
        vec![CapabilityActionId::MESSAGE_STREAM_SEND.into()];
    assert!(
        allowed(&evidence),
        "historical owner and a current grant are independent legal controller paths"
    );
    evidence
        .agent
        .as_mut()
        .unwrap()
        .historical_controller_owner_actions
        .clear();
    assert!(!allowed(&evidence));
    evidence = valid;
    let deny: arkret_models_kernel::governance::operation_wire::Policy = serde_json::from_value(serde_json::json!({
        "id":"ak:policy:0198ff00-0000-7000-8000-000000000001", "schema":"ak.schema.policy.v1", "realm_id":REALM,
        "policy_kind":"agent", "rules":[{"rule_key":"deny_execute","kind":"agent","effect":"deny","priority":0,"agent_target":{"kind":"all"},"agent_operations":["execute"]}], "default_effect":"allow", "created_by":actor("ak:did_core:web:station-a.example"), "created_at":"2026-10-01T00:00:00.000Z"
    })).unwrap();
    for historical in [true, false] {
        let policies = if historical {
            &mut evidence
                .agent
                .as_mut()
                .unwrap()
                .historical_management_policies
        } else {
            evidence
                .agent
                .as_mut()
                .unwrap()
                .current_management_policies
                .as_mut()
                .unwrap()
        };
        policies.push(deny.clone());
        assert!(!allowed(&evidence));
        evidence
            .agent
            .as_mut()
            .unwrap()
            .historical_management_policies
            .clear();
        evidence
            .agent
            .as_mut()
            .unwrap()
            .current_management_policies
            .as_mut()
            .unwrap()
            .clear();
    }
    evidence
        .agent
        .as_mut()
        .unwrap()
        .current_controller_grants
        .as_mut()
        .unwrap()
        .clear();
    assert!(!allowed(&evidence));
    evidence.profile_actions = vec![CapabilityActionId::MESSAGE_CREATE.into()];
    assert!(!allowed(&evidence));
    evidence.agent.as_mut().unwrap().current_controller_grants =
        Some(evidence.agent.as_ref().unwrap().controller_grants.clone());
    assert!(allowed(&evidence));
    evidence.agent.as_mut().unwrap().key_scope.actions.pop();
    assert!(!allowed(&evidence));
    evidence.agent = None;
    evidence.profile_actions.clear();
    evidence.grants.clear();
    evidence.current_grants.as_mut().unwrap().clear();
    evidence.owner_actions = vec![CapabilityActionId::MESSAGE_CREATE.into()];
    assert!(!allowed(&evidence));
}
