use super::*;

#[test]
fn applet_protocol_tokens_are_checked_before_ghost_authorization() {
    use crate::events_payloads::realm::GhostExternalRef;

    for protocol in [
        "a",
        "s_2.x-y",
        &"a".repeat(64),
        "",
        "Slack",
        "a\n",
        "a/b",
        &"a".repeat(65),
    ] {
        let valid = matches!(protocol, "a" | "s_2.x-y") || protocol == "a".repeat(64);
        let namespace = serde_json::json!({"protocol":protocol,"external_instance_id":"tenant"});
        let mut identity = namespace.clone();
        identity["external_user_id"] = serde_json::json!("user");
        let mut channel = namespace.clone();
        channel["external_location_id"] = serde_json::json!("room");
        channel["strand_id"] =
            serde_json::json!("ak:strand:AUOjN8M8xm-W1G1Ve9UR6sHKJh7JPG7bM8ZDnzcGJ2Vh");
        assert_eq!(
            serde_json::from_value::<GhostExternalNamespace>(namespace).is_ok(),
            valid
        );
        assert_eq!(
            serde_json::from_value::<GhostExternalRef>(identity).is_ok(),
            valid
        );
        assert_eq!(
            serde_json::from_value::<GhostChannelBinding>(channel).is_ok(),
            valid
        );
    }
}

#[test]
fn represented_ghost_cannot_receive_a_managed_role_constraint() {
    let control = |roles: Value| {
        serde_json::json!({
            "constraint_kind": "authority_control", "effect": "allow",
            "authority_regrant_allowed": true, "max_authority_depth": 1,
            "allowed_managed_actor_roles": roles,
        })
    };
    assert!(serde_json::from_value::<GrantConstraint>(control(serde_json::json!(["bot"]))).is_ok());
    assert!(
        serde_json::from_value::<GrantConstraint>(control(serde_json::json!(["ghost"]))).is_err()
    );
    assert!(
        serde_json::from_value::<GrantConstraint>(control(serde_json::json!(["bot", "ghost"])))
            .is_err()
    );
}

#[test]
fn removed_idle_field_is_invalid_even_when_null_or_combined_with_a_hard_limit() {
    for value in [Value::Null, serde_json::json!("PT30M")] {
        assert!(
            serde_json::from_value::<GrantConstraint>(serde_json::json!({
                "constraint_kind":"temporal", "effect":"allow",
                "max_session_duration_ms":3_600_000, "inactivity_timeout":value
            }))
            .is_err()
        );
    }
}

#[test]
fn renamed_quota_and_permission_members_are_non_null_without_private_defaults() {
    let rate = serde_json::json!({
        "constraint_kind":"quota", "constraint_subkind":"rate", "effect":"allow",
        "max_operation_count":1, "period_ms":3_600_000, "constraint_scope":"per_actor",
        "burst_operation_count":0
    });
    let constraint: GrantConstraint = serde_json::from_value(rate.clone()).unwrap();
    assert_eq!(constraint.burst_operation_count, Some(0));
    let permission = serde_json::json!({
        "constraint_kind":"scope_limitation", "effect":"allow",
        "active_strand_count_override_allowed":false
    });
    let constraint: GrantConstraint = serde_json::from_value(permission.clone()).unwrap();
    assert_eq!(constraint.active_strand_count_override_allowed, Some(false));
    for (field, mut value) in [
        ("burst_operation_count", rate),
        ("active_strand_count_override_allowed", permission),
    ] {
        value[field] = Value::Null;
        assert!(
            serde_json::from_value::<GrantConstraint>(value).is_err(),
            "{field}"
        );
    }
}

#[test]
fn approval_carrier_must_exist_for_each_affected_action() {
    use arkret_wire::CapabilityActionId;
    let mut constraint = GrantConstraint::new(
        GrantConstraintKind::ClaimBased,
        GrantConstraintEffect::Allow,
    );
    constraint.constraint_subkind = Some(GrantConstraintSubkind::Approval);
    constraint.approval_required = Some(true);
    let actions = [
        CapabilityActionId::SpaceCreate.as_str().to_owned(),
        CapabilityActionId::RealmNotificationAudit
            .as_str()
            .to_owned(),
    ];
    assert!(constraint.validate_approval_actions(&actions).is_err());
    constraint.applies_to_actions.push(actions[0].clone());
    constraint.validate_approval_actions(&actions).unwrap();
}

#[test]
fn executable_approval_threshold_uses_the_eligible_roster() {
    assert_eq!(GrantApprovalThreshold::default().required_votes(3), Some(3));
    assert_eq!(GrantApprovalThreshold::Majority.required_votes(4), Some(3));
    assert_eq!(GrantApprovalThreshold::Majority.required_votes(0), None);
    let count: GrantApprovalThreshold = serde_json::from_value(serde_json::json!(2)).unwrap();
    assert_eq!(count.required_votes(3), Some(2));
    assert_eq!(count.required_votes(1), None);
    assert_eq!(serde_json::to_value(count).unwrap(), serde_json::json!(2));
    for value in [
        serde_json::json!(9),
        serde_json::json!("quorum"),
        serde_json::json!("custom"),
        serde_json::json!(0),
        serde_json::json!(-1),
        serde_json::json!(1.5),
        Value::Null,
    ] {
        assert!(serde_json::from_value::<GrantApprovalThreshold>(value).is_err());
    }
}

#[test]
fn producer_moderation_cache_hints_are_not_extension_fields() {
    let mut wire = serde_json::to_value(GrantConstraint::new(
        GrantConstraintKind::AuthorityControl,
        GrantConstraintEffect::Allow,
    ))
    .unwrap();
    wire["depends_on_moderation_state"] = Value::Bool(false);
    assert!(serde_json::from_value::<GrantConstraint>(wire).is_err());
}

#[test]
fn approval_roster_accepts_eight_distinct_principals_only() {
    let mut wire = serde_json::to_value(GrantConstraint::new(
        GrantConstraintKind::AuthorityControl,
        GrantConstraintEffect::Allow,
    ))
    .unwrap();
    for n in [0, 1, 8, 9] {
        wire["approval_principal_ids"] = serde_json::json!(
            (0..n)
                .map(|i| format!("ak:did_core:web:a{i}.example"))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            serde_json::from_value::<GrantConstraint>(wire.clone()).is_ok(),
            matches!(n, 1 | 8)
        );
    }
    wire["approval_principal_ids"] =
        serde_json::json!(["ak:did_core:web:a.example", "ak:did_core:web:a.example"]);
    assert!(serde_json::from_value::<GrantConstraint>(wire).is_err());
}
