use serde_json::json;

use super::*;
use crate::{DidCoreId, EventKind, test_support};

#[test]
fn schema_definition_subject_is_closed_and_bound_to_a_schema_id() {
    let value = json!({"kind":"schema_definition","schema":"ak.schema.custom_example.v1"});
    let selector: CurrentSelector = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(selector).unwrap(), value);
    for value in [
        json!({"kind":"schema_definition","schema":"ak.schema.custom_example.v1","extra":true}),
        json!({"kind":"schema_definition","schema":"ak.schema..v1"}),
        json!({"kind":"schema_definition","schema":"custom"}),
    ] {
        assert!(serde_json::from_value::<CurrentSelector>(value).is_err());
    }
}

fn approval_shape_fixture() -> ApprovalSignature {
    let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [31; 32]);
    serde_json::from_value(json!({
        "input": {
            "approval_context":{"context_kind":"realm_governance"},
            "approval_target":{"target_kind":"event","event_id":id},
            "request_canonical_digest":format!("sha256:{}", "11".repeat(32)),
            "operation":"ak.self.events.command.submit.v1",
            "action":"ak.strand.move",
            "realm_id":RealmId::from_event_id(&id),
            "initiating_actor_id":ActorId::account(AccountId::new(
                DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                DidCoreId::new("ak:did_core:web:station.example").unwrap()
            )),
            "approver_did":"did:web:approver.example",
            "approved_at":"2026-09-30T00:00:00.000Z",
            "nonce":"ABCDEFGHIJKLMNOPQRSTUV"
        },
        "proof":{"verification_method":"did:web:approver.example#key","signature":"A".repeat(86)}
    }))
    .unwrap()
}

#[test]
fn approval_submission_carrier_accepts_omission_or_array_but_rejects_null() {
    // Codec shape only; actual signature admission is tested by consumers.
    let event = sidecar_item(1).event;
    let mut value = serde_json::to_value(EventAdmissionSubmission::new(event)).unwrap();
    let omitted: EventAdmissionSubmission = serde_json::from_value(value.clone()).unwrap();
    assert!(omitted.approval_signatures.is_none());
    let approval = approval_shape_fixture();
    value["approval_signatures"] = json!([approval]);
    let present: EventAdmissionSubmission = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(present.approval_signatures, Some(vec![approval]));
    for invalid in [Value::Null, json!({}), json!("omitted")] {
        value["approval_signatures"] = invalid.clone();
        assert!(
            serde_json::from_value::<EventAdmissionSubmission>(value.clone()).is_err(),
            "invalid registered approval carrier: {invalid}"
        );
    }
}

#[test]
fn approval_shape_validates_nonce_character_boundaries_and_registered_primitives() {
    let mut approval = approval_shape_fixture();
    approval.validate().unwrap();
    for count in [22, 256] {
        approval.input.nonce = "a".repeat(count);
        approval.validate().unwrap();
    }
    approval.input.nonce = "票".repeat(22);
    assert!(approval.validate().is_err());
    for count in [0, 21, 257] {
        approval.input.nonce = "a".repeat(count);
        assert!(approval.validate().is_err(), "nonce characters={count}");
    }
    let mut approval = approval_shape_fixture();
    approval.input.request_canonical_digest =
        Hash::new(format!("blake3:{}", "11".repeat(32))).unwrap();
    assert!(approval.validate().is_err());
    let mut approval = approval_shape_fixture();
    approval.input.operation = "ak.unregistered.command.submit.v1".into();
    assert!(approval.validate().is_err());
    let mut approval = approval_shape_fixture();
    approval.input.approval_target = ApprovalTarget::Operation {};
    approval.validate().unwrap();
    approval.input.operation = "ak.self.account.read.viewer.v1".into();
    assert!(crate::ServiceOperationId::from_wire(&approval.input.operation).is_some());
    assert!(approval.validate().is_err());
    for jws in ["", "AA.AA.AA", "AA..", "..AA", "AA..AA.AA", "AA=..AA"] {
        let mut approval = approval_shape_fixture();
        approval.proof.signature = jws.into();
        assert!(approval.validate().is_err(), "{jws}");
    }
    let mut approval = approval_shape_fixture();
    approval.input.approval_context = ApprovalContext::ListWip {
        list_space_id: SpaceId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [32; 32],
        )),
        list_policy_revision: CurrentRevision {
            commit_id: StreamCommitId::from_digest([33; 32]),
            stream_position: 9_007_199_254_740_992,
        },
    };
    assert!(approval.validate().is_err());
}

#[test]
fn approval_shape_closed_carriers_reject_missing_extra_and_invalid_ids() {
    let value = serde_json::to_value(approval_shape_fixture()).unwrap();
    for field in ["input", "proof"] {
        let mut invalid = value.clone();
        invalid.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<ApprovalSignature>(invalid).is_err(),
            "missing {field}"
        );
    }
    for field in ["verification_method", "signature"] {
        let mut invalid = value.clone();
        invalid["proof"].as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<ApprovalSignature>(invalid).is_err(),
            "missing proof.{field}"
        );
    }
    for field in [
        "approval_context",
        "approval_target",
        "request_canonical_digest",
        "operation",
        "action",
        "realm_id",
        "initiating_actor_id",
        "approver_did",
        "approved_at",
        "nonce",
    ] {
        let mut invalid = value.clone();
        invalid["input"].as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<ApprovalSignature>(invalid).is_err(),
            "missing {field}"
        );
    }
    for parent in ["input", "proof"] {
        let mut invalid = value.clone();
        invalid[parent]["unregistered"] = json!(true);
        assert!(
            serde_json::from_value::<ApprovalSignature>(invalid).is_err(),
            "extra {parent}"
        );
    }
    let mut invalid = value.clone();
    invalid["unregistered"] = json!(true);
    assert!(serde_json::from_value::<ApprovalSignature>(invalid).is_err());
    for (field, bad) in [
        ("realm_id", "not-a-realm"),
        ("action", "ak.unregistered.action"),
        ("request_canonical_digest", "sha256:00"),
        ("approved_at", "2026-09-30T00:00:00Z"),
    ] {
        let mut invalid = value.clone();
        invalid["input"][field] = json!(bad);
        assert!(
            serde_json::from_value::<ApprovalSignature>(invalid).is_err(),
            "invalid {field}"
        );
    }
}

#[test]
fn actor_private_submit_outcome_is_closed_per_event_kind() {
    let event_id = "ak:event:AXrw54_r8iPVFSBGJhTZduzx5vRg62wu8bdDrUhCm9hR";
    let push: ActorPrivateEventSubmitResponseBody = serde_json::from_value(json!({
        "event_kind": "ak.device.push_route",
        "accepted_event_id": event_id,
        "revision": "3"
    }))
    .unwrap();
    assert_eq!(push.event_kind(), EventKind::DevicePushRoute);
    assert_eq!(
        serde_json::to_value(&push).unwrap(),
        json!({
            "event_kind": "ak.device.push_route",
            "accepted_event_id": event_id,
            "revision": "3"
        })
    );
    let request: ActorPrivateEventSubmitResponseBody = serde_json::from_value(json!({
        "event_kind": "ak.agent.action_request",
        "accepted_event_id": event_id
    }))
    .unwrap();
    assert_eq!(request.event_kind(), EventKind::AgentActionRequest);
    for rejected in [
        json!({"event_kind": "ak.device.push_route", "accepted_event_id": event_id}),
        json!({"event_kind": "ak.agent.action_request", "accepted_event_id": event_id, "revision": 1}),
        json!({"event_kind": "ak.read_cursor.advance", "accepted_event_id": event_id}),
        json!({"event_kind": "ak.account.blocklist", "accepted_event_id": event_id}),
    ] {
        assert!(
            serde_json::from_value::<ActorPrivateEventSubmitResponseBody>(rejected.clone())
                .is_err(),
            "{rejected}"
        );
    }
}

#[test]
fn ordinary_realm_bootstrap_current_selectors_match_closed_result_shapes() {
    for (selector, kind) in [
        (CurrentSelector::RealmGenesis, "realm_genesis"),
        (CurrentSelector::RealmAuthorityRoot, "realm_authority_root"),
        (CurrentSelector::RealmProfile, "realm_profile"),
        (CurrentSelector::RealmSettings, "realm_settings"),
        (CurrentSelector::RealmTombstone, "realm_tombstone"),
        (CurrentSelector::RealmLifecycle, "realm_lifecycle"),
        (CurrentSelector::RealmAlias, "realm_alias"),
    ] {
        let wire = json!({"kind": kind});
        assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
        assert!(
            serde_json::from_value::<CurrentSelector>(json!({"kind": kind, "unexpected": true}),)
                .is_err()
        );
    }
}

#[test]
fn realm_settings_selector_is_exact_singleton() {
    let selector = CurrentSelector::RealmSettings;
    let wire = json!({"kind":"realm_settings"});
    assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
    assert_eq!(
        serde_json::from_value::<CurrentSelector>(wire).unwrap(),
        selector
    );
    assert!(
        serde_json::from_value::<CurrentSelector>(
            json!({"kind":"realm_settings","strand_id":"ak:strand:forged"})
        )
        .is_err()
    );
}

#[test]
fn message_revision_selector_is_exact_derived_identity() {
    let event_id = EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::sha256_bytes(b"message revision selector"),
    );
    let message_id = MessageId::from_event_id(&event_id);
    let selector = CurrentSelector::MessageRevision {
        message_id: message_id.clone(),
    };
    let wire = json!({"kind":"message_revision","message_id":message_id});
    assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
    assert_eq!(
        serde_json::from_value::<CurrentSelector>(wire).unwrap(),
        selector
    );
    assert!(
        serde_json::from_value::<CurrentSelector>(
            json!({"kind":"message_revision","message_id":message_id,"strand_id":"forged"})
        )
        .is_err()
    );
    assert!(serde_json::from_value::<CurrentSelector>(json!({"kind":"message_revision"})).is_err());
}

#[test]
fn organization_selector_binds_the_existing_relationship_cell() {
    let organization = DidCoreId::new("ak:did_core:web:organization.example").unwrap();
    for relationship in [
        RealmOrganizationRelationship::Owner,
        RealmOrganizationRelationship::Governance,
        RealmOrganizationRelationship::Sponsor,
        RealmOrganizationRelationship::DirectoryCertifier,
    ] {
        let selector = CurrentSelector::RealmOrganization {
            organization_id: organization.clone(),
            relationship,
        };
        let wire = serde_json::to_value(&selector).unwrap();
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
    }
    for invalid in [
        json!({"kind":"realm_organization","organization_id":organization}),
        json!({"kind":"realm_organization","organization_id":organization,"relationship":"moderation_policy"}),
        json!({"kind":"realm_organization","organization_id":organization,"relationship":"owner","realm_id":"forged"}),
        json!({"kind":"realm_organization","organization_id":"did:web:organization.example","relationship":"owner"}),
    ] {
        assert!(serde_json::from_value::<CurrentSelector>(invalid).is_err());
    }
}

#[test]
fn moderation_state_selector_is_the_moderated_target() {
    let event_id = EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::sha256_bytes(b"moderation state selector"),
    );
    let selector = CurrentSelector::ModerationState {
        target_ref: event_id.to_string(),
    };
    let wire = json!({"kind":"moderation_state","target_ref":event_id});
    assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
    assert_eq!(
        serde_json::from_value::<CurrentSelector>(wire).unwrap(),
        selector
    );
    for invalid in [
        json!({"kind":"moderation_state"}),
        json!({"kind":"moderation_state","target_ref":event_id,"event_id":event_id}),
    ] {
        assert!(serde_json::from_value::<CurrentSelector>(invalid).is_err());
    }
}

#[test]
fn object_redaction_selector_is_the_verbatim_redaction_target() {
    let event_id = EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::sha256_bytes(b"object redaction selector"),
    );
    let message_id = MessageId::from_event_id(&event_id);
    for target_ref in [message_id.to_string(), event_id.to_string()] {
        let selector = CurrentSelector::ObjectRedaction {
            target_ref: target_ref.clone(),
        };
        let wire = json!({"kind":"object_redaction","target_ref":target_ref});
        assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
    }
    for invalid in [
        json!({"kind":"object_redaction"}),
        json!({"kind":"object_redaction","message_id":message_id}),
        json!({"kind":"object_redaction","target_ref":message_id,"realm_id":"ak:realm:x"}),
    ] {
        assert!(serde_json::from_value::<CurrentSelector>(invalid).is_err());
    }
}

#[test]
fn policy_current_selectors_round_trip_exact_closed_branches() {
    let policy_id = PolicyId::new("ak:policy:01904100-0000-7000-8000-000000000001").unwrap();
    let cases = [
        (
            CurrentSelector::Policy {
                policy_id: policy_id.clone(),
            },
            json!({"kind":"policy","policy_id":policy_id}),
        ),
        (
            CurrentSelector::PolicyAction {
                subject: PolicyActionSelector::PolicyRef {
                    policy_id: policy_id.clone(),
                    action: PolicyActionName::new("ak.message.send").unwrap(),
                },
            },
            json!({"kind":"policy_action","target_kind":"policy_ref","policy_id":policy_id,"action":"ak.message.send"}),
        ),
        (
            CurrentSelector::PolicyAction {
                subject: PolicyActionSelector::RealmAction {
                    policy_action_name: RealmPolicyActionId::new("local_approval").unwrap(),
                },
            },
            json!({"kind":"policy_action","target_kind":"realm_action","policy_action_name":"local_approval"}),
        ),
    ];
    for (selector, wire) in cases {
        assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
    }
}

#[test]
fn policy_current_selectors_reject_missing_mixed_and_unknown_fields() {
    let policy = "ak:policy:01904100-0000-7000-8000-000000000001";
    for invalid in [
        json!({"kind":"policy"}),
        json!({"kind":"policy","policy_id":policy,"action":"ak.message.send"}),
        json!({"kind":"policy_action","branch":"realm_action","policy_action_name":"local_approval"}),
        json!({"kind":"policy_action","target_kind":"policy_ref","policy_id":policy}),
        json!({"kind":"policy_action","target_kind":"policy_ref","policy_id":policy,"action":"ak.message.send","policy_action_name":"local_approval"}),
        json!({"kind":"policy_action","target_kind":"realm_action","policy_action_name":"local_approval","policy_id":policy}),
        json!({"kind":"policy_action","target_kind":"realm_action","policy_action_name":"local_approval","action":"ak.message.send"}),
        json!({"kind":"policy_action","target_kind":"realm_action","policy_action_name":"ak:policy:typed"}),
        json!({"kind":"policy_action","target_kind":"realm_action","policy_action_name":""}),
        json!({"kind":"policy_action","target_kind":"policy_ref","policy_id":policy,"action":"ak.Message.Send"}),
        json!({"kind":"policy_action","target_kind":"policy_ref","policy_id":policy,"action":"ak.message..send"}),
        json!({"kind":"policy_action","target_kind":"other","policy_action_name":"local_approval"}),
    ] {
        assert!(
            serde_json::from_value::<CurrentSelector>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn device_current_selectors_round_trip_exact_closed_shapes() {
    let device_id = DeviceId::new("ak:device:019a0000-0000-7000-8000-000000000001").unwrap();
    for (selector, wire) in [
        (
            CurrentSelector::DeviceAuthorization {
                device_id: device_id.clone(),
            },
            json!({"kind":"device_authorization","device_id":device_id}),
        ),
        (
            CurrentSelector::DeviceGeneration,
            json!({"kind":"device_generation"}),
        ),
    ] {
        assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
    }
}

#[test]
fn device_current_selectors_reject_missing_mirrored_and_unknown_fields() {
    let device = "ak:device:019a0000-0000-7000-8000-000000000001";
    for invalid in [
        json!({"kind":"device_authorization"}),
        json!({"kind":"device_authorization","device_id":device,"account_id":"extra"}),
        json!({"kind":"device_authorization","device_id":"not-a-device"}),
        json!({"kind":"device_generation","device_id":device}),
        json!({"kind":"device_generation","device_generation_status":"active"}),
        json!({"kind":"device_revocation_proposals"}),
        json!({"kind":"device_revocation_proposals","device_id":device,"principal_id":"extra"}),
        json!({"kind":"device_revocation_proposals","device_id":null}),
    ] {
        assert!(
            serde_json::from_value::<CurrentSelector>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn capability_grant_selector_round_trips_and_rejects_foreign_subjects() {
    let grant_id = GrantId::new("ak:grant:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
    let selector = CurrentSelector::CapabilityGrant {
        grant_id: grant_id.clone(),
    };
    let wire = json!({"kind":"capability_grant","grant_id":grant_id});
    assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
    assert_eq!(
        serde_json::from_value::<CurrentSelector>(wire).unwrap(),
        selector
    );
    let realm = "ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7";
    for invalid in [
        json!({"kind":"capability_grant"}),
        json!({"kind":"capability_grant","grant_id":grant_id,"realm_id":realm}),
    ] {
        assert!(
            serde_json::from_value::<CurrentSelector>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn strand_position_selector_validates_both_typed_components() {
    let board = SpaceId::new("ak:space:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
    let strand = StrandId::new("ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
    let selector = CurrentSelector::StrandPosition {
        board_space_id: board.clone(),
        strand_id: strand.clone(),
    };
    let wire = json!({"kind":"strand_position","board_space_id":board,"strand_id":strand});
    assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
    assert_eq!(
        serde_json::from_value::<CurrentSelector>(wire).unwrap(),
        selector
    );
    for invalid in [
        json!({"kind":"strand_position","strand_id":strand}),
        json!({"kind":"strand_position","board_space_id":board}),
        json!({"kind":"strand_position","board_space_id":strand,"strand_id":strand}),
        json!({"kind":"strand_position","board_space_id":board,"strand_id":board}),
        json!({"kind":"strand_position","board_space_id":"AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7","strand_id":strand}),
        json!({"kind":"strand_position","board_space_id":board,"strand_id":strand,"subject":"hash"}),
        json!({"kind":"strand_position","subject":"AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"}),
    ] {
        assert!(
            serde_json::from_value::<CurrentSelector>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn rsvp_current_selector_round_trips_the_closed_subject() {
    let event_ref =
        StrandId::new("ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
    let responder_actor_id = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:member.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let updates = CurrentSelector::MemberIdentityUpdates {
        member_id: responder_actor_id.clone(),
        segment: MemberIdentitySegment::MemberIdentity,
    };
    let wire = json!({"kind":"member_identity_updates","member_actor_id":responder_actor_id,"segment":"member_identity"});
    assert_eq!(serde_json::to_value(&updates).unwrap(), wire);
    assert_eq!(
        serde_json::from_value::<CurrentSelector>(wire).unwrap(),
        updates
    );
    for legacy in [
        json!({"kind":"member_identity_updates","member_id":responder_actor_id,"segment":"member_identity"}),
        json!({"kind":"rsvp","event_ref":event_ref,"occurrence":null,"responder_actor_id":responder_actor_id}),
    ] {
        assert!(serde_json::from_value::<CurrentSelector>(legacy).is_err());
    }
    for occurrence in [None, Some("2026-09-28".to_owned())] {
        let selector = CurrentSelector::Rsvp {
            event_ref: event_ref.clone(),
            occurrence: occurrence.clone(),
            responder_actor_id: responder_actor_id.clone(),
        };
        let wire = json!({
            "kind": "rsvp",
            "event_strand_id": event_ref,
            "occurrence": occurrence,
            "responder_actor_id": responder_actor_id,
        });
        assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
    }
    for invalid in [
        json!({"kind":"rsvp","event_strand_id":event_ref,"responder_actor_id":responder_actor_id}),
        json!({"kind":"rsvp","event_strand_id":event_ref,"occurrence":null}),
        json!({"kind":"rsvp","event_strand_id":event_ref,"occurrence":null,"responder_actor_id":responder_actor_id,"extra":true}),
    ] {
        assert!(
            serde_json::from_value::<CurrentSelector>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn registered_space_current_selectors_round_trip_closed_shapes() {
    let space_id = SpaceId::new("ak:space:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
    for (selector, kind) in [
        (
            CurrentSelector::Space {
                space_id: space_id.clone(),
            },
            "space",
        ),
        (
            CurrentSelector::SpaceParent {
                space_id: space_id.clone(),
            },
            "space_parent",
        ),
    ] {
        let wire = json!({"kind":kind,"space_id":space_id});
        assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
        for invalid in [
            json!({"kind":kind}),
            json!({"kind":kind,"space_id":space_id,"realm_id":"ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"}),
            json!({"kind":kind,"space_id":"ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"}),
        ] {
            assert!(
                serde_json::from_value::<CurrentSelector>(invalid.clone()).is_err(),
                "{invalid}"
            );
        }
    }
}

#[test]
fn invite_current_selectors_round_trip_and_reject_foreign_subjects() {
    let invite_id =
        InviteId::new("ak:invite:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
    let invitee = AccountId::new(
        DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    for (selector, wire) in [
        (
            CurrentSelector::InviteLifecycle {
                invite_id: invite_id.clone(),
            },
            json!({"kind":"invite_lifecycle","invite_id":invite_id}),
        ),
        (
            CurrentSelector::InviteLiveTarget {
                invitee_account_id: invitee.clone(),
            },
            json!({"kind":"invite_live_target","invitee_account_id":invitee}),
        ),
        (
            CurrentSelector::InviteDirectedInvitee {
                invite_id: invite_id.clone(),
            },
            json!({"kind":"invite_directed_invitee","invite_id":invite_id}),
        ),
    ] {
        assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
    }
    let realm = "ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7";
    for invalid in [
        json!({"kind":"invite_lifecycle"}),
        json!({"kind":"invite_lifecycle","invite_id":"ak:event:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"}),
        json!({"kind":"invite_live_target","invitee_account_id":invitee,"realm_id":realm}),
        json!({"kind":"invite_live_target","invitee_account_id":"ak:did_core:web:bob.example"}),
        json!({"kind":"invite_directed_invitee","invite_id":invite_id,"invitee_account_id":invitee}),
    ] {
        assert!(
            serde_json::from_value::<CurrentSelector>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn profile_and_accountability_selectors_round_trip_closed_shapes() {
    let profile_id =
        ActorProfileId::new("ak:actor_profile:AQsHmGu_9sPOyJ4aG8VlWQBp8wGGhdC-BjfAaXqrIbk-")
            .unwrap();
    let issuer = DidCoreId::new("ak:did_core:web:alice.example").unwrap();
    let subject = DidCoreId::new("ak:did_core:web:agent.example").unwrap();
    let scope = AccountabilityScopeSet::normalize([
        crate::AccountabilityScopeKind::Employment,
        crate::AccountabilityScopeKind::AgentOperator,
    ])
    .unwrap();
    for (selector, wire) in [
        (
            CurrentSelector::ActorProfile {
                actor_profile_id: profile_id.clone(),
            },
            json!({"kind":"actor_profile","actor_profile_id":profile_id}),
        ),
        (
            CurrentSelector::IdentityAccountability {
                issuer_id: issuer.clone(),
                subject_id: subject.clone(),
                accountability_scope: scope,
            },
            json!({
                "kind":"identity_accountability",
                "issuer_id":issuer,
                "subject_id":subject,
                "accountability_scope":["agent_operator","employment"]
            }),
        ),
    ] {
        assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
    }
    let realm = "ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7";
    for invalid in [
        json!({"kind":"actor_profile"}),
        json!({"kind":"actor_profile","actor_profile_id":profile_id,"realm_id":realm}),
        json!({"kind":"actor_profile","actor_profile_id":"ak:event:AQsHmGu_9sPOyJ4aG8VlWQBp8wGGhdC-BjfAaXqrIbk-"}),
        json!({"kind":"identity_accountability","issuer_id":issuer,"subject_id":subject,"accountability_scope":"employment"}),
        json!({"kind":"identity_accountability","issuer_id":issuer,"subject_id":subject,"accountability_scope":["employment","agent_operator"]}),
        json!({"kind":"identity_accountability","issuer_id":issuer,"subject_id":subject,"accountability_scope":["employment"],"realm_id":realm}),
    ] {
        assert!(
            serde_json::from_value::<CurrentSelector>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn agent_current_selectors_round_trip_closed_shapes() {
    let agent_id = DidCoreId::new("ak:did_core:web:agent.example").unwrap();
    let agent_key_id = AgentKeyId::new("runtime_key-1").unwrap();
    for (selector, wire) in [
        (
            CurrentSelector::AgentKey {
                agent_id: agent_id.clone(),
                agent_key_id: agent_key_id.clone(),
            },
            json!({"kind":"agent_key","agent_id":agent_id,"agent_key_id":agent_key_id}),
        ),
        (
            CurrentSelector::AgentStatus {
                agent_id: agent_id.clone(),
            },
            json!({"kind":"agent_status","agent_id":agent_id}),
        ),
    ] {
        assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
    }
    for invalid in [
        json!({"kind":"agent_key","agent_id":agent_id}),
        json!({"kind":"agent_key","agent_id":agent_id,"agent_key_id":""}),
        json!({"kind":"agent_key","agent_id":agent_id,"agent_key_id":"runtime_key-1","account_id":"extra"}),
        json!({"kind":"agent_status"}),
        json!({"kind":"agent_status","agent_id":agent_id,"agent_key_id":"runtime_key-1"}),
    ] {
        assert!(
            serde_json::from_value::<CurrentSelector>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn sidecar_current_selectors_preserve_exact_native_context_and_reject_extra_fields() {
    let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [46; 32]);
    let realm = RealmId::from_event_id(&event);
    let strand = StrandId::from_event_id(&event);
    let relation = RelationId::from_event_id(&event);
    for value in [
        json!({"kind":"sidecar","realm_id":realm}),
        json!({"kind":"sidecar_context","realm_id":realm,"source_context_ref":{"kind":"strand","strand_id":strand}}),
        json!({"kind":"sidecar_context","realm_id":realm,"source_context_ref":{"kind":"relation","relation_id":relation}}),
        json!({"kind":"sidecar_exchange_controls","realm_id":realm,"strand_id":strand,"control_event_id":event}),
    ] {
        let selector: CurrentSelector = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(selector).unwrap(), value);
    }
    for value in [
        json!({"kind":"sidecar","realm_id":realm,"controller_account_id":"extra"}),
        json!({"kind":"sidecar","sidecar_id":format!("ak:sidecar:{}", "A".repeat(44))}),
        json!({"kind":"sidecar_context","realm_id":realm}),
        json!({"kind":"sidecar_context","realm_id":realm,"source_context_ref":{"kind":"strand","strand_id":relation}}),
        json!({"kind":"sidecar_context","realm_id":realm,"source_context_ref":{"kind":"strand","strand_id":strand,"relation_id":relation}}),
        json!({"kind":"sidecar_exchange_controls","realm_id":realm,"strand_id":strand}),
        json!({"kind":"sidecar_exchange_controls","realm_id":realm,"source_context_ref":{"kind":"strand","strand_id":strand}}),
    ] {
        assert!(serde_json::from_value::<CurrentSelector>(value).is_err());
    }
}

#[test]
fn remaining_registered_current_selectors_round_trip_and_enforce_constraints() {
    let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [47; 32]);
    let realm = RealmId::from_event_id(&event);
    let target_realm = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [48; 32],
    ));
    let agent_id = DidCoreId::new("ak:did_core:web:agent.example").unwrap();
    let controller_id = DidCoreId::new("ak:did_core:web:controller.example").unwrap();
    let agent_slug = AgentSlug::new("helper-bot").unwrap();
    let actor_profile_id = ActorProfileId::from_event_id(&event);
    let account_actor = ActorId::Account {
        account_id: AccountId {
            principal_id: controller_id.clone(),
            station_id: DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        },
    };
    let realm_actor = ActorId::Realm {
        realm_actor_id: crate::RealmActorId::new(
            realm.clone(),
            crate::BotId::new("ak:bot:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB").unwrap(),
        )
        .unwrap(),
    };

    for (selector, wire) in [
        (
            CurrentSelector::IdentityResolution,
            json!({"kind":"identity_resolution"}),
        ),
        (
            CurrentSelector::RealmSettings,
            json!({"kind":"realm_settings"}),
        ),
        (
            CurrentSelector::RealmLink {
                target_realm_id: target_realm.clone(),
                link_kind: RealmLinkKind::GovernedBy,
            },
            json!({"kind":"realm_link","target_realm_id":target_realm,"link_kind":"governed_by"}),
        ),
        (
            CurrentSelector::AgentProvisioning {
                agent_id: agent_id.clone(),
            },
            json!({"kind":"agent_provisioning","agent_id":agent_id}),
        ),
        (
            CurrentSelector::AgentPcrGenesisDeclaration {
                principal_control_realm_id: realm.clone(),
            },
            json!({"kind":"agent_pcr_genesis_declaration","principal_control_realm_id":realm}),
        ),
        (
            CurrentSelector::AgentSelectorClaim {
                controller_principal_id: controller_id.clone(),
                agent_slug,
            },
            json!({"kind":"agent_selector_claim","controller_principal_id":controller_id,"agent_slug":"helper-bot"}),
        ),
        (
            CurrentSelector::KeyBackupActiveSeries {
                actor_id: account_actor.clone(),
                backup_kind: ActiveSeriesBackupKind::SecretStorage,
            },
            json!({"kind":"key_backup_active_series","actor_id":account_actor,"backup_kind":"secret_storage"}),
        ),
        (
            CurrentSelector::ActorProfileRealmOverride {
                actor_profile_id: actor_profile_id.clone(),
            },
            json!({"kind":"actor_profile_realm_override","actor_profile_id":actor_profile_id}),
        ),
        (
            CurrentSelector::RealmLifecycle,
            json!({"kind":"realm_lifecycle"}),
        ),
    ] {
        assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<CurrentSelector>(wire).unwrap(),
            selector
        );
    }

    for invalid in [
        json!({"kind":"identity_resolution","extra":true}),
        json!({"kind":"realm_settings","extra":true}),
        json!({"kind":"realm_lifecycle","extra":true}),
        json!({"kind":"realm_link","target_realm_id":target_realm}),
        json!({"kind":"realm_link","target_realm_id":target_realm,"link_kind":"unknown"}),
        json!({"kind":"agent_selector_claim","controller_principal_id":controller_id,"agent_slug":"bad:slug"}),
        json!({"kind":"key_backup_active_series","actor_id":realm_actor,"backup_kind":"secret_storage"}),
    ] {
        assert!(
            serde_json::from_value::<CurrentSelector>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn call_current_selector_requires_the_create_derived_call_identity() {
    let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [43; 32]);
    let call_id = CallId::from_event_id(&event);
    let value = json!({"kind":"call_state","call_id":call_id});
    let selector: CurrentSelector = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(
        selector,
        CurrentSelector::CallState {
            call_id: call_id.clone()
        }
    );
    assert_eq!(serde_json::to_value(selector).unwrap(), value);
    for invalid in [
        json!({"kind":"call_state"}),
        json!({"kind":"call_state","call_id":event}),
        json!({"kind":"call_state","call_id":call_id,"realm_id":"extra"}),
    ] {
        assert!(serde_json::from_value::<CurrentSelector>(invalid).is_err());
    }
}

#[test]
fn applet_registration_selector_has_one_closed_applet_service_pair() {
    let applet_id = AppletId::new("ak:applet:018f0f51-7b44-7a2e-8c2f-9b1d6e3a4c5d").unwrap();
    let service_id = DidCoreId::new("ak:did_core:web:applet-a.example").unwrap();
    let wire = json!({"kind":"applet_registration","applet_id":applet_id,"service_id":service_id});
    let selector: CurrentSelector = serde_json::from_value(wire.clone()).unwrap();
    assert!(matches!(
        &selector,
        CurrentSelector::AppletRegistration { applet_id: actual_applet, service_id: actual_service }
            if actual_applet == &applet_id && actual_service == &service_id
    ));
    assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
    let mut other_wire = wire.clone();
    other_wire["service_id"] = json!("ak:did_core:web:applet-b.example");
    let other: CurrentSelector = serde_json::from_value(other_wire.clone()).unwrap();
    assert_ne!(selector, other);
    assert_eq!(serde_json::to_value(&other).unwrap(), other_wire);
    for invalid in [
        json!({"kind":"applet_registration"}),
        json!({"kind":"applet_registration","applet_id":applet_id}),
        json!({"kind":"applet_registration","service_id":service_id}),
    ] {
        assert!(serde_json::from_value::<CurrentSelector>(invalid).is_err());
    }
    for key in ["realm_id", "actor_id", "subject", "registration_epoch"] {
        let mut invalid = wire.clone();
        invalid[key] = json!("extra");
        assert!(serde_json::from_value::<CurrentSelector>(invalid).is_err());
    }
    for invalid_service in [
        Value::Null,
        json!("did:web:applet-a.example"),
        json!("ak:device:018f0f51-7b44-7a2e-8c2f-9b1d6e3a4c5d"),
        json!({"kind":"service","service_id":service_id}),
        json!({"kind":"account","principal_id":service_id,"station_id":service_id}),
    ] {
        let mut invalid = wire.clone();
        invalid["service_id"] = invalid_service;
        assert!(serde_json::from_value::<CurrentSelector>(invalid).is_err());
    }
}

#[test]
fn direct_conversation_binding_selector_has_only_pair_key() {
    let pair_key = Hash::new(format!("sha256:{}", "42".repeat(32))).unwrap();
    let selector = CurrentSelector::DirectConversationBinding {
        pair_key: pair_key.clone(),
    };
    let wire = json!({"kind":"direct_conversation_binding","pair_key":pair_key});
    assert_eq!(serde_json::to_value(&selector).unwrap(), wire);
    assert_eq!(
        serde_json::from_value::<CurrentSelector>(wire).unwrap(),
        selector
    );
    for invalid in [
        json!({"kind":"direct_conversation_binding"}),
        json!({"kind":"direct_conversation_binding","pair_key":pair_key,"realm_id":"extra"}),
    ] {
        assert!(serde_json::from_value::<CurrentSelector>(invalid).is_err());
    }
}

#[test]
fn relation_current_carrier_reuses_the_exact_primary_domain_and_closed_value() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../arkret/spec/v1/artifacts/fixtures/exact-current-state-read-fixture.json");
    let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let entry = fixture["valid_outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "authorized_relation_present_snapshot_carrier")
        .unwrap()["value"]["current_state"]
        .clone();
    let row: CurrentState = serde_json::from_value(entry.clone()).unwrap();
    assert_eq!(serde_json::to_value(&row).unwrap(), entry);
    let CurrentState::Value {
        selector: CurrentSelector::Relation {
            primary_conflict_domain,
        },
        value,
        ..
    } = row
    else {
        panic!("expected the registered Relation carrier")
    };
    let realm: RealmId = serde_json::from_value(
        fixture["valid_outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["case_id"] == "authorized_relation_present_snapshot_carrier")
            .unwrap()["value"]["effective_stream_head"]["stream_ref"]["realm_id"]
            .clone(),
    )
    .unwrap();
    let relation =
        crate::relation::Relation::from_current_value(&value, &realm, &primary_conflict_domain)
            .unwrap();
    assert_eq!(
        relation
            .to_current_value(&realm, &primary_conflict_domain)
            .unwrap(),
        value
    );
    assert!(
        crate::relation::Relation::from_current_value(
            &serde_json::to_value(&relation).unwrap(),
            &realm,
            &primary_conflict_domain
        )
        .is_err()
    );
    relation
        .validate_current_for_domain(&relation.realm_id, &primary_conflict_domain)
        .unwrap();
    for invalid in [
        json!({"kind":"relation"}),
        json!({"kind":"relation","primary_conflict_domain":primary_conflict_domain,"relation_id":relation.id}),
    ] {
        assert!(serde_json::from_value::<CurrentSelector>(invalid).is_err());
    }
    let mut invalid = value;
    invalid["extra"] = Value::Null;
    assert!(
        crate::relation::Relation::from_current_value(&invalid, &realm, &primary_conflict_domain)
            .is_err()
    );
    let mut changed = relation.clone();
    changed.to_ref = crate::relation::RelationEndpoint::Actor(ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:other.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    )));
    assert!(
        changed
            .validate_current_for_domain(&relation.realm_id, &primary_conflict_domain)
            .is_err()
    );
    changed = relation.clone();
    changed.state = Some(crate::RelationState::Tombstoned);
    assert!(
        changed
            .validate_current_for_domain(&relation.realm_id, &primary_conflict_domain)
            .is_err()
    );
}

#[cfg(feature = "openapi")]
#[test]
fn current_selector_openapi_shape_uses_flat_branch_fields() {
    let mut components = salvo_oapi::Components::new();
    let schema = <CurrentSelector as salvo_oapi::ToSchema>::to_schema(&mut components);
    let rendered = serde_json::to_value(&schema).unwrap();
    assert_eq!(
        rendered["$ref"],
        "#/components/schemas/arkret_wire.authority_commit.CurrentSelector"
    );
    let components = serde_json::to_value(components).unwrap();
    let selector = &components["schemas"]["arkret_wire.authority_commit.CurrentSelector"];
    let branches = selector["oneOf"].as_array().unwrap();
    let action = branches
        .iter()
        .find(|branch| branch["allOf"][2]["properties"]["kind"]["enum"][0] == "policy_action")
        .expect("policy_action selector branch");
    assert!(action.to_string().contains("PolicyActionSelector"));
    assert!(!action.to_string().contains("subject"));
    let action_branches =
        &components["schemas"]["arkret_wire.authority_commit.PolicyActionSelector"]["oneOf"];
    assert_eq!(
        action_branches[0]["properties"]["target_kind"]["enum"][0],
        "policy_ref"
    );
    assert_eq!(
        action_branches[1]["properties"]["target_kind"]["enum"][0],
        "realm_action"
    );
    for (kind, fields) in [
        ("device_authorization", 2),
        ("device_generation", 1),
        ("device_revocation_proposals", 2),
        ("invite_lifecycle", 2),
        ("invite_live_target", 2),
        ("invite_directed_invitee", 2),
        ("capability_grant", 2),
    ] {
        let branch = branches
            .iter()
            .find(|branch| branch["properties"]["kind"]["enum"][0] == kind)
            .unwrap_or_else(|| panic!("{kind} selector branch"));
        assert_eq!(branch["required"].as_array().unwrap().len(), fields);
        assert!(branch["properties"].get("account_id").is_none());
        assert!(branch["properties"].get("device_status").is_none());
    }
}

fn realm(seed: u8) -> RealmId {
    RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [seed; 32],
    ))
}

fn signature(_context: DetachedSignatureContext) -> DetachedObjectSignature {
    DetachedObjectSignature {
        verification_method: DidUrl::new("did:web:station.example#key-1").unwrap(),
        created_at: Timestamp::from_parts(1_800_000_000, 0).unwrap(),
        signature: Base64UrlString::new("AQ").unwrap(),
    }
}

#[test]
fn original_commit_and_signature_require_canonical_timestamp_spelling() {
    let original = signature(DetachedSignatureContext::StreamCommit);
    let mut wire = serde_json::to_value(&original).unwrap();
    assert_eq!(
        serde_json::from_value::<DetachedObjectSignature>(wire.clone()).unwrap(),
        original
    );
    wire["created_at"] = json!("2027-01-15T08:00:00Z");
    assert!(serde_json::from_value::<DetachedObjectSignature>(wire).is_err());

    let original = sidecar_item(0).commit;
    let mut wire = serde_json::to_value(&original).unwrap();
    assert_eq!(
        serde_json::from_value::<StreamCommit>(wire.clone()).unwrap(),
        original
    );
    wire["committed_at"] = json!("2027-01-15T08:00:00+00:00");
    assert!(serde_json::from_value::<StreamCommit>(wire).is_err());
}

fn sidecar_item(stream_position: u64) -> CommittedEventFullView {
    let realm_id = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x22; 32],
    ));
    let stream_ref = StreamRef::Realm { realm_id };
    let event = test_support::raw_event_at(
        EventKind::MessageCreate.as_str(),
        stream_ref.scope_ref(),
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        json!({}),
        Timestamp::from_parts(1_800_000_000, 0).unwrap(),
    )
    .unwrap();
    CommittedEventFullView {
        commit: StreamCommit {
            commit_id: StreamCommitId::from_digest([stream_position as u8 + 1; 32]),
            stream_ref,
            stream_position,
            previous_commit_ref: (stream_position > 0)
                .then(|| StreamCommitId::from_digest([stream_position as u8; 32])),
            event_ref: event.event_id.clone(),
            governance_generation: 0,
            authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0x33; 32],
            )),
            committed_at: Timestamp::from_parts(1_800_000_001, 0).unwrap(),
            producer_signer_fact_digest: None,
            signature: signature(DetachedSignatureContext::StreamCommit),
        },
        event,
    }
}

#[test]
fn committed_event_view_rejects_a_commit_bound_to_another_independent_stream() {
    let realm_id = realm(0x10);
    let mut item = sidecar_item(0);
    item.commit.stream_ref = StreamRef::Realm { realm_id };
    assert!(item.validate_shape().is_err());
}

#[test]
fn scan_without_after_position_starts_at_that_streams_genesis() {
    let request = StreamScanRequestBody {
        stream_ref: sidecar_item(0).commit.stream_ref,
        direction: StreamScanDirection::After(None),
        limit: 10,
    };
    let outcome = StreamScanResponseBody {
        endpoint_auth_bundles: Vec::new(),
        committed_events: vec![CommittedEventView::Full(sidecar_item(1))],
        readable_floor: None,
        truncated: false,
    };
    assert!(outcome.validate_for_request(&request).is_err());
}

#[test]
fn independent_stream_gap_is_distinct_from_a_fork_or_rollback() {
    let first = sidecar_item(0).commit;
    let mut next = first.clone();
    next.stream_position = 2;
    next.previous_commit_ref = Some(first.commit_id.clone());
    assert!(matches!(
        next.validate_successor_of(&first),
        Err(WireError::StreamPositionGap {
            expected: 1,
            actual: 2,
            ..
        })
    ));
    next.stream_position = 1;
    next.previous_commit_ref = Some(StreamCommitId::from_digest([99; 32]));
    assert!(matches!(
        next.validate_successor_of(&first),
        Err(WireError::Protocol(_))
    ));
    assert!(matches!(
        first.validate_successor_of(&next),
        Err(WireError::Protocol(_))
    ));
    let mut regressed_time = first.clone();
    regressed_time.stream_position = 1;
    regressed_time.commit_id = StreamCommitId::from_digest([98; 32]);
    regressed_time.previous_commit_ref = Some(first.commit_id.clone());
    regressed_time.committed_at = first.committed_at - SignedDuration::from_secs(1);
    assert!(matches!(
        regressed_time.validate_successor_of(&first),
        Err(WireError::Protocol(_))
    ));
}

#[test]
fn every_stream_rejects_gaps_duplicate_positions_and_foreign_predecessors() {
    let collaboration = realm(0x10);
    let pcr = realm(0x11);
    let streams = [
        StreamRef::Realm {
            realm_id: collaboration.clone(),
        },
        StreamRef::RealmControl {
            realm_id: collaboration,
        },
        StreamRef::Realm { realm_id: pcr },
    ];
    for stream in &streams {
        let mut first = sidecar_item(0).commit;
        first.stream_ref = stream.clone();
        first.validate_shape().unwrap();
        let mut next = first.clone();
        next.stream_position = 1;
        next.commit_id = StreamCommitId::from_digest([0x22; 32]);
        next.previous_commit_ref = Some(first.commit_id.clone());
        next.validate_successor_of(&first).unwrap();
        let restored: StreamCommit =
            serde_json::from_slice(&serde_json::to_vec(&first).unwrap()).unwrap();
        next.validate_successor_of(&restored).unwrap();
        for other in &streams {
            if other != stream {
                let mut foreign = first.clone();
                foreign.stream_ref = other.clone();
                assert!(next.validate_successor_of(&foreign).is_err());
            }
        }
        for position in [0, 2] {
            let mut wrong = next.clone();
            wrong.stream_position = position;
            assert!(wrong.validate_successor_of(&first).is_err());
        }
        let mut wrong = next;
        wrong.previous_commit_ref = Some(StreamCommitId::from_digest([0x23; 32]));
        assert!(wrong.validate_successor_of(&first).is_err());
    }
}

#[test]
fn scan_request_has_exactly_one_present_direction_even_when_null() {
    let stream_ref = sidecar_item(0).commit.stream_ref;
    for direction in [
        StreamScanDirection::After(None),
        StreamScanDirection::Before(None),
    ] {
        let request = StreamScanRequestBody {
            stream_ref: stream_ref.clone(),
            direction,
            limit: 3,
        };
        let wire = serde_json::to_value(&request).unwrap();
        assert_eq!(
            wire.get("after_position").is_some(),
            matches!(direction, StreamScanDirection::After(_))
        );
        assert_eq!(
            wire.get("before_position").is_some(),
            matches!(direction, StreamScanDirection::Before(_))
        );
        assert_eq!(
            serde_json::from_value::<StreamScanRequestBody>(wire).unwrap(),
            request
        );
    }
    let base = serde_json::to_value(StreamScanRequestBody {
        stream_ref,
        direction: StreamScanDirection::After(None),
        limit: 3,
    })
    .unwrap();
    let mut both = base.clone();
    both["before_position"] = Value::Null;
    assert!(serde_json::from_value::<StreamScanRequestBody>(both).is_err());
    let mut neither = base.clone();
    neither.as_object_mut().unwrap().remove("after_position");
    assert!(serde_json::from_value::<StreamScanRequestBody>(neither).is_err());
    let mut unknown = base.clone();
    unknown["direction"] = serde_json::json!("after");
    assert!(serde_json::from_value::<StreamScanRequestBody>(unknown).is_err());
    let mut negative = base;
    negative["after_position"] = serde_json::json!(-1);
    assert!(serde_json::from_value::<StreamScanRequestBody>(negative).is_err());
}

#[test]
fn before_scan_requires_descending_chain_and_verifiable_floor() {
    let rows = [6, 5, 4].map(|position| CommittedEventView::Full(sidecar_item(position)));
    let request = StreamScanRequestBody {
        stream_ref: rows[0].commit().stream_ref.clone(),
        direction: StreamScanDirection::Before(None),
        limit: 3,
    };
    let floor = ReadableFloor {
        oldest_position: 4,
        floor_commit_id: rows[2].commit().commit_id.clone(),
        floor_reason: ReadableFloorReason::MembershipJoin,
    };
    let outcome = StreamScanResponseBody {
        endpoint_auth_bundles: Vec::new(),
        committed_events: rows.to_vec(),
        readable_floor: Some(floor.clone()),
        truncated: false,
    };
    outcome.validate_for_request(&request).unwrap();
    let mut missing_floor = outcome.clone();
    missing_floor.readable_floor = None;
    assert!(missing_floor.validate_for_request(&request).is_err());
    let mut bad_anchor = outcome.clone();
    bad_anchor.readable_floor.as_mut().unwrap().floor_commit_id =
        rows[0].commit().commit_id.clone();
    assert!(bad_anchor.validate_for_request(&request).is_err());
    let mut false_truncation = outcome.clone();
    false_truncation.truncated = true;
    assert!(false_truncation.validate_for_request(&request).is_err());
    let mut ascending = outcome;
    ascending.committed_events.reverse();
    assert!(ascending.validate_for_request(&request).is_err());
    let forward = StreamScanRequestBody {
        direction: StreamScanDirection::After(None),
        ..request
    };
    let forward_page = StreamScanResponseBody {
        endpoint_auth_bundles: Vec::new(),
        committed_events: rows.into_iter().rev().collect(),
        readable_floor: Some(floor),
        truncated: true,
    };
    forward_page.validate_for_request(&forward).unwrap();
    let skipped = StreamScanRequestBody {
        direction: StreamScanDirection::After(Some(4)),
        ..forward
    };
    assert!(forward_page.validate_for_request(&skipped).is_err());
}

#[test]
fn committed_event_view_has_only_full_and_withheld_wire_branches() {
    let full = sidecar_item(0);
    let full_value = serde_json::to_value(CommittedEventView::Full(full.clone())).unwrap();
    assert!(full_value.get("event").is_some());
    assert!(full_value.get("event_disclosure").is_none());

    let withheld = CommittedEventView::Withheld(CommittedEventWithheldView {
        commit: full.commit,
        event_disclosure: EventDisclosure {
            status: EventDisclosureStatus::Withheld,
        },
    });
    let withheld_value = serde_json::to_value(withheld).unwrap();
    assert_eq!(withheld_value["event_disclosure"]["status"], "withheld");
    assert!(withheld_value.get("event").is_none());

    let mut mixed = full_value;
    mixed["event_disclosure"] = json!({"status": "withheld"});
    assert!(serde_json::from_value::<CommittedEventView>(mixed).is_err());
    assert!(
        serde_json::from_value::<CommittedEventView>(json!({
            "commit": withheld_value["commit"].clone(),
            "redacted": true
        }))
        .is_err()
    );
}

/// The domain label and the serialized wire string are the same fact. If
/// they ever diverge, a signature made over the label would not cover the
/// context the object actually carries.
#[test]
fn every_signature_context_label_is_its_own_wire_string() {
    for context in DetachedSignatureContext::ALL {
        let encoded = serde_json::to_value(context).unwrap();
        assert_eq!(encoded.as_str().unwrap(), context.as_wire_str());
        let decoded: DetachedSignatureContext =
            serde_json::from_value(serde_json::json!(context.as_wire_str())).unwrap();
        assert_eq!(decoded, context);
    }
}

#[test]
fn approval_time_uses_the_generated_future_only_boundary() {
    let verification_time = Timestamp::from_millisecond(1_800_000_000_000).ok().unwrap();
    let tolerance = arkret_identifiers::protocol_time_tolerance_scenario_descriptor(
        arkret_identifiers::ProtocolTimeToleranceScenario::ApprovalApprovedAt,
    )
    .tolerance_ms();
    let boundary = verification_time + SignedDuration::from_millis(tolerance);

    validate_approval_timestamp(boundary, verification_time).unwrap();
    validate_approval_timestamp(boundary - SignedDuration::from_millis(1), verification_time)
        .unwrap();
    assert!(
        validate_approval_timestamp(boundary + SignedDuration::from_millis(1), verification_time)
            .is_err()
    );

    // This scenario is future-only: it must not accidentally inherit the
    // symmetric expiry lower bound used by temporal constraints.
    validate_approval_timestamp(
        verification_time - SignedDuration::from_hours((365) * 24),
        verification_time,
    )
    .unwrap();
}

#[test]
fn realm_stream_list_enforces_identity_floor_and_continuation() {
    let realm_id: RealmId = "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru"
        .parse()
        .unwrap();
    let head: StreamCommitId = "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4"
        .parse()
        .unwrap();
    let realm_row = RealmStreamView {
        stream_kind: RealmStreamKind::Realm,
        head_commit_ref: head.clone(),
        next_position: 3,
        readable_floor: Some(ReadableFloor {
            oldest_position: 0,
            floor_commit_id: head.clone(),
            floor_reason: ReadableFloorReason::StreamStart,
        }),
    };
    let page = RealmStreamPage {
        streams: vec![realm_row.clone()],
        next_cursor: None,
        has_more: false,
    };
    page.validate(&realm_id).unwrap();
    let wire = serde_json::to_value(&page).unwrap();
    assert!(wire.get("next_cursor").is_none());
    assert_eq!(
        serde_json::from_value::<RealmStreamPage>(wire.clone()).unwrap(),
        page
    );
    let mut unknown = wire;
    unknown["unexpected"] = json!(true);
    assert!(serde_json::from_value::<RealmStreamPage>(unknown).is_err());

    let mut dangling = page.clone();
    dangling.has_more = true;
    assert!(dangling.validate(&realm_id).is_err());
    dangling.next_cursor = Some("ak:cursor:AAAAAAAAAAAAAAAAAAAAAA".to_owned());
    dangling.validate(&realm_id).unwrap();
    dangling.next_cursor = Some("cursor".to_owned());
    assert!(dangling.validate(&realm_id).is_err());

    let mut empty_chain = page.clone();
    empty_chain.streams[0].next_position = 0;
    assert!(empty_chain.validate(&realm_id).is_err());

    let mut floor_past_head = page.clone();
    floor_past_head.streams[0].readable_floor = Some(ReadableFloor {
        oldest_position: 3,
        floor_commit_id: head,
        floor_reason: ReadableFloorReason::MembershipJoin,
    });
    assert!(floor_past_head.validate(&realm_id).is_err());

    let mut duplicated = page.clone();
    duplicated.streams = vec![realm_row.clone(), realm_row];
    assert!(duplicated.validate(&realm_id).is_err());

    let mut foreign = serde_json::to_value(&page).unwrap();
    foreign["realm_id"] = json!(realm_id);
    assert!(serde_json::from_value::<RealmStreamPage>(foreign).is_err());
    assert_eq!(
        page.streams[0].stream_ref(&realm_id),
        StreamRef::Realm { realm_id }
    );
}

#[test]
fn list_wip_approval_context_is_closed_and_revision_bound() {
    let list = SpaceId::new("ak:space:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
    let revision = CurrentRevision {
        commit_id: StreamCommitId::from_digest([7; 32]),
        stream_position: 9,
    };
    let context = ApprovalContext::ListWip {
        list_space_id: list.clone(),
        list_policy_revision: revision.clone(),
    };
    let wire =
        json!({"context_kind":"list_wip","list_space_id":list,"list_policy_revision":revision});
    assert_eq!(serde_json::to_value(&context).unwrap(), wire);
    assert_eq!(
        serde_json::from_value::<ApprovalContext>(wire).unwrap(),
        context
    );
    for invalid in [
        json!({"context_kind":"list_wip","list_space_id":list}),
        json!({"context_kind":"list_wip","list_space_id":list,"list_policy_revision":revision,"grant_id":"ak:grant:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"}),
        json!({"context_kind":"realm_governance","list_space_id":list,"list_policy_revision":revision}),
    ] {
        assert!(
            serde_json::from_value::<ApprovalContext>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }

    let realm = RealmId::new("ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
    let at = Timestamp::from_parts(1_800_000_000, 0).unwrap();
    let event = test_support::raw_event_at(
        EventKind::StrandMove.as_str(),
        ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        json!({"target_space_id":list}),
        at,
    )
    .unwrap();
    let input = ApprovalSignatureInput {
        approval_context: context,
        approval_target: ApprovalTarget::Event {
            event_id: event.event_id.clone(),
        },
        request_canonical_digest: Hash::new(format!("sha256:{}", "11".repeat(32))).unwrap(),
        operation: "ak.self.events.command.submit.v1".to_owned(),
        action: CapabilityActionId::StrandMove,
        realm_id: realm,
        initiating_actor_id: event.actor_id.clone(),
        approver_did: Did::new("did:web:manager.example".to_owned()).unwrap(),
        approved_at: at,
        nonce: "ABCDEFGHIJKLMNOPQRSTUV".to_owned(),
    };
    assert!(
        input
            .validate_list_wip_binding(&event, "ak.self.events.command.submit.v1", &list, &revision)
            .is_ok()
    );
    let mut create = event.clone();
    create.kind = EventKind::StrandCreate;
    assert!(
        input
            .validate_list_wip_binding(&create, &input.operation, &list, &revision)
            .is_err()
    );
    create.payload.insert(
        "initial_placement".to_owned(),
        json!({"target_space_id":list}),
    );
    input
        .validate_list_wip_binding(&create, &input.operation, &list, &revision)
        .unwrap();
    assert!(
        input
            .validate_list_wip_binding(
                &event,
                "ak.self.events.command.submit.v1",
                &list,
                &CurrentRevision {
                    stream_position: 10,
                    ..revision
                }
            )
            .is_err()
    );
}

#[test]
fn realm_settings_are_a_realm_singleton() {
    let wire = json!({"kind":"realm_settings"});
    let selector = serde_json::from_value::<CurrentSelector>(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(selector).unwrap(), wire);
    let legacy = json!({"kind":"realm_settings","scope_ref":{"kind":"realm","realm_id":realm(1)}});
    assert!(serde_json::from_value::<CurrentSelector>(legacy).is_err());
}

fn empty_covered_snapshot() -> RealmStateSnapshot {
    let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [91; 32]);
    let realm_id = RealmId::from_event_id(&event);
    let stream_ref = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let commit_id = StreamCommitId::from_digest([92; 32]);
    RealmStateSnapshot {
        snapshot_id: RealmSnapshotId::from_digest([93; 32]),
        realm_id,
        governance_generation: 0,
        visible_stream_heads: vec![CommitStreamHead {
            stream_ref: stream_ref.clone(),
            stream_position: 5,
            commit_id,
        }],
        current_state_entries: vec![],
        retention_and_history_floor: RetentionAndHistoryFloor {
            history_access: HistoryAccess::SinceJoin,
            stream_floors: vec![StreamHistoryFloor {
                stream_ref,
                oldest_position: 1,
            }],
        },
        created_at: Timestamp::from_parts(1_800_000_000, 0).unwrap(),
        signature: signature(DetachedSignatureContext::RealmSnapshot),
    }
}

#[test]
fn management_snapshot_counts_permanent_slots_by_family() {
    let mut snapshot = empty_covered_snapshot();
    let realm_id = snapshot.realm_id.clone();
    let row = |i: u8, kind: &str| {
        let policy_id =
            PolicyId::new(format!("ak:policy:01904100-0000-7000-8000-{i:012}")).unwrap();
        CurrentState::Value {
            selector: CurrentSelector::Policy {
                policy_id: policy_id.clone(),
            },
            revision: CurrentRevision {
                commit_id: StreamCommitId::from_digest([i; 32]),
                stream_position: 1,
            },
            value: json!({
                "schema":"ak.schema.policy.v1","id":policy_id,"realm_id":realm_id,"policy_kind":kind,
                "rules":[{"kind":kind,"rule_key":"all","effect":"allow",
                    (format!("{kind}_target")):{"kind":"all"},(format!("{kind}_operations")):["join"]}],
                "default_effect":"allow","expires_at":"2026-10-13T00:00:00.000Z",
                "created_by":{"kind":"account","account_id":{"principal_id":"ak:did_core:web:p.example","station_id":"ak:did_core:web:s.example"}},
                "created_at":"2026-10-12T00:00:00.000Z"
            }),
        }
    };
    for i in 1..=6 {
        snapshot.current_state_entries.push(row(i, "agent"));
        snapshot.current_state_entries.push(row(i + 6, "applet"));
    }
    snapshot.validate_coverage().unwrap();
    snapshot.compact_pages().unwrap();
    for kind in ["agent", "applet"] {
        snapshot.current_state_entries.push(row(13, kind));
        assert!(snapshot.validate_coverage().is_err());
        assert!(snapshot.compact_pages().is_err());
        snapshot.current_state_entries.pop();
    }
}

#[test]
fn snapshot_requires_unique_heads_and_matching_floors() {
    let mut snapshot = empty_covered_snapshot();
    let realm_id = snapshot.realm_id.clone();
    snapshot.validate_coverage().unwrap();
    let mut wire = serde_json::to_value(&snapshot).unwrap();
    wire["unknown_coverage"] = Value::Null;
    assert!(serde_json::from_value::<RealmStateSnapshot>(wire).is_err());
    snapshot.visible_stream_heads.push(CommitStreamHead {
        stream_ref: StreamRef::Realm { realm_id },
        stream_position: 0,
        commit_id: StreamCommitId::from_digest([94; 32]),
    });
    assert!(snapshot.validate_coverage().is_err());
}

#[test]
fn authority_bundle_request_requires_the_canonical_32_byte_nonce() {
    let realm_id = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [31; 32],
    ));
    for size in [16usize, 31, 32, 33] {
        let request = RealmAuthorityBundleRequestBody {
            realm_id: realm_id.clone(),
            nonce: Base64UrlString::new(arkret_canonical::base64url_encode(vec![7; size])).unwrap(),
        };
        assert_eq!(
            request.validate().is_ok(),
            size == 32,
            "wrong nonce length: {size}"
        );
    }
}

#[test]
fn approval_target_operation_is_a_closed_empty_object() {
    let raw = json!({"target_kind":"operation"});
    let operation: ApprovalTarget = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(operation, ApprovalTarget::Operation {});
    assert_eq!(serde_json::to_value(operation).unwrap(), raw);
    for value in [
        json!({"target_kind":"operation","event_id":EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[13;32])}),
        json!({"target_kind":"operation","event_id":null}),
        json!({"target_kind":"operation","extra":true}),
    ] {
        assert!(serde_json::from_value::<ApprovalTarget>(value).is_err());
    }
}

#[test]
fn mls_http_submission_requires_header_identity_and_rejects_embedded_identity() {
    let realm_id = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x22; 32],
    ));
    let event = test_support::raw_event_at(
        EventKind::MlsCommit.as_str(),
        StreamRef::Realm { realm_id }.scope_ref(),
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        json!({}),
        Timestamp::from_parts(1_800_000_000, 0).unwrap(),
    )
    .unwrap();
    let key: UuidV7 =
        serde_json::from_value(json!("01912345-1234-7123-8123-123456789abc")).unwrap();
    let frozen: MlsCommitSubmission = MlsCommitSubmission {
        idempotency_key: key,
        commit_event: event,
        welcomes: Vec::new(),
        recovery_source: None,
        mls_group_state_material: Some(MlsGroupStateMaterial {
            group_info_base64url: "AAEAAQ".into(),
            ratchet_tree_base64url: "AQIDBA".into(),
        }),
        approval_signatures: None,
    };
    let mut entity = serde_json::to_value(frozen.http_body()).unwrap();
    assert!(entity.get("idempotency_key").is_none());
    let decoded: MlsCommitHttpBody = serde_json::from_value(entity.clone()).unwrap();
    assert!(decoded.clone().into_submission(None).is_err());
    assert_eq!(decoded.into_submission(Some(key)).unwrap(), frozen);
    let mut missing = entity.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("mls_group_state_material");
    assert!(serde_json::from_value::<MlsCommitHttpBody>(missing).is_err());
    entity["idempotency_key"] = json!(key);
    assert!(serde_json::from_value::<MlsCommitHttpBody>(entity).is_err());
}

#[test]
fn compact_strand_current_binds_signed_context_and_cas_digest() {
    let realm_id = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [41; 32],
    ));
    let strand_id = StrandId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [42; 32],
    ));
    let selector = CurrentSelector::Strand {
        strand_id: strand_id.clone(),
    };
    let creator = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let full = json!({
        "schema":"ak.schema.strand.v1",
        "realm_id":realm_id,
        "id":strand_id,
        "tracks":{},
        "state":"active",
        "created_by":creator,
        "created_at":"2026-12-19T00:00:00.000Z"
    });
    let row = CurrentState::Value {
        selector: selector.clone(),
        revision: CurrentRevision {
            commit_id: StreamCommitId::from_digest([43; 32]),
            stream_position: 1,
        },
        value: full.clone(),
    };
    let compact = row.compact_for_realm(&realm_id).unwrap();
    let expected = json!({"tracks":{},"state":"active","created_by":creator,"created_at":"2026-12-19T00:00:00.000Z"});
    let CurrentState::Value { value, .. } = &compact;
    assert_eq!(value, &expected);
    assert_eq!(compact.materialize_for_realm(&realm_id).unwrap(), row);
    assert_eq!(
        selector.state_digest(&realm_id, &full).unwrap().as_str(),
        arkret_canonical::canonical_sha256(&expected).unwrap()
    );
    assert!(row.materialize_for_realm(&realm_id).is_err());
    let wrong_realm = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [44; 32],
    ));
    assert!(row.compact_for_realm(&wrong_realm).is_err());
    let mut wrong = full;
    wrong["strand_id"] = json!(strand_id);
    assert!(selector.compact_value(&realm_id, &wrong).is_err());
}

#[test]
fn approval_submission_distinguishes_ordinary_and_narrow_carriers() {
    let mut body =
        serde_json::to_value(EventAdmissionSubmission::new(sidecar_item(1).event)).unwrap();
    for n in [0, 16, 17, 64, 65] {
        let mut signatures = Vec::new();
        for i in 0..n {
            let mut sig = serde_json::to_value(approval_shape_fixture()).unwrap();
            let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [i + 1; 32]);
            let commit =
                StreamCommitId::from_digest(arkret_canonical::sha256_bytes([i / 8 + 1; 32]));
            let did = format!("did:web:admin{i}.example");
            sig["input"]["approver_did"] = json!(did);
            sig["proof"]["verification_method"] = json!(format!("{did}#key"));
            sig["input"]["nonce"] = json!(format!("{i:032}"));
            sig["input"]["approval_context"] = match i {
                0..8 => {
                    json!({"context_kind":"grant","grant_id":crate::GrantId::from_event_id(&EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[1;32]))})
                }
                8..16 => json!({"context_kind":"realm_governance"}),
                _ if n == 17 => {
                    json!({"context_kind":"list_wip","list_space_id":crate::SpaceId::from_event_id(&id),"list_policy_revision":{"stream_position":3,"commit_id":commit}})
                }
                _ => {
                    json!({"context_kind":"management","management_operation":"join","expected_commit_id":commit,"effective_scope":{"kind":"realm","realm_id":sig["input"]["realm_id"]},"issued_at":"2026-09-30T00:00:00.000Z","expires_at":"2026-09-30T00:05:00.000Z"})
                }
            };
            signatures.push(sig);
        }
        body["approval_signatures"] = json!(signatures);
        assert_eq!(
            serde_json::from_value::<EventAdmissionSubmission>(body.clone()).is_ok(),
            matches!(n, 16 | 17 | 64)
        );
        assert_eq!(
            super::admission::deserialize_present_approval_signatures(json!(signatures)).is_ok(),
            n == 16
        );
    }
}
