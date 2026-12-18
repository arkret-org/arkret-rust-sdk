// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/contract-registry.json
// Input: reachable event schema closure
// Entries: preimage_commitments=79

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreimageCommitment {
    EnvelopeOmission,
    FixedEvent,
    LaterSubmission,
    NoEventIdentity,
    SameUnitSibling,
    SelfIdentity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreimageCommitmentField {
    pub schema_file: &'static str,
    pub json_pointer: &'static str,
    pub commitment: PreimageCommitment,
}

pub const PREIMAGE_COMMITMENT_FIELDS: &[PreimageCommitmentField] = &[
    PreimageCommitmentField {
        schema_file: "schemas/agent-membership-cascade.schema.json",
        json_pointer: "/$defs/agent_controller_membership_binding/properties/controller_membership_generation_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/agent-membership-cascade.schema.json",
        json_pointer: "/$defs/agent_controller_membership_binding/properties/controller_terminal_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/agent-operations.schema.json",
        json_pointer: "/$defs/sidecar_participant_authority_preimage/properties/controller_join_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/agent-operations.schema.json",
        json_pointer: "/$defs/sidecar_participant_authority_preimage/properties/desired_agents/items/properties/agent_join_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/agent-operations.schema.json",
        json_pointer: "/$defs/sidecar_participant_authority_preimage/properties/solo_intent_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/agent-provision.schema.json",
        json_pointer: "/properties/principal_control_realm_id",
        commitment: PreimageCommitment::LaterSubmission,
    },
    PreimageCommitmentField {
        schema_file: "schemas/authority-commit-operations.schema.json",
        json_pointer: "/$defs/committed_event_ref/properties/event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/call-recording-artifact.schema.json",
        json_pointer: "/$defs/call_recording_deletion_audit/properties/trigger_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/call-recording-artifact.schema.json",
        json_pointer: "/$defs/recording_encryption/properties/context/oneOf/0/properties/recording_start_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/call-recording-artifact.schema.json",
        json_pointer: "/$defs/recording_encryption/properties/context/oneOf/1/properties/recording_start_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/call-recording-artifact.schema.json",
        json_pointer: "/properties/recording_start_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/call-transcript-artifact.schema.json",
        json_pointer: "/$defs/transcript_encryption/properties/context/oneOf/0/properties/transcript_start_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/call-transcript-artifact.schema.json",
        json_pointer: "/$defs/transcript_encryption/properties/context/oneOf/1/properties/transcript_start_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/call-transcript-artifact.schema.json",
        json_pointer: "/properties/transcript_start_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/capability-grant.schema.json",
        json_pointer: "/$defs/owned_agent_authority_ref/properties/agent_join_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/capability-grant.schema.json",
        json_pointer: "/$defs/owned_agent_authority_ref/properties/controller_join_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/capability-grant.schema.json",
        json_pointer: "/properties/issuer_authority_refs/items/oneOf/1/properties/authority_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/contact-operations.schema.json",
        json_pointer: "/$defs/contact_scope_update_payload/properties/predecessor_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/content-block-forwarded.schema.json",
        json_pointer: "/$defs/forwarded_source_hint/properties/event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/content-encryption.schema.json",
        json_pointer: "/$defs/endpoint/properties/authorization_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/content-encryption.schema.json",
        json_pointer: "/$defs/history_grant/properties/recipient_key_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/content-encryption.schema.json",
        json_pointer: "/$defs/key_selector/oneOf/0/properties/source_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/content-encryption.schema.json",
        json_pointer: "/$defs/recovery_binding/properties/authorization_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/content-encryption.schema.json",
        json_pointer: "/$defs/recovery_binding/properties/base_group_state_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/content-encryption.schema.json",
        json_pointer: "/$defs/root_context/properties/backup_strategy_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/content-encryption.schema.json",
        json_pointer: "/$defs/root_context/properties/genesis_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/content-encryption.schema.json",
        json_pointer: "/$defs/root_context/properties/group_state_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/encrypted-envelope.schema.json",
        json_pointer: "/$defs/epoch_content_encryption_context/properties/group_state_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/erasure-receipt.schema.json",
        json_pointer: "/$defs/trigger/oneOf/0/properties/event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-envelope.schema.json",
        json_pointer: "/$defs/external_ref/properties/event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-envelope.schema.json",
        json_pointer: "/allOf/153/then/properties/external_ref/properties/event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-envelope.schema.json",
        json_pointer: "/properties/event_id",
        commitment: PreimageCommitment::EnvelopeOmission,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/agent_action_approve_payload/properties/approved_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/agent_key_authorize_payload/properties/supersedes/items/properties/authorized_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/audit_accessed_payload/properties/late_recovery_original_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/call_state_payload/properties/recording_transition/properties/capture_metadata/properties/recording_start_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/call_state_payload/properties/recording_transition/properties/capture_metadata/properties/recording_stop_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/call_state_payload/properties/transcript_transition/allOf/1/then/properties/capture_metadata/properties/transcript_start_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/call_state_payload/properties/transcript_transition/allOf/1/then/properties/capture_metadata/properties/transcript_stop_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/call_state_payload/properties/transcript_transition/properties/capture_metadata/properties/transcript_start_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/call_state_payload/properties/transcript_transition/properties/capture_metadata/properties/transcript_stop_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/contact_accepted_payload/properties/predecessor_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/contact_accepted_payload/properties/request_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/contact_rejected_payload/properties/predecessor_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/contact_rejected_payload/properties/request_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/contact_requested_payload/properties/predecessor_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/contact_tombstoned_payload/properties/predecessor_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/direct_conversation_bound_payload/properties/initial_exact_pair_group_state_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/member_identity_update_payload/properties/replaces/items/properties/event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/mimi_room_binding_migration_proof/properties/migrating_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/mimi_room_binding_migration_proof/properties/previous_accepted_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/mls_commit_payload/properties/base_group_state_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/mls_genesis_creator_leaf_authority/properties/authorization_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/mls_genesis_payload/allOf/0/properties/governance_binding/properties/base_group_state_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/mls_governance_binding/properties/base_group_state_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/moderation_decision_lift_payload/properties/decision_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/poll_response_head/properties/poll_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/poll_response_head/properties/response_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/reaction_remove_payload/properties/expected_reaction_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/realm_link_payload/properties/counterpart_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/realm_tombstone_payload/properties/replacement_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/sidecar_audience_confirm_payload/properties/genesis_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/sidecar_context_attach_payload/properties/predecessor_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/sidecar_endpoint_confirm_payload/properties/audience_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/sidecar_endpoint_confirm_payload/properties/authorization_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/sidecar_permission_set_payload/properties/agent_join_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/sidecar_permission_set_payload/properties/controller_join_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/event-payload.schema.json",
        json_pointer: "/$defs/space_object_tombstone_payload/properties/replacement_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/key-backup-active-series.schema.json",
        json_pointer: "/properties/signature_proof/properties/device_authorize_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/message.schema.json",
        json_pointer: "/$defs/contact_verification_device/properties/device_authorize_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/message.schema.json",
        json_pointer: "/$defs/message_metadata/properties/sidecar_exchange_ref/properties/request_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/read-cursor.schema.json",
        json_pointer: "/$defs/position/properties/event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/realm-actor.schema.json",
        json_pointer: "/$defs/manager_change_payload/properties/new_registration_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/realm-genesis.schema.json",
        json_pointer: "/properties/genesis_salt",
        commitment: PreimageCommitment::NoEventIdentity,
    },
    PreimageCommitmentField {
        schema_file: "schemas/resource-selector.schema.json",
        json_pointer: "/properties/event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/sidecar-event-exchange-binding.schema.json",
        json_pointer: "/$defs/request_context/properties/source_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/sidecar-event-exchange-binding.schema.json",
        json_pointer: "/properties/coordinator_assignment_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/sidecar-event-exchange-binding.schema.json",
        json_pointer: "/properties/request_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
    PreimageCommitmentField {
        schema_file: "schemas/sidecar-exchange-control.schema.json",
        json_pointer: "/properties/request_event_id",
        commitment: PreimageCommitment::FixedEvent,
    },
];

pub fn preimage_commitment_at(schema_file: &str, json_pointer: &str) -> Option<PreimageCommitment> {
    PREIMAGE_COMMITMENT_FIELDS
        .iter()
        .find(|field| field.schema_file == schema_file && field.json_pointer == json_pointer)
        .map(|field| field.commitment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_commitments_are_unique_and_queryable_by_exact_pointer() {
        for (index, field) in PREIMAGE_COMMITMENT_FIELDS.iter().enumerate() {
            assert_eq!(
                preimage_commitment_at(field.schema_file, field.json_pointer),
                Some(field.commitment)
            );
            assert!(!PREIMAGE_COMMITMENT_FIELDS[..index].iter().any(|earlier| {
                earlier.schema_file == field.schema_file
                    && earlier.json_pointer == field.json_pointer
            }));
        }
        assert_eq!(
            preimage_commitment_at("schemas/event-envelope.schema.json", "/properties/event_id"),
            Some(PreimageCommitment::EnvelopeOmission)
        );
        assert_eq!(
            preimage_commitment_at(
                "schemas/agent-provision.schema.json",
                "/properties/principal_control_realm_id"
            ),
            Some(PreimageCommitment::LaterSubmission)
        );
    }
}
