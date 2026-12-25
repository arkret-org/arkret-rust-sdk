//! Agent Event materialization.

use arkret_canonical::Timestamp;
use arkret_models_collaboration::events_payloads::agent::{
    AgentDeactivatePayload, AgentKeyAuthorizePayload, AgentKeyRevokePayload, AgentPausePayload,
    AgentResumePayload,
};
pub use arkret_models_identity::AgentLifecycleState;
use arkret_wire::{ActorId, EventId, ScopeRef, event_spec};

use crate::{EventIntent, EventSpec, Result, TypedEventDraft};

/// Draft a controller-executed `ak.agent.key.authorize`. The current Station
/// assigns authority-stream position only after the producer Event is signed.
pub fn build_agent_key_authorize_intent(
    payload: &AgentKeyAuthorizePayload,
    scope_ref: ScopeRef,
    agent_actor_id: ActorId,
    controller_actor_id: ActorId,
    pcr_genesis_event_id: EventId,
    created_at: Timestamp,
) -> Result<EventIntent> {
    TypedEventDraft::<event_spec::AgentKeyAuthorize>::new(
        scope_ref,
        agent_actor_id,
        payload.clone(),
    )?
    .with_executed_by(controller_actor_id)
    .with_authorization_ref(pcr_genesis_event_id.into())
    .into_intent(created_at)
}

pub fn build_agent_key_revoke_intent(
    payload: &AgentKeyRevokePayload,
    scope_ref: ScopeRef,
    agent_actor_id: ActorId,
    controller_actor_id: ActorId,
    pcr_genesis_event_id: EventId,
    created_at: Timestamp,
) -> Result<EventIntent> {
    TypedEventDraft::<event_spec::AgentKeyRevoke>::new(scope_ref, agent_actor_id, payload.clone())?
        .with_executed_by(controller_actor_id)
        .with_authorization_ref(pcr_genesis_event_id.into())
        .into_intent(created_at)
}

struct AgentLifecycleEventInput<P> {
    payload: P,
    agent_actor_id: ActorId,
    controller_actor_id: ActorId,
    principal_control_scope_ref: ScopeRef,
    pcr_genesis_event_id: EventId,
    status_changed_at: Timestamp,
}

fn build_agent_lifecycle_intent<K: EventSpec>(
    input: AgentLifecycleEventInput<K::Payload>,
) -> Result<EventIntent> {
    if input.agent_actor_id.as_account_id().is_none() {
        return Err(crate::EventDraftError::Protocol(
            "Agent lifecycle Events require a complete Account ActorId".to_owned(),
        ));
    }
    TypedEventDraft::<K>::new(
        input.principal_control_scope_ref,
        input.agent_actor_id,
        input.payload,
    )?
    .with_executed_by(input.controller_actor_id)
    .with_authorization_ref(input.pcr_genesis_event_id.into())
    .into_intent(input.status_changed_at)
}

#[allow(clippy::too_many_arguments)]
pub fn build_agent_pause_intent(
    agent_actor_id: ActorId,
    controller_actor_id: ActorId,
    principal_control_scope_ref: ScopeRef,
    pcr_genesis_event_id: EventId,
    expected_commit_id: arkret_wire::StreamCommitId,
    reason: Option<arkret_wire::AuditReasonText>,
    status_changed_at: Timestamp,
) -> Result<EventIntent> {
    let payload = AgentPausePayload {
        expected_commit_id,
        status_changed_at,
        reason,
    };
    build_agent_lifecycle_intent::<event_spec::AgentPause>(AgentLifecycleEventInput {
        payload,
        agent_actor_id,
        controller_actor_id,
        principal_control_scope_ref,
        pcr_genesis_event_id,
        status_changed_at,
    })
}

pub fn build_agent_resume_intent(
    agent_actor_id: ActorId,
    controller_actor_id: ActorId,
    principal_control_scope_ref: ScopeRef,
    pcr_genesis_event_id: EventId,
    expected_commit_id: arkret_wire::StreamCommitId,
    status_changed_at: Timestamp,
) -> Result<EventIntent> {
    let payload = AgentResumePayload {
        expected_commit_id,
        status_changed_at,
        reason: None,
    };
    build_agent_lifecycle_intent::<event_spec::AgentResume>(AgentLifecycleEventInput {
        payload,
        agent_actor_id,
        controller_actor_id,
        principal_control_scope_ref,
        pcr_genesis_event_id,
        status_changed_at,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn build_agent_deactivate_intent(
    agent_actor_id: ActorId,
    controller_actor_id: ActorId,
    principal_control_scope_ref: ScopeRef,
    pcr_genesis_event_id: EventId,
    expected_commit_id: arkret_wire::StreamCommitId,
    expected_status: AgentLifecycleState,
    reason: Option<arkret_wire::AuditReasonText>,
    status_changed_at: Timestamp,
) -> Result<EventIntent> {
    let expected_status = match expected_status {
        AgentLifecycleState::Active => "active",
        AgentLifecycleState::Paused => "paused",
        AgentLifecycleState::Deactivated => {
            return Err(crate::EventDraftError::Protocol(
                "cannot author an Agent deactivation from terminal deactivated state".to_owned(),
            ));
        }
    };
    let payload = AgentDeactivatePayload {
        expected_commit_id,
        expected_status: expected_status.to_owned(),
        status_changed_at,
        reason,
    };
    build_agent_lifecycle_intent::<event_spec::AgentDeactivate>(AgentLifecycleEventInput {
        payload,
        agent_actor_id,
        controller_actor_id,
        principal_control_scope_ref,
        pcr_genesis_event_id,
        status_changed_at,
    })
}
