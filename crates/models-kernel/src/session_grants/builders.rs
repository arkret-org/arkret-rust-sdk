//! Strongly typed session-grant request builders.
//!
//! Human issuance is account-handoff + accepted-device proof only. Agent
//! issuance remains an explicitly scoped runtime-key-signed branch.

use arkret_canonical::Timestamp;
use arkret_wire::{DeviceId, DidCoreId, DidUrl, EventId, NonEmptyString, SessionGrantSecret};

use super::{
    AcceptedDeviceIssuePossessionProof, AcceptedDeviceRefreshPossessionProof,
    AgentSessionGrantProofInput, AgentSessionGrantSigningInput, AgentSessionGrantTarget,
    HumanSessionGrantRefreshRequestBody, HumanSessionGrantRequestBody,
    RequestedAgentSessionGrantScope, SessionGrantRefreshRequestBody, SessionGrantRequestBody,
};

pub fn human_session_grant_request(
    accepted_device_possession_proof: AcceptedDeviceIssuePossessionProof,
) -> arkret_wire::Result<SessionGrantRequestBody> {
    let request = HumanSessionGrantRequestBody {
        accepted_device_possession_proof,
    };
    request.validate()?;
    Ok(SessionGrantRequestBody::Human(request))
}

pub fn human_session_grant_refresh_request(
    predecessor_session_grant: &SessionGrantSecret,
    audience_id: Option<DidCoreId>,
    device_id: DeviceId,
    accepted_device_possession_proof: AcceptedDeviceRefreshPossessionProof,
) -> arkret_wire::Result<SessionGrantRefreshRequestBody> {
    let request = HumanSessionGrantRefreshRequestBody {
        audience_id,
        device_id,
        accepted_device_possession_proof,
    };
    request.validate(predecessor_session_grant)?;
    Ok(SessionGrantRefreshRequestBody::Human(request))
}

#[allow(clippy::too_many_arguments)]
pub fn agent_key_proof_session_grant_request(
    agent_account_id: arkret_wire::AccountId,
    requested_scope: Vec<String>,
    agent_key_authorization_ref: EventId,
    agent_scope_request: RequestedAgentSessionGrantScope,
    target: AgentSessionGrantTarget,
    verification_method: DidUrl,
    challenge: impl Into<String>,
    audience_id: DidCoreId,
    issued_at: Timestamp,
    expires_at: Timestamp,
    signature: impl Into<String>,
) -> arkret_wire::Result<SessionGrantRequestBody> {
    let request = AgentSessionGrantSigningInput::new(
        agent_account_id,
        requested_scope,
        agent_key_authorization_ref,
        agent_scope_request,
        target,
        AgentSessionGrantProofInput {
            challenge: challenge.into(),
            audience_id,
            issued_at,
            expires_at,
            verification_method,
        },
    )?;
    let signature = NonEmptyString::new(signature.into())
        .map_err(|reason| arkret_wire::WireError::Protocol(reason.to_owned()))?;
    request.attach_signature(signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_agent_scope_is_rejected() {
        let error = agent_key_proof_session_grant_request(
            arkret_wire::AccountId::new(
                DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
                DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            ),
            Vec::new(),
            EventId::new("ak:event:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g").unwrap(),
            RequestedAgentSessionGrantScope {
                realm_ids: Vec::new(),
                strand_ids: Vec::new(),
                track_names: Vec::new(),
            },
            AgentSessionGrantTarget {
                holder_jkt: "A".repeat(43),
                issuer_id: DidCoreId::new("ak:did_core:web:station.example").unwrap(),
                canonical_target_uri: "https://station.example/session-grants".to_owned(),
            },
            DidUrl::new("did:web:agent.example#runtime-key-1").unwrap(),
            "AAECAwQFBgcICQoLDA0ODw",
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            "2026-08-08T12:00:00.000Z".parse().unwrap(),
            "2026-08-08T12:05:00.000Z".parse().unwrap(),
            "signature",
        )
        .unwrap_err();
        assert!(error.to_string().contains("requested_scope"));
    }

    #[test]
    fn human_wire_rejects_agent_requested_scope() {
        let value = serde_json::json!({
            "request_id": "ak:request:01970000-0000-7000-8000-000000000021",
            "principal_id": "ak:did_core:web:alice.example",
            "device_id": "ak:device:01904100-0000-7000-8000-000000000001",
            "audience_id": "ak:did_core:web:service.example",
            "requested_scope": ["ak.self.account.read.viewer.v1"],
            "accepted_device_possession_proof": {}
        });
        assert!(serde_json::from_value::<SessionGrantRequestBody>(value).is_err());
    }
}
