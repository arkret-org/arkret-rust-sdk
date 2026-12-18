//! Realm-local Agent interaction mode; capability and participation stay independent.
use arkret_wire::{AccountId, CurrentRevision, StreamCommitId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum AgentInteractionMode {
    Private,
    Public,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum AgentInteractionSelectorKind {
    #[serde(rename = "agent_interaction")]
    AgentInteraction,
}

impl AgentInteractionExactCurrentSelector {
    pub fn new(agent_account_id: AccountId) -> Self {
        Self {
            kind: AgentInteractionSelectorKind::AgentInteraction,
            agent_account_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    #[test]
    fn closed_mode_payload_rejects_null_partial_and_extra_authority() {
        let account = json!({"principal_id":"ak:did_core:web:agent.example", "station_id":"ak:did_core:web:station.example"});
        let value = json!({"agent_account_id":account, "interaction_mode":"public"});
        assert!(serde_json::from_value::<AgentInteractionSetPayload>(value.clone()).is_ok());
        for (key, field) in [
            ("expected_revision", serde_json::Value::Null),
            ("expected_commit_id", serde_json::Value::Null),
            ("interaction_mode", json!("unknown")),
            ("scope_ref", json!({})),
            ("controller_account_id", account),
            (
                "agent_account_id",
                json!({"principal_id":"ak:did_core:web:agent.example"}),
            ),
        ] {
            let mut bad = value.clone();
            bad[key] = field;
            assert!(serde_json::from_value::<AgentInteractionSetPayload>(bad).is_err());
        }
        let mut present = value;
        present["expected_commit_id"] = json!(StreamCommitId::from_digest([41; 32]));
        assert!(serde_json::from_value::<AgentInteractionSetPayload>(present.clone()).is_ok());
        present["expected_commit_id"] =
            json!({"commit_id":StreamCommitId::from_digest([41;32]),"stream_position":3});
        assert!(serde_json::from_value::<AgentInteractionSetPayload>(present).is_err());
    }
}

include!("generated/agent_interaction_contracts.rs");
