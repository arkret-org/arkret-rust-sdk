//! Agent endpoint methods on [`Client`].

use arkret_identity::VerifiedSubmission;
use arkret_models_collaboration::agent_operations::{
    AgentControllerView, AgentPage, AgentProjection, AgentProvisionRequestBody,
    AgentProvisionResponseBody, AgentRuntimeSelfView, AgentView, SidecarPage, SidecarView,
};
use arkret_models_collaboration::governance::agent_participation::AgentParticipationResponseBody;
use arkret_models_collaboration::sidecar_operations::{
    SidecarEnsureRequestBody, SidecarEnsureResponseBody,
};
use arkret_models_identity::signer_key_operations::{
    SignerKeyQueryResponseBody, SignerKeysQueryRequestBody,
};
use arkret_wire::{RealmId, ServiceOperationId as Operation};

use crate::request::bind;
use crate::{Client, Error, Result};

impl Client {
    /// `POST /_arkret/self/signer-keys/query`
    /// (`ak.self.signer_keys.read.resolve.v1`).
    ///
    /// One surface for both questions the recipient Station can answer: which
    /// key is currently admitted for a sender, and which key signed one exact
    /// locally accepted historical Event. Device and Agent senders share it, so
    /// a caller no longer has to know which of two operations to reach for.
    /// Selectors carry the independent `verification_mode` and `sender_kind`
    /// discriminators; a resolved historical result additionally requires its
    /// canonical `accepted_at` authorization-effective time.
    ///
    /// The result is not portable evidence and not a reusable current grant: a
    /// `unavailable` answer means only that this Station cannot answer that
    /// selector right now.
    pub async fn signer_keys_query(
        &self,
        request: &SignerKeysQueryRequestBody,
    ) -> Result<SignerKeyQueryResponseBody> {
        request.validate()?;
        let builder = self.operation_request(Operation::SelfSignerKeysReadResolveV1)?;
        let builder = self.canonical_json_body(builder, request)?;
        let outcome: SignerKeyQueryResponseBody = self
            .send_json_limited(
                builder,
                arkret_models_identity::SELF_SIGNER_OUTCOME_MAX_BYTES,
            )
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// `POST /_arkret/self/agents` (`ak.self.agent.command.provision.v1`).
    pub async fn agent_provision(
        &self,
        request: &VerifiedSubmission<AgentProvisionRequestBody>,
    ) -> Result<AgentProvisionResponseBody> {
        self.send_operation(Operation::SelfAgentCommandProvisionV1, request)
            .await
    }

    /// `GET /_arkret/self/agents` (`ak.self.agent.read.list.v1`).
    pub async fn agent_page(&self) -> Result<AgentPage> {
        self.agent_page_after(None, None).await
    }

    pub async fn agent_page_after(
        &self,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<AgentPage> {
        let builder = self
            .operation_request(Operation::SelfAgentReadListV1)?
            .query(&[("cursor", cursor)])
            .query(&[("limit", limit)]);
        let page: AgentPage = self.send_json(builder).await?;
        page.validate()?;
        Ok(page)
    }

    /// Read all pages for a caller that needs the complete set of owned Agents.
    pub async fn agent_list(&self) -> Result<Vec<AgentProjection>> {
        let mut page = self.agent_page().await?;
        let mut agents = std::mem::take(&mut page.agents);
        let mut seen = std::collections::BTreeSet::new();
        while let Some(cursor) = page.next_cursor {
            if !seen.insert(cursor.clone()) {
                return Err(Error::Protocol(
                    "Agent listing repeated a continuation".to_owned(),
                ));
            }
            page = self.agent_page_after(Some(&cursor), None).await?;
            agents.append(&mut page.agents);
        }
        Ok(agents)
    }

    /// `GET /_arkret/self/agents/{agent_id}`
    /// (`ak.self.agent.resource.get.v1`).
    pub async fn agent_get(&self, agent_id: &str) -> Result<AgentView> {
        let path = bind(
            Operation::SelfAgentResourceGetV1,
            agent_path_component(agent_id)?,
        )?;
        // The controller GET has a mandatory projection discriminator and
        // key state. Decode that closed branch before projecting for callers.
        let view: AgentControllerView = self.get_operation(path).await?;
        if view.agent.agent_id.as_str() != agent_id
            || view.key_state.agent_id != view.agent.agent_id
        {
            return Err(Error::Protocol(
                "Agent controller projection differs from requested Agent".to_owned(),
            ));
        }
        Ok(AgentView {
            agent: view.agent,
            grants: view.grants,
            key_state: Some(*view.key_state),
        })
    }

    /// Read the closed runtime_self projection using the current Agent session.
    pub async fn agent_runtime_self(&self, agent_id: &str) -> Result<AgentRuntimeSelfView> {
        let path = bind(
            Operation::SelfAgentResourceGetV1,
            agent_path_component(agent_id)?,
        )?;
        let view: AgentRuntimeSelfView = self.get_operation(path).await?;
        let signer = &view.current_signer_evidence.authenticated_signer_evidence;
        if view.agent_account_id.principal_id.as_str() != agent_id
            || signer.subject_id.as_str() != agent_id
            || signer.verification_method != view.verification_method
            || view
                .current_signer_evidence
                .validate_against(&view.signer_resolution_evidence_ref)
                .is_err()
        {
            return Err(Error::Protocol(
                "Agent runtime projection differs from its signer evidence".to_owned(),
            ));
        }
        Ok(view)
    }

    /// `GET /_arkret/self/agents/{agent_id}/participation`
    /// (`ak.self.agent.participation.resource.get.v1`).
    ///
    /// To change the selection, submit a controller-signed
    /// `ak.agent.participation.set` with [`Self::submit_actor_private_event`].
    pub async fn agent_participation_get(
        &self,
        agent_id: &str,
    ) -> Result<AgentParticipationResponseBody> {
        let path = bind(
            Operation::SelfAgentParticipationResourceGetV1,
            agent_path_component(agent_id)?,
        )?;
        self.get_operation(path).await
    }

    /// `POST /_arkret/self/sidecars/ensure`
    /// (`ak.self.sidecar.command.ensure.v1`).
    pub async fn sidecar_ensure(
        &self,
        request: &VerifiedSubmission<SidecarEnsureRequestBody>,
    ) -> Result<SidecarEnsureResponseBody> {
        self.send_operation(Operation::SelfSidecarCommandEnsureV1, request)
            .await
    }

    /// `GET /_arkret/self/sidecars/{realm_id}`
    /// (`ak.self.sidecar.resource.get.v1`).
    pub async fn sidecar_get(&self, realm_id: &RealmId) -> Result<SidecarView> {
        self.get_operation(bind(Operation::SelfSidecarResourceGetV1, realm_id)?)
            .await
    }

    /// `GET /_arkret/self/sidecars`
    /// (`ak.self.sidecar.read.list.v1`).
    pub async fn sidecar_page(
        &self,
        source_realm_id: Option<&RealmId>,
        query: &arkret_wire::cursor::PageQuery,
    ) -> Result<SidecarPage> {
        query.validate(100)?;
        let mut builder = self
            .operation_request(Operation::SelfSidecarReadListV1)?
            .query(query);
        if let Some(source_realm_id) = source_realm_id {
            builder = builder.query(&[("source_realm_id", source_realm_id.as_str())]);
        }
        let page: SidecarPage = self.send_json(builder).await?;
        page.validate()?;
        Ok(page)
    }
}

fn agent_path_component(value: &str) -> Result<String> {
    if value.trim().is_empty() || value == "." || value == ".." {
        return Err(Error::Protocol(
            "agent path component must not be empty or relative".to_owned(),
        ));
    }
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn agent_path_component_percent_encodes_did_and_grant_id() {
        assert_eq!(
            agent_path_component("did:web:agent.example/user").unwrap(),
            "did%3Aweb%3Aagent.example%2Fuser"
        );
        assert_eq!(
            agent_path_component("ak:grant:ARF6inGTAigpVRHdDKO3YiWYHn3tJycH9CnluHfVxh20").unwrap(),
            "ak%3Agrant%3AARF6inGTAigpVRHdDKO3YiWYHn3tJycH9CnluHfVxh20"
        );
    }

    #[test]
    fn agent_path_component_rejects_empty_and_relative_segments() {
        assert!(agent_path_component("").is_err());
        assert!(agent_path_component(".").is_err());
        assert!(agent_path_component("..").is_err());
    }

    #[test]
    fn agent_list_requires_agents_and_has_more() {
        let error = serde_json::from_value::<AgentPage>(serde_json::json!({
            "items": [{
                "agent_id": "ak:did_core:web:agents.example:summary",
                "display_name": "Summary",
                "slug": "summary",
                "status": "active"
            }],
            "has_more": false
        }))
        .unwrap_err();

        assert!(error.to_string().contains("agents"));

        let error = serde_json::from_value::<AgentPage>(serde_json::json!({
            "agents": []
        }))
        .unwrap_err();

        assert!(error.to_string().contains("has_more"));
    }

    #[test]
    fn formal_historical_signer_key_response_decodes_for_the_client() {
        let outcome: SignerKeyQueryResponseBody = serde_json::from_value(json!({
            "request_id": "ak:request:01904100-0000-7000-8000-000000000001",
            "stream_ref": {"kind":"realm","realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
            "recipient_account_id": {
                "principal_id": "ak:did_core:web:recipient.example",
                "station_id": "ak:did_core:web:station.example"
            },
            "resolutions": [{
                "selector": {
                    "verification_mode": "historical_event",
                    "sender_kind": "agent",
                    "actor": {
                        "kind": "account",
                        "account_id": {
                            "principal_id": "ak:did_core:web:agent.example",
                            "station_id": "ak:did_core:web:station.example"
                        }
                    },
                    "verification_method": "did:web:agent.example#runtime-1",
                    "committed_event_ref": {
                        "event_id": "ak:event:ARTzU1T6HTPffn8VGBicK6XWx4KIC4PXvv0NX-EMSj4G",
                        "commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
                        "stream_ref": {
                            "kind": "realm",
                            "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
                        },
                        "stream_position": 12
                    }
                },
                "status": "resolved",
                "key": {
                    "public_key_base64url": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "authorization_ref": {
                        "event_id": "ak:event:Aao964Xuq1Q7PmnLt9I97ih00Qs2N6qMkBgKgYCvUFFe",
                        "commit_id": "ak:stream_commit:AdA0TA9zF1BPiudM7qe4WqKZLjMn0r7--gKAHqstAWDZ",
                        "stream_ref": {
                            "kind": "realm",
                            "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
                        },
                        "stream_position": 7
                    },
                    "revision": {
                        "commit_id": "ak:stream_commit:AQPhm6Di_JMyu-JM932ww_EvyQU0dIIEO2ykFmYb9nD5",
                        "stream_position": 15
                    },
                    "governance_generation": "4"
                },
                "accepted_at": "2026-09-20T00:00:00.000Z"
            }]
        }))
        .expect("the formal Station response must decode before endpoint validation");

        assert_eq!(outcome.resolutions.len(), 1);
        assert!(outcome.resolutions[0].selector().is_historical());
        assert!(outcome.resolutions[0].accepted_at().is_some());

        let request = SignerKeysQueryRequestBody {
            request_id: outcome.request_id.clone(),
            stream_ref: outcome.stream_ref.clone(),
            recipient_account_id: outcome.recipient_account_id.clone(),
            recipient_actor_id: outcome.recipient_actor_id.clone(),
            queries: vec![outcome.resolutions[0].selector().clone()],
        };
        outcome
            .validate_for_request(&request)
            .expect("the HTTP client must accept the schema-valid response for its exact request");
    }
}
