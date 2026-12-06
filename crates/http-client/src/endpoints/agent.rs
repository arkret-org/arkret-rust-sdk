//! Agent endpoint methods on [`Client`].

use arkret_identity::VerifiedSubmission;
use arkret_models_collaboration::agent_operations::{
    AgentKeyPairRequestBody, AgentKeyPairResponseBody, AgentPage, AgentProjection,
    AgentProvisionRequestBody, AgentProvisionResponseBody, AgentRenewPairingRequestBody,
    AgentRenewPairingResponseBody, AgentSidecarPage, AgentSidecarView, AgentView,
};
use arkret_models_collaboration::governance::agent_participation::{
    AgentParticipationResponseBody, ParticipationReplaceRequestBody,
};
use arkret_models_collaboration::sidecar_operations::{
    SidecarEnsureRequestBody, SidecarEnsureResponseBody,
};
use arkret_models_identity::signer_key_operations::{
    SignerKeyQueryResponseBody, SignerKeysQueryRequestBody,
};
use arkret_wire::{RealmId, SidecarId};
use reqwest::Method;

use crate::{Client, ClientRequestOptions, Error, Result};

const AGENT_KEY_PAIR_PATH: &str = "/_arkret/gate/account/agent-key-pair";
const AGENTS_PATH: &str = "/_arkret/self/agents";
const SIGNER_KEYS_QUERY_PATH: &str = "/_arkret/self/signer-keys/query";
const AGENT_SIDECARS_PATH: &str = "/_arkret/self/agent-sidecars";
const AGENT_SIDECAR_ENSURE_PATH: &str = "/_arkret/self/agent-sidecars:ensure";

impl Client {
    pub async fn resolve_agent_pairing(
        &self,
        request: &arkret_models_collaboration::agent_operations::AgentPairingResolveRequestBody,
    ) -> Result<arkret_models_collaboration::agent_operations::AgentPairingBootstrap> {
        let builder = self.canonical_json_body(
            self.public_request(Method::POST, "/_arkret/open/agent-pairing/resolve")?,
            request,
        )?;
        self.send_json(builder).await
    }

    pub async fn request_agent_runtime_approval(
        &self,
        request: &arkret_models_collaboration::agent_scope::AgentRuntimeApprovalRequestBody,
    ) -> Result<arkret_models_collaboration::agent_operations::AgentRuntimeApprovalResponseBody>
    {
        request.validate()?;
        let builder = self.canonical_json_body(
            self.public_request(
                Method::POST,
                "/_arkret/open/agent-pairing/runtime-key-requests",
            )?,
            request,
        )?;
        self.send_json(builder).await
    }

    pub async fn agent_runtime_approval_status(
        &self,
        request: &arkret_models_collaboration::agent_operations::AgentRuntimeApprovalStatusRequestBody,
    ) -> Result<arkret_models_collaboration::agent_operations::AgentRuntimeApprovalStatusResponseBody>
    {
        let builder = self.canonical_json_body(
            self.public_request(
                Method::POST,
                "/_arkret/open/agent-pairing/runtime-key-requests/status",
            )?,
            request,
        )?;
        let outcome: arkret_models_collaboration::agent_operations::AgentRuntimeApprovalStatusResponseBody = self.send_json(builder).await?;
        outcome.validate_signer_evidence_delivery()?;
        Ok(outcome)
    }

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
        let builder = self.request(Method::POST, SIGNER_KEYS_QUERY_PATH)?;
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

    /// `POST /_arkret/gate/account/agent-key-pair`
    /// (`ak.gate.account.command.pair_agent_key.v1`).
    pub async fn agent_key_pair(
        &self,
        request: &VerifiedSubmission<AgentKeyPairRequestBody>,
    ) -> Result<AgentKeyPairResponseBody> {
        let builder = self.request(Method::POST, AGENT_KEY_PAIR_PATH)?.header(
            "Idempotency-Key",
            request.authorize_event.event.event_id.as_str(),
        );
        let builder = self.canonical_json_body(builder, request)?;
        self.send_json(builder).await
    }

    /// `POST /_arkret/self/agents` (`ak.self.agent.command.provision.v1`).
    pub async fn agent_provision(
        &self,
        request: &VerifiedSubmission<AgentProvisionRequestBody>,
    ) -> Result<AgentProvisionResponseBody> {
        self.post(AGENTS_PATH, request).await
    }

    /// `POST /_arkret/self/agents/{agent_id}/renew-pairing`
    /// (`ak.self.agent.command.renew_pairing.v1`).
    pub async fn agent_renew_pairing(
        &self,
        agent_id: &str,
        request: &AgentRenewPairingRequestBody,
    ) -> Result<AgentRenewPairingResponseBody> {
        let mut nonce = [0_u8; 24];
        getrandom::fill(&mut nonce).map_err(|error| Error::Protocol(error.to_string()))?;
        let key = arkret_canonical::base64url_encode(nonce);
        self.agent_renew_pairing_with_key(agent_id, request, &key)
            .await
    }

    /// Reuse the same key when recovering a renewal response across invocations.
    pub async fn agent_renew_pairing_with_key(
        &self,
        agent_id: &str,
        request: &AgentRenewPairingRequestBody,
        idempotency_key: &str,
    ) -> Result<AgentRenewPairingResponseBody> {
        let path = format!(
            "{}/{}/renew-pairing",
            AGENTS_PATH,
            agent_path_component(agent_id)?
        );
        let options = ClientRequestOptions::new().idempotency_key(idempotency_key);
        self.post_with_options(&path, request, &options).await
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
            .request(Method::GET, AGENTS_PATH)?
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
        let path = format!("{}/{}", AGENTS_PATH, agent_path_component(agent_id)?);
        self.get(&path).await
    }

    /// `GET /_arkret/self/agents/{agent_id}/participation`
    /// (`ak.self.agent.participation.resource.get.v1`).
    pub async fn agent_participation_get(
        &self,
        agent_id: &str,
    ) -> Result<AgentParticipationResponseBody> {
        let path = format!(
            "{}/{}/participation",
            AGENTS_PATH,
            agent_path_component(agent_id)?
        );
        self.get(&path).await
    }

    /// `PUT /_arkret/self/agents/{agent_id}/participation`
    /// (`ak.self.agent.participation.resource.replace.v1`).
    pub async fn agent_participation_replace(
        &self,
        agent_id: &str,
        request: &ParticipationReplaceRequestBody,
    ) -> Result<AgentParticipationResponseBody> {
        let path = format!(
            "{}/{}/participation",
            AGENTS_PATH,
            agent_path_component(agent_id)?
        );
        self.put(&path, request).await
    }

    /// `POST /_arkret/self/agent-sidecars:ensure`
    /// (`ak.self.agent.sidecar.command.ensure.v1`).
    pub async fn agent_sidecar_ensure(
        &self,
        request: &VerifiedSubmission<SidecarEnsureRequestBody>,
    ) -> Result<SidecarEnsureResponseBody> {
        self.post(AGENT_SIDECAR_ENSURE_PATH, request).await
    }

    /// `GET /_arkret/self/agent-sidecars/{sidecar_id}`
    /// (`ak.self.agent.sidecar.resource.get.v1`).
    pub async fn agent_sidecar_get(&self, sidecar_id: &SidecarId) -> Result<AgentSidecarView> {
        self.get(&format!("{AGENT_SIDECARS_PATH}/{sidecar_id}"))
            .await
    }

    /// `GET /_arkret/self/agent-sidecars`
    /// (`ak.self.agent.sidecar.read.list.v1`).
    pub async fn agent_sidecar_page(
        &self,
        realm_id: Option<&RealmId>,
        query: &arkret_wire::cursor::PageQuery,
    ) -> Result<AgentSidecarPage> {
        query.validate(100)?;
        let mut builder = self.request(Method::GET, AGENT_SIDECARS_PATH)?.query(query);
        if let Some(realm_id) = realm_id {
            builder = builder.query(&[("realm_id", realm_id.as_str())]);
        }
        let page: AgentSidecarPage = self.send_json(builder).await?;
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
            "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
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
                        "commit_id": "ak:realm_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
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
                        "commit_id": "ak:realm_commit:AdA0TA9zF1BPiudM7qe4WqKZLjMn0r7--gKAHqstAWDZ",
                        "stream_ref": {
                            "kind": "realm",
                            "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
                        },
                        "stream_position": 7
                    },
                    "revision": {
                        "commit_id": "ak:realm_commit:AQPhm6Di_JMyu-JM932ww_EvyQU0dIIEO2ykFmYb9nD5",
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
            realm_id: outcome.realm_id.clone(),
            recipient_account_id: outcome.recipient_account_id.clone(),
            recipient_actor_id: outcome.recipient_actor_id.clone(),
            queries: vec![outcome.resolutions[0].selector().clone()],
        };
        outcome
            .validate_for_request(&request)
            .expect("the HTTP client must accept the schema-valid response for its exact request");
    }
}
