//! Agent endpoint methods on [`Client`].

use arkret_identity::VerifiedSubmission;
use arkret_models_collaboration::agent_operations::{
    AgentControllerView, AgentPage, AgentProjection, AgentProvisionComplete,
    AgentProvisionRequestBody, AgentProvisionResponseBody, AgentRuntimeConnectionConfig,
    AgentRuntimeSelfView, AgentRuntimeTargetConfig, AgentView, SidecarPage, SidecarView,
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
        view.key_state.validate_signer_evidence_delivery()?;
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

    async fn read_runtime_projection(&self, agent_id: &str) -> Result<AgentRuntimeSelfView> {
        let path = bind(
            Operation::SelfAgentResourceGetV1,
            agent_path_component(agent_id)?,
        )?;
        self.get_operation(path).await
    }

    /// Read the wire projection only. First use requires
    /// [`Self::verified_agent_runtime_self`] and durable installation of its result.
    pub async fn agent_runtime_self(&self, agent_id: &str) -> Result<AgentRuntimeSelfView> {
        let view = self.read_runtime_projection(agent_id).await?;
        let signer = &view.current_signer_evidence.authenticated_signer_evidence;
        if view.agent_account_id.principal_id.as_str() != agent_id
            || signer.signer_kind != arkret_models_identity::AuthenticatedSignerKind::Agent
            || signer.subject_id.as_str() != agent_id
            || signer.verification_method != view.verification_method
            || view
                .current_signer_evidence
                .validate_against(&view.current_signer_evidence.signer_resolution_evidence_ref)
                .is_err()
        {
            return Err(Error::Protocol(
                "Agent runtime projection differs from its signer evidence".to_owned(),
            ));
        }
        Ok(view)
    }

    /// Prepare the controller's local delivery from its completed provision
    /// receipt and the host's previously accepted Station binding.
    pub fn agent_runtime_target(
        station: &arkret_models_discovery::StationConnectionBinding,
        receipt: &AgentProvisionComplete,
    ) -> Result<AgentRuntimeTargetConfig> {
        let target = AgentRuntimeTargetConfig::from_provision(receipt)?;
        require_agent_station(&url::Url::parse(&station.base_url)?, station, &target)?;
        Ok(target)
    }

    /// Verify the compact self projection in the current holder-bound Agent
    /// session. The Station pin and five-field target must already be trusted;
    /// the connection cannot establish either one. The caller must discard any
    /// result if the credential epoch changed before durable installation.
    pub async fn verified_agent_runtime_self(
        &self,
        station: &arkret_models_discovery::StationConnectionBinding,
        target: &AgentRuntimeTargetConfig,
        connection: &AgentRuntimeConnectionConfig,
        local_key: &[u8; 32],
    ) -> Result<AgentRuntimeSelfView> {
        connection.require_target(target)?;
        require_agent_station(self.base_url(), station, target)?;
        let view = self
            .read_runtime_projection(target.agent_account_id.principal_id.as_str())
            .await?;
        require_runtime_key(&view, connection, local_key)?;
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

fn require_agent_station(
    base: &url::Url,
    station: &arkret_models_discovery::StationConnectionBinding,
    target: &AgentRuntimeTargetConfig,
) -> Result<()> {
    let authority = station
        .authentication_metadata
        .account_authority
        .as_ref()
        .ok_or_else(|| {
            Error::Protocol("Agent target lacks an accepted Account Authority".into())
        })?;
    let auth = url::Url::parse(&target.auth_base_url)?;
    arkret_models_discovery::validate_connection_url(base, false)?;
    arkret_models_discovery::validate_connection_url(&auth, false)?;
    fn deployment_base(value: &str) -> &str {
        value.strip_suffix('/').unwrap_or(value)
    }
    let deployment = deployment_base(&target.auth_base_url);
    let expected = format!("{deployment}{}", Client::account_gate_path()?);
    let advertised = deployment_base(&authority.gate_account_base_url);
    if base.as_str() != station.base_url
        || deployment_base(&target.station_base_url) != deployment_base(&station.base_url)
        || station.service_id != target.agent_account_id.station_id
        || station.service_id != target.controller_account_id.station_id
        || auth.origin().ascii_serialization() != authority.origin.as_str()
        || advertised != expected
    {
        return Err(Error::Protocol(
            "Agent target changed the accepted deployment".into(),
        ));
    }
    Ok(())
}

fn require_runtime_key(
    view: &AgentRuntimeSelfView,
    connection: &AgentRuntimeConnectionConfig,
    local_key: &[u8; 32],
) -> Result<()> {
    let root = &view.current_signer_evidence.authenticated_signer_evidence;
    root.validate()?;
    let jwk: arkret_signatures::jwk::JsonWebKey =
        serde_json::from_value(serde_json::to_value(&root.public_key_jwk)?)?;
    let raw = jwk
        .ed25519_x_for_verification()
        .and_then(|x| arkret_canonical::base64url_decode(x.as_str()).ok());
    if view.agent_account_id != connection.agent_account_id
        || view.principal_control_realm_id != connection.principal_control_realm_id
        || view.verification_method != connection.verification_method
        || view.authorized_event_ref != connection.authorized_event_ref
        || root.authority_commit_id != connection.authority_commit_id
        || root.signer_kind != arkret_models_identity::AuthenticatedSignerKind::Agent
        || root.subject_id != connection.agent_account_id.principal_id
        || root.verification_method != connection.verification_method
        || jwk
            .kid()
            .is_some_and(|kid| kid.as_str() != connection.verification_method.as_str())
        || !root.matches_ref(&view.current_signer_evidence.signer_resolution_evidence_ref)?
        || raw.as_deref() != Some(local_key.as_slice())
    {
        return Err(Error::Protocol(
            "Agent runtime authorization differs from the bound key".into(),
        ));
    }
    Ok(())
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
    fn runtime_connection_binds_both_deliveries_and_the_local_key() {
        let agent = "z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG";
        let station_id = "ak:did_core:web:station.example";
        let target_json = json!({
            "station_base_url": "https://station.example/a/",
            "auth_base_url": "https://account.example/b/",
            "agent_account_id": {"principal_id":format!("ak:did_core:key:{agent}"),"station_id":station_id},
            "controller_account_id": {"principal_id":"ak:did_core:web:owner.example","station_id":station_id},
            "principal_control_realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
        });
        let target: AgentRuntimeTargetConfig = serde_json::from_value(target_json.clone()).unwrap();
        let mut delivery = target_json.clone();
        delivery["verification_method"] = json!(format!("did:key:{agent}#runtime"));
        delivery["authorized_event_ref"] =
            json!("ak:event:ARTzU1T6HTPffn8VGBicK6XWx4KIC4PXvv0NX-EMSj4G");
        delivery["authority_commit_id"] = json!(arkret_wire::StreamCommitId::from_digest([7; 32]));
        let connection: AgentRuntimeConnectionConfig =
            serde_json::from_value(delivery.clone()).unwrap();
        connection.require_target(&target).unwrap();
        assert!(serde_json::from_value::<AgentRuntimeTargetConfig>(delivery.clone()).is_err());
        assert!(serde_json::from_value::<AgentRuntimeConnectionConfig>(target_json).is_err());
        let mut redirected = connection.clone();
        redirected.auth_base_url = "https://account.example/other/".into();
        assert!(redirected.require_target(&target).is_err());
        redirected = connection.clone();
        redirected.verification_method =
            arkret_wire::DidUrl::new(format!("did:key:{agent}#{agent}")).unwrap();
        assert!(redirected.require_target(&target).is_err());
        let mut station = arkret_models_discovery::ServiceDescribe::development(
            arkret_wire::Did::new("did:web:station.example").unwrap(),
            arkret_wire::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
            arkret_wire::ServiceKind::Station,
            vec![],
            vec![arkret_models_discovery::TransportBinding::HttpJson {
                base_url: target.station_base_url.clone(),
                extension_profile_required: (),
            }],
        );
        station.authentication_metadata.account_authority =
            Some(arkret_models_discovery::AccountAuthority {
                origin: arkret_wire::WebOrigin::new("https://account.example").unwrap(),
                gate_account_base_url: "https://account.example/b/_arkret/gate/account/".into(),
                extra: Default::default(),
            });
        let base = url::Url::parse(&target.station_base_url).unwrap();
        let mut pin = arkret_models_discovery::StationConnectionBinding {
            base_url: base.to_string(),
            service_id: target.agent_account_id.station_id.clone(),
            authentication_metadata: station.authentication_metadata,
            trust_domain: station.trust_domain,
        };
        require_agent_station(&base, &pin, &target).unwrap();
        let mut deployment = target.clone();
        deployment.station_base_url = "https://station.example/a".into();
        require_agent_station(&base, &pin, &deployment).unwrap();
        deployment.station_base_url = "https://station.example/other".into();
        assert!(require_agent_station(&base, &pin, &deployment).is_err());
        pin.authentication_metadata
            .account_authority
            .as_mut()
            .unwrap()
            .gate_account_base_url = "https://account.example/a/_arkret/gate/account".to_owned();
        assert!(require_agent_station(&base, &pin, &target).is_err());

        let local = [8_u8; 32];
        let root: arkret_models_identity::AuthenticatedSignerResolutionEvidence = serde_json::from_value(json!({
            "signer_kind":"agent","subject_id":target.agent_account_id.principal_id,
            "verification_method":connection.verification_method,
            "authority_commit_id":connection.authority_commit_id,
            "public_key_jwk":{"kty":"OKP","crv":"Ed25519","x":arkret_canonical::base64url_encode(local)},
            "resolved_at":"2026-09-16T00:00:00.000Z"
        })).unwrap();
        let view: AgentRuntimeSelfView = serde_json::from_value(json!({
            "projection_kind":"runtime_self", "agent_account_id":target.agent_account_id,
            "principal_control_realm_id":target.principal_control_realm_id,
            "verification_method":connection.verification_method,
            "authorized_event_ref":connection.authorized_event_ref,
            "current_signer_evidence":{
                "signer_resolution_evidence_ref":root.signer_evidence_ref().unwrap(),
                "authenticated_signer_evidence":root
            }
        }))
        .unwrap();
        require_runtime_key(&view, &connection, &local).unwrap();
        assert!(require_runtime_key(&view, &connection, &[9; 32]).is_err());
        let mut changed = view.clone();
        changed.authorized_event_ref =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [5; 32]);
        assert!(require_runtime_key(&changed, &connection, &local).is_err());
        let mut changed = view;
        let evidence = &mut changed.current_signer_evidence;
        evidence.authenticated_signer_evidence.authority_commit_id =
            arkret_wire::StreamCommitId::from_digest([1; 32]);
        evidence.signer_resolution_evidence_ref = evidence
            .authenticated_signer_evidence
            .signer_evidence_ref()
            .unwrap();
        assert!(require_runtime_key(&changed, &connection, &local).is_err());
    }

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
