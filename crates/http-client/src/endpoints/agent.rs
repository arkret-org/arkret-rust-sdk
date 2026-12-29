//! Agent endpoint methods on [`Client`].

use arkret_identity::VerifiedSubmission;
use arkret_models_collaboration::agent_operations::{
    AgentControllerView, AgentPage, AgentProjection, AgentProvisionComplete,
    AgentProvisionRequestBody, AgentProvisionResponseBody, AgentRuntimeConnectionConfig,
    AgentRuntimeSelfView, AgentRuntimeTargetConfig, AgentView, SidecarPage, SidecarView,
};
use arkret_models_collaboration::sidecar_operations::{
    SidecarEnsureJournalEntry, SidecarEnsureResponseBody,
};
use arkret_models_identity::signer_key_operations::{
    SignerKeyQueryResponseBody, SignerKeyQueryResponseWire, SignerKeysQueryRequestBody,
};
use arkret_models_kernel::governance::agent_participation::AgentParticipationResponseBody;
use arkret_wire::{RealmId, ServiceOperationId as Operation};

use crate::request::bind;
use crate::{Client, Error, Result};

fn participation_order(
    entry: &arkret_models_kernel::governance::agent_participation::AgentParticipationView,
) -> (&str, &str) {
    use arkret_models_kernel::governance::agent_participation::ParticipationScope;
    match &entry.target_scope {
        ParticipationScope::Realm { realm_id } => (realm_id.as_str(), ""),
        ParticipationScope::Strand {
            realm_id,
            strand_id,
        } => (realm_id.as_str(), strand_id.as_str()),
    }
}

impl Client {
    /// `POST /_arkret/self/signer-keys/resolve`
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
        self.own_station_result_client()?
            .ok_or_else(|| {
                Error::Protocol(
                    "signer query requires a bound own-Station session or Device client".into(),
                )
            })?
            .signer_keys_query(request)
            .await?
            .into_value()
    }

    /// The session and Device adapters validate their original live context
    /// after I/O, before copying any local selectors onto this wire value.
    pub(crate) async fn fetch_signer_keys(
        &self,
        request: &SignerKeysQueryRequestBody,
    ) -> Result<SignerKeyQueryResponseWire> {
        request.validate()?;
        let builder = self.operation_request(Operation::SelfSignerKeysReadResolveV1)?;
        let builder = self.canonical_json_body(builder, request)?;
        self.send_json_limited(
            builder,
            arkret_models_identity::SELF_SIGNER_OUTCOME_MAX_BYTES,
        )
        .await
    }

    /// `POST /_arkret/self/agents` (`ak.self.agent.command.provision.v1`).
    pub async fn agent_provision(
        &self,
        request: &VerifiedSubmission<AgentProvisionRequestBody>,
        idempotency_key: &arkret_wire::IdempotencyKey,
    ) -> Result<AgentProvisionResponseBody> {
        arkret_signatures::agent::verify_agent_provision(request.wire())
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let response: AgentProvisionResponseBody = self
            .send_operation_with_options(
                Operation::SelfAgentCommandProvisionV1,
                request,
                &crate::ClientRequestOptions::new().idempotency_key(idempotency_key.as_str()),
            )
            .await?;
        response.validate_for_request(request.wire())?;
        Ok(response)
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
        let path = bind(Operation::SelfAgentResourceGetV1, agent_id)?;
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
            grants: view.grants.into(),
            key_state: Some(*view.key_state),
        })
    }

    async fn read_runtime_projection(&self, agent_id: &str) -> Result<AgentRuntimeSelfView> {
        let path = bind(Operation::SelfAgentResourceGetV1, agent_id)?;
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
            || signer.signer_evidence_ref().is_err()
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
        key_id: arkret_wire::AgentKeyId,
        controller_device_generation: u64,
        proposed_key_scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope,
    ) -> Result<AgentRuntimeTargetConfig> {
        let target = AgentRuntimeTargetConfig::from_provision(
            receipt,
            key_id,
            controller_device_generation,
            proposed_key_scope,
        )?;
        require_agent_station(&url::Url::parse(&station.base_url)?, station, &target)?;
        Ok(target)
    }

    /// Verify the compact self projection in the current holder-bound Agent
    /// session. The Station pin and enrollment target must already be trusted;
    /// the connection cannot establish either one. The caller must discard any
    /// result if the credential epoch changed before durable installation.
    pub async fn verified_agent_runtime_self(
        &self,
        station: &arkret_models_discovery::StationConnectionBinding,
        target: &AgentRuntimeTargetConfig,
        connection: &AgentRuntimeConnectionConfig,
        local_key: &[u8; 32],
        granted_actions: &[String],
        pins: &arkret_wire::EndpointAuthPins,
    ) -> Result<AgentRuntimeSelfView> {
        connection.require_target(target)?;
        require_agent_station(self.base_url(), station, target)?;
        let view = self
            .read_runtime_projection(target.agent_account_id.principal_id.as_str())
            .await?;
        require_runtime_key(&view, connection, local_key)?;
        let advertised = self.open_service_resolution(&station.service_id).await?;
        let locator = &advertised.normalized_did_document.id;
        if advertised.service_kind != "station"
            || arkret_wire::project_did_to_core_id(locator)? != station.service_id
        {
            return Err(Error::Protocol(
                "Agent authorization Station locator changed".into(),
            ));
        }
        let resolution = self
            .resolve_service_from_did(locator, arkret_wire::ServiceKind::Station)
            .await?;
        let now = arkret_canonical::Timestamp::now();
        resolution.validate_shape(&station.service_id, now)?;
        let commit = view.current_key_authorization.commit();
        let signed_at = commit.signature.created_at;
        if resolution.service_kind != "station"
            || !arkret_wire::ProtocolTimeToleranceScenario::AgentSigned.accepts_at(signed_at, now)
            || !arkret_wire::ProtocolTimeToleranceScenario::AgentCommitted
                .accepts_at(commit.committed_at, now)
        {
            return Err(Error::Protocol(
                "invalid Agent authority Station or commit time".into(),
            ));
        }
        let document = arkret_identity::authenticated_service_document_at(
            &resolution,
            &station.service_id,
            signed_at,
        )
        .map_err(runtime_invalid)?;
        let method = &commit.signature.verification_method;
        arkret_identity::validate_verification_method_relationship(
            &document,
            method,
            &document.id,
            arkret_identity::DidVerificationRelationship::AssertionMethod,
        )
        .map_err(runtime_invalid)?;
        let station_key = arkret_identity::public_key_material_from_document(&document, method)
            .map_err(runtime_invalid)?;
        arkret_signatures::detached_object::verify_detached_object_signature(
            &commit.signature,
            &arkret_canonical::unsigned_value(commit, &["signature"])?,
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &station_key,
        )
        .map_err(runtime_invalid)?;
        verify_runtime_authorization(
            &view,
            target,
            connection,
            local_key,
            granted_actions,
            pins,
            now,
        )?;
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
        let mut view = self.agent_participation_page(agent_id, None, None).await?;
        let mut seen = std::collections::BTreeSet::new();
        while let Some(cursor) = view.next_cursor.take() {
            if !seen.insert(cursor.clone()) {
                return Err(Error::Protocol(
                    "Agent participation repeated a continuation".into(),
                ));
            }
            let page = self
                .agent_participation_page(agent_id, Some(&cursor), None)
                .await?;
            if let (Some(last), Some(first)) = (
                view.participation_entries.last(),
                page.participation_entries.first(),
            ) && participation_order(last) >= participation_order(first)
            {
                return Err(Error::Protocol("Agent participation pages overlap".into()));
            }
            view.participation_entries
                .extend(page.participation_entries);
            view.next_cursor = page.next_cursor;
            view.has_more = page.has_more;
        }
        Ok(view)
    }

    pub async fn agent_participation_page(
        &self,
        agent_id: &str,
        cursor: Option<&str>,
        limit: Option<u16>,
    ) -> Result<AgentParticipationResponseBody> {
        if limit.is_some_and(|n| !(1..=256).contains(&n)) {
            return Err(Error::Protocol("invalid Agent participation limit".into()));
        }
        let path = bind(Operation::SelfAgentParticipationResourceGetV1, agent_id)?;
        let request = self
            .operation_request(path)?
            .query(&[("cursor", cursor)])
            .query(&[("limit", limit)]);
        let page: AgentParticipationResponseBody = self.send_json(request).await?;
        if page.agent_id.as_str() != agent_id
            || page.has_more != page.next_cursor.is_some()
            || page
                .next_cursor
                .as_ref()
                .is_some_and(|s| arkret_wire::Cursor::new(s.clone()).is_err())
            || (page.has_more && page.participation_entries.is_empty())
            || page.participation_entries.len() > usize::from(limit.unwrap_or(256))
            || page
                .participation_entries
                .windows(2)
                .any(|v| participation_order(&v[0]) >= participation_order(&v[1]))
        {
            return Err(Error::Protocol("invalid Agent participation page".into()));
        }
        for item in &page.participation_entries {
            item.validate().map_err(Error::Protocol)?;
        }
        Ok(page)
    }

    /// `POST /_arkret/self/sidecars/ensure`
    /// (`ak.self.sidecar.command.ensure.v1`).
    pub async fn sidecar_ensure(
        &self,
        request: &VerifiedSubmission<SidecarEnsureJournalEntry>,
    ) -> Result<SidecarEnsureResponseBody> {
        let outcome: SidecarEnsureResponseBody = self
            .send_operation_with_options(
                Operation::SelfSidecarCommandEnsureV1,
                request.http_body(),
                &crate::ClientRequestOptions::new()
                    .idempotency_key(request.idempotency_key().as_str()),
            )
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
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

fn runtime_invalid(error: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("Agent runtime authorization failed: {error}"))
}

fn verify_runtime_authorization(
    view: &AgentRuntimeSelfView,
    target: &AgentRuntimeTargetConfig,
    connection: &AgentRuntimeConnectionConfig,
    local_key: &[u8; 32],
    granted_actions: &[String],
    pins: &arkret_wire::EndpointAuthPins,
    now: arkret_canonical::Timestamp,
) -> Result<()> {
    use arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload;
    use arkret_wire::{EndpointSubject, StreamRef};
    let owner = &connection.controller_account_id;
    let source = &view.current_key_authorization;
    source.validate_shape()?;
    let event = source
        .reducer_input()
        .ok_or_else(|| runtime_invalid("withheld key authorization"))?;
    let commit = source.commit();
    commit.validate_content_address()?;
    let realm = &connection.principal_control_realm_id;
    let suite = realm.digest_suite_code().digest_suite();
    event.verify_event_id_matches_content_with_digest_suite(suite)?;
    event.validate_proof_bindings_with_digest_suite(suite)?;
    let payload = AgentKeyAuthorizePayload::try_from(event).map_err(runtime_invalid)?;
    arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey::from_event(event)?;
    let entry = &view.endpoint_auth_bundles[0];
    let (leaf, parents) = entry
        .bundle
        .capability_certificates
        .split_last()
        .ok_or_else(|| runtime_invalid("missing runtime certificate"))?;
    let issuer = event
        .account_device_producer()?
        .ok_or_else(|| runtime_invalid("controller device proof required"))?;
    if entry.endpoint_bundle_ref != view.endpoint_bundle_ref
        || event.event_id != view.authorized_event_ref
        || commit.event_ref != event.event_id
        || commit.commit_id != connection.authority_commit_id
        || commit.stream_ref
            != (StreamRef::Realm {
                realm_id: realm.clone(),
            })
        || event.realm_id().as_ref() != Some(realm)
        || event.actor_id.as_account_id() != Some(&connection.agent_account_id)
        || event
            .executed_by
            .as_ref()
            .and_then(arkret_wire::ActorId::as_account_id)
            != Some(owner)
        || event.authorization_ref.as_deref() != Some(realm.event_id().as_str())
        || issuer.account_id != *owner
        || issuer.device_id != leaf.issuer_device_id
        || target.controller_device_generation != leaf.device_generation
        || target.proposed_key_scope != payload.agent_key_scope
        || target.key_id.as_str() != payload.key_id.as_str()
        || payload.accountable_principal_id != owner.principal_id
        || payload.agent_id != connection.agent_account_id.principal_id
        || payload.public_key.verification_method != connection.verification_method
        || payload
            .public_key
            .verification_method
            .as_str()
            .split_once('#')
            .map(|(_, id)| id)
            != Some(payload.key_id.as_str())
        || payload.public_key.key.as_str() != arkret_canonical::base64url_encode(local_key)
        || payload.endpoint_capability_certificate.as_ref() != Some(leaf)
        || !payload
            .audience
            .iter()
            .any(|a| a == connection.agent_account_id.station_id.as_str())
        || !arkret_wire::ProtocolTimeToleranceScenario::AgentAuthorization
            .accepts_at(payload.issued_at, now)
        || payload.expires_at.is_some_and(|t| t <= now)
        || granted_actions.is_empty()
        || granted_actions
            .iter()
            .any(|a| !payload.agent_key_scope.actions.contains(a))
    {
        return Err(runtime_invalid(
            "mismatched owner, PCR, key, authority, audience or scope",
        ));
    }
    let expected = EndpointSubject::OwnedAgentRuntime {
        agent_id: payload.agent_id,
        key_id: arkret_wire::AgentKeyId::new(payload.key_id.as_str())?,
        verification_method: payload.public_key.verification_method,
        signing_key: payload.public_key.key,
        agent_key_scope_digest: arkret_wire::Hash::new(arkret_canonical::canonical_sha256(
            &payload.agent_key_scope,
        )?)?,
    };
    let verifier = arkret_identity::WebvhEndpointVerifier::new(entry, owner, now, pins)
        .map_err(runtime_invalid)?;
    arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle(
        entry, owner, &expected, now, &verifier,
    )
    .map_err(runtime_invalid)?;
    let issuer_key = match parents.last().map(|cert| &cert.endpoint_subject) {
        Some(EndpointSubject::HumanDevice { signing_key, .. }) => signing_key,
        None => {
            &entry
                .bundle
                .generation_entries
                .last()
                .ok_or_else(|| runtime_invalid("missing owner anchor"))?
                .certificate
                .anchor_signing_key
        }
        _ => {
            return Err(runtime_invalid(
                "runtime certificate requires a human issuer",
            ));
        }
    };
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| runtime_invalid("missing authorization proof"))?;
    let key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(issuer_key.as_str()).map_err(runtime_invalid)?,
    };
    let bytes = arkret_signatures::EventProofBuilder::new()
        .envelope_bytes(event)
        .map_err(runtime_invalid)?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &bytes,
        &event.actor_id,
        &key,
        suite,
    )
    .map_err(runtime_invalid)?;
    let mut next = pins.clone();
    next.advance(entry)?;
    Ok(())
}

fn require_runtime_key(
    view: &AgentRuntimeSelfView,
    connection: &AgentRuntimeConnectionConfig,
    local_key: &[u8; 32],
) -> Result<()> {
    require_runtime_evidence(
        &view.agent_account_id,
        &view.principal_control_realm_id,
        &view.verification_method,
        &view.authorized_event_ref,
        &view.current_signer_evidence.authenticated_signer_evidence,
        connection,
        local_key,
    )
}

fn require_runtime_evidence(
    actor: &arkret_wire::AccountId,
    realm: &RealmId,
    method: &arkret_wire::DidUrl,
    authorization: &arkret_wire::EventId,
    root: &arkret_models_identity::AuthenticatedSignerResolutionEvidence,
    connection: &AgentRuntimeConnectionConfig,
    local_key: &[u8; 32],
) -> Result<()> {
    root.validate()?;
    let jwk: arkret_signatures::jwk::JsonWebKey = serde::Deserialize::deserialize(
        serde::de::value::MapDeserializer::<_, serde_json::Error>::new(
            root.public_key_jwk
                .as_map()
                .iter()
                .map(|(k, v)| (k.as_str(), v)),
        ),
    )?;
    let raw = jwk
        .ed25519_x_for_verification()
        .and_then(|x| arkret_canonical::base64url_decode(x.as_str()).ok());
    if actor != &connection.agent_account_id
        || realm != &connection.principal_control_realm_id
        || method != &connection.verification_method
        || authorization != &connection.authorized_event_ref
        || root.authority_commit_id != connection.authority_commit_id
        || root.signer_kind != arkret_models_identity::AuthenticatedSignerKind::Agent
        || root.subject_id != connection.agent_account_id.principal_id
        || root.verification_method != connection.verification_method
        || jwk
            .kid()
            .is_some_and(|kid| kid.as_str() != connection.verification_method.as_str())
        || raw.as_deref() != Some(local_key.as_slice())
    {
        return Err(Error::Protocol(
            "Agent runtime authorization differs from the bound key".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn owned_agent_chain_uses_independent_owner_scope_and_live_fences() {
        use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
        use arkret_signatures::endpoint_auth::{sign_endpoint_input, verify_endpoint_auth_bundle};
        use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
        use arkret_wire::{Base64UrlString, DidCoreId, EndpointAuthPins, EndpointSubject};
        let now = "2026-09-11T00:00:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let f = HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
            station_id: &DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            endpoint: &"https://station.example/".parse().unwrap(),
            root_seed: [66; 32],
            next_root_seed: [67; 32],
            device_seed: [95; 32],
            device_hpke_private_key: [68; 32],
            device_id: arkret_wire::DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000d")
                .unwrap(),
            genesis_salt: arkret_wire::GenesisSalt::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            )
            .unwrap(),
            created_at: now - jiff::SignedDuration::from_hours((1) * 24),
        })
        .unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[33; 32]);
        let scope = json!({"actions":["ak.message.create"],"resources":[{"kind":"operation","operation":"ak.self.events.command.submit.v1"}]});
        let subject = EndpointSubject::OwnedAgentRuntime {
            agent_id: DidCoreId::new(
                "ak:did_core:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
            )
            .unwrap(),
            key_id: arkret_wire::AgentKeyId::new("runtime").unwrap(),
            verification_method: arkret_wire::DidUrl::new(
                "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#runtime",
            )
            .unwrap(),
            signing_key: Base64UrlString::new(arkret_canonical::base64url_encode(
                key.verifying_key().to_bytes(),
            ))
            .unwrap(),
            agent_key_scope_digest: arkret_wire::Hash::new(
                arkret_canonical::canonical_sha256(&scope).unwrap(),
            )
            .unwrap(),
        };
        let mut entry = f.endpoint_auth_bundle;
        let anchor = &entry.bundle.generation_entries[0].certificate;
        let proposal = EndpointCapabilityProposal {
            account_id: f.account.clone(),
            device_generation: anchor.device_generation,
            delegation_depth: 1,
            issuer_device_id: f.device_id.clone(),
            endpoint_subject: subject.clone(),
            candidate_issued_at: now,
            not_before: now,
            expires_at: now + jiff::SignedDuration::from_hours(1),
        };
        let pop = sign_endpoint_input(&proposal.signing_input().unwrap(), &key.to_bytes()).unwrap();
        let proof = proposal.clone().with_candidate_pop(pop).unwrap();
        let issuer = sign_endpoint_input(
            &proof.issuer_signing_input(&proposal, now).unwrap(),
            &f.device_signing_key.to_bytes(),
        )
        .unwrap();
        let certificate = proof
            .finish(&proposal, now, &anchor.anchor_signing_key, issuer)
            .unwrap();
        entry.bundle.capability_certificates.push(certificate);
        entry.endpoint_bundle_ref = entry.bundle.content_ref().unwrap();
        let verify = |subject: &EndpointSubject, at, pins: &EndpointAuthPins| {
            let Ok(verifier) =
                arkret_identity::WebvhEndpointVerifier::new(&entry, &f.account, at, pins)
            else {
                return false;
            };
            verify_endpoint_auth_bundle(&entry, &f.account, subject, at, &verifier).is_ok()
        };
        let mut pins = EndpointAuthPins::default();
        assert!(verify(&subject, now, &pins));
        pins.advance(&entry).unwrap();
        assert!(!verify(&subject, proposal.expires_at, &pins));
        let mut changed = subject.clone();
        if let EndpointSubject::OwnedAgentRuntime {
            agent_key_scope_digest,
            ..
        } = &mut changed
        {
            *agent_key_scope_digest = arkret_wire::Hash::new(
                arkret_canonical::canonical_sha256(&json!({"actions":["ak.realm.admin"]})).unwrap(),
            )
            .unwrap();
        }
        assert!(!verify(&changed, now, &pins));
        pins.record_device_revocation(f.device_id, now);
        assert!(!verify(&subject, now, &pins));
    }

    #[test]
    fn runtime_connection_binds_both_deliveries_and_the_local_key() {
        let agent = "z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG";
        let station_id = "ak:did_core:webvh:z6mkfixture";
        let target_json = json!({
            "station_base_url": "https://station.example/a/",
            "account_authority_base_url": "https://account.example/b/",
            "agent_account_id": {"principal_id":format!("ak:did_core:key:{agent}"),"station_id":station_id},
            "controller_account_id": {"principal_id":"ak:did_core:web:owner.example","station_id":station_id},
            "principal_control_realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
        });
        let mut delivery = target_json.clone();
        let mut target_json = target_json;
        target_json["key_id"] = json!("runtime");
        target_json["controller_device_generation"] = json!(1);
        target_json["proposed_key_scope"] = json!({"actions":["ak.message.create"],"resources":[]});
        let target: AgentRuntimeTargetConfig = serde_json::from_value(target_json.clone()).unwrap();
        delivery["verification_method"] = json!(format!("did:key:{agent}#runtime"));
        delivery["authorized_event_id"] =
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
            arkret_wire::Did::new("did:webvh:z6mkfixture:station.example").unwrap(),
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
        let legacy = json!({
            "projection_kind":"runtime_self", "agent_account_id":target.agent_account_id,
            "principal_control_realm_id":target.principal_control_realm_id,
            "verification_method":connection.verification_method,
            "authorized_event_id":connection.authorized_event_ref,
            "current_signer_evidence":{
                "authenticated_signer_evidence":root
            }
        });
        assert!(serde_json::from_value::<AgentRuntimeSelfView>(legacy).is_err());
        let check = |authorization: &arkret_wire::EventId,
                     root: &arkret_models_identity::AuthenticatedSignerResolutionEvidence,
                     key: &[u8; 32]| {
            require_runtime_evidence(
                &target.agent_account_id,
                &target.principal_control_realm_id,
                &connection.verification_method,
                authorization,
                root,
                &connection,
                key,
            )
        };
        check(&connection.authorized_event_ref, &root, &local).unwrap();
        assert!(check(&connection.authorized_event_ref, &root, &[9; 32]).is_err());
        let changed =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [5; 32]);
        assert!(check(&changed, &root, &local).is_err());
        let mut changed = root;
        changed.authority_commit_id = arkret_wire::StreamCommitId::from_digest([1; 32]);
        assert!(check(&connection.authorized_event_ref, &changed, &local).is_err());
    }

    #[test]
    fn agent_path_uses_the_shared_single_segment_encoding() {
        let target = bind(
            Operation::SelfAgentResourceGetV1,
            "ak:did_core:web:agent.example",
        )
        .unwrap();
        assert!(target.path.ends_with("/ak:did_core:web:agent.example"));
        for bad in ["", ".", "..", "did:web:agent.example/user"] {
            assert!(bind(Operation::SelfAgentResourceGetV1, bad).is_err());
        }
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
        let bundle = arkret_wire::EndpointBundleRef::from_digest([0xaa; 32]);
        let outcome: SignerKeyQueryResponseWire = serde_json::from_value(json!({
            "request_id": "ak:request:01904100-0000-7000-8000-000000000001",
            "stream_ref": {"kind":"realm","realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
            "resolutions": [{
                "principal_kind":"agent","endpoint_bundle_ref":bundle,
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
                    "revision_anchor": {
                        "commit_id": "ak:stream_commit:AQPhm6Di_JMyu-JM932ww_EvyQU0dIIEO2ykFmYb9nD5",
                        "stream_position": 15
                    },
                    "governance_generation": "4"
                },
                "accepted_at": "2026-09-20T00:00:00.000Z"
            }]
        }))
        .expect("the formal Station response must decode before endpoint validation");

        let request = SignerKeysQueryRequestBody {
            known_endpoint_bundle_refs: vec![bundle],
            request_id: outcome.request_id.clone(),
            stream_ref: outcome.stream_ref.clone(),
            recipient_account_id: Some(serde_json::from_value(json!({
                "principal_id": "ak:did_core:web:recipient.example",
                "station_id": "ak:did_core:web:station.example"
            })).unwrap()),
            recipient_actor_id: None,
            queries: vec![serde_json::from_value(json!({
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
                })).unwrap()],
        };
        let outcome = outcome.bind(&request).unwrap();
        assert_eq!(outcome.resolutions.len(), 1);
        assert!(outcome.resolutions[0].selector().is_historical());
        assert!(outcome.resolutions[0].accepted_at().is_some());
        outcome
            .validate_for_request(&request)
            .expect("the HTTP client must accept the schema-valid response for its exact request");
    }
}
