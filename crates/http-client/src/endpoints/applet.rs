//! Applet endpoint methods on [`Client`].

use arkret_identity::VerifiedSubmission;
use arkret_models_applet::{
    AppletActorView, AppletGhostLookupQuery, AppletGhostLookupResponseBody,
    AppletInstallPrepareRequestBody, AppletInstallPrepareResponseBody, AppletInstallRequestBody,
    AppletInstallResponseBody, AppletPingResponseBody, AppletProtocolMetadata, AppletRealmView,
    AppletRevokePreviewRequestBody, AppletRevokePreviewResponseBody, AppletRevokeRequestBody,
    AppletRevokeResponseBody, AppletTransactionRequestBody, AppletTransactionResponseBody,
};
use arkret_models_discovery::ServiceDescribe;
use arkret_signatures::http_signature::HttpSignatureScenario;
use arkret_wire::{DidCoreId, ServiceOperationId as Operation};
use reqwest::header::CONTENT_TYPE;

use crate::request::bind;
use crate::{Client, ClientRequestOptions, Result, reject_path_segment};

struct MaterialCommitKeys<'a> {
    base: &'a (dyn arkret_identity::RealmAuthorityKeyDirectory + Sync),
    commit_key: Option<(
        arkret_wire::DidUrl,
        arkret_canonical::Timestamp,
        arkret_signatures::PublicKeyMaterial,
    )>,
}
impl arkret_identity::RealmAuthorityKeyDirectory for MaterialCommitKeys<'_> {
    fn public_key(
        &self,
        method: &arkret_wire::DidUrl,
    ) -> Option<arkret_signatures::PublicKeyMaterial> {
        self.base.public_key(method)
    }
    fn public_key_at(
        &self,
        method: &arkret_wire::DidUrl,
        at: arkret_canonical::Timestamp,
    ) -> Option<arkret_signatures::PublicKeyMaterial> {
        self.commit_key
            .as_ref()
            .filter(|(kid, time, _)| kid == method && *time == at)
            .map(|(_, _, key)| key.clone())
            .or_else(|| self.base.public_key_at(method, at))
    }
}

impl Client {
    /// Forward an authenticated local Account's exact configuration request.
    /// This client must use the Account Station's Service HTTP signer.
    pub async fn peer_applet_configuration_submit(
        &self,
        destination: &DidCoreId,
        applet_id: &arkret_wire::AppletId,
        request: &arkret_models_applet::AppletConfigurationPeerRequestBody,
    ) -> Result<arkret_models_applet::AppletConfigurationResponseBody> {
        request.validate()?;
        reject_path_segment(applet_id.as_str())?;
        let path = bind(Operation::PeerAppletConfigurationCommandSubmitV1, applet_id)?;
        let builder = self
            .service_request(path)?
            .header(
                crate::HEADER_SOURCE_SERVICE_ID,
                request.requester_account_id.station_id.as_str(),
            )
            .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str())
            .header(CONTENT_TYPE, "application/json")
            .body(arkret_canonical::canonical_json_bytes(request)?);
        let outcome: arkret_models_applet::AppletConfigurationResponseBody = self
            .send_json_protocol_replay_safe_for_scenario(
                builder,
                HttpSignatureScenario::ServiceToServiceV1,
            )
            .await?;
        if outcome.request_id != request.request.intent.request_id
            || outcome.source_response_body.as_ref().is_some_and(|source| {
                source.request_id != outcome.request_id
                    || source.intent_digest != outcome.intent_digest
            })
        {
            return Err(crate::Error::Protocol(
                "peer configuration response differs from its request".into(),
            ));
        }
        Ok(outcome)
    }
    pub async fn applet_configuration_submit(
        &self,
        applet_id: &arkret_wire::AppletId,
        request: &arkret_models_applet::AppletConfigurationRequestBody,
    ) -> Result<arkret_models_applet::AppletConfigurationResponseBody> {
        request.validate()?;
        reject_path_segment(applet_id.as_str())?;
        let path = bind(Operation::SelfAppletConfigurationCommandSubmitV1, applet_id)?;
        let outcome: arkret_models_applet::AppletConfigurationResponseBody =
            self.send_operation(path, request).await?;
        if outcome.request_id != request.intent.request_id
            || outcome.source_response_body.as_ref().is_some_and(|source| {
                source.request_id != outcome.request_id
                    || source.intent_digest != outcome.intent_digest
            })
        {
            return Err(crate::Error::Protocol(
                "Applet configuration response differs from its request".into(),
            ));
        }
        Ok(outcome)
    }

    /// This client targets the independently resolved Applet Service origin.
    /// The returned source proof still requires verification against its
    /// authenticated Service identity before any candidate is submitted.
    pub async fn applet_configuration_execute(
        &self,
        idempotency_key: &str,
        request: &arkret_models_applet::AppletConfigurationExecutionRequestBody,
    ) -> Result<arkret_models_applet::AppletConfigurationExecutionResponseBody> {
        request.validate_at(arkret_canonical::Timestamp::now())?;
        let body = arkret_canonical::canonical_json_bytes(request)?;
        let builder = self
            .service_request(Operation::EdgeAppletConfigurationCommandExecuteV1)?
            .header(
                crate::HEADER_SOURCE_SERVICE_ID,
                request.governance_station_id.as_str(),
            )
            .header(
                crate::HEADER_DESTINATION_SERVICE_ID,
                request.intent.service_id.as_str(),
            )
            .header(crate::HEADER_IDEMPOTENCY_KEY, idempotency_key)
            .header(CONTENT_TYPE, "application/json")
            .body(body);
        let outcome: arkret_models_applet::AppletConfigurationExecutionResponseBody = self
            .send_json_protocol_replay_safe_for_scenario(
                builder,
                HttpSignatureScenario::ServiceToServiceV1,
            )
            .await?;
        outcome.validate_for(&request.intent)?;
        Ok(outcome)
    }

    /// Read this authenticated subject's effective grants at the governing Station.
    /// The response is a selection aid; Event admission revalidates all authority.
    pub async fn effective_grants(
        &self,
        realm: &arkret_wire::RealmId,
        subject: &arkret_wire::ActorId,
    ) -> Result<arkret_models_kernel::governance::authorization::EffectiveGrantSnapshot> {
        subject.validate()?;
        let mut request = arkret_wire::EffectiveGrantsRequestBody {
            realm_id: realm.clone(),
            subject_actor_id: Some(subject.clone()),
            evaluation_at: None,
            cursor: None,
            limit: None,
        };
        let mut result = self.effective_grants_page(&request).await?;
        let mut seen = std::collections::BTreeSet::new();
        while let Some(cursor) = result.next_cursor.take() {
            if !seen.insert(cursor.clone()) {
                return Err(crate::Error::Protocol(
                    "repeated effective grant cursor".into(),
                ));
            }
            request.cursor = Some(cursor);
            let next = self.effective_grants_page(&request).await?;
            if result.state_digest != next.state_digest
                || result.evaluated_at != next.evaluated_at
                || next.grants.is_empty()
                || result
                    .grants
                    .last()
                    .zip(next.grants.first())
                    .is_some_and(|(a, b)| a.grant.id.as_str() >= b.grant.id.as_str())
            {
                return Err(crate::Error::Protocol(
                    "effective grant cut or order changed".into(),
                ));
            }
            result.grants.extend(next.grants);
            result.next_cursor = next.next_cursor;
            result.has_more = next.has_more;
        }
        Ok(result)
    }

    /// Each continuation must preserve the original scope, digest and evaluation cut.
    pub async fn effective_grants_page(
        &self,
        request: &arkret_wire::EffectiveGrantsRequestBody,
    ) -> Result<arkret_models_kernel::governance::authorization::EffectiveGrantSnapshot> {
        if let Some(actor) = &request.subject_actor_id {
            actor.validate()?;
        }
        let limit = request.limit.unwrap_or(100);
        if !(1..=200).contains(&limit) {
            return Err(crate::Error::Protocol("invalid grant page limit".into()));
        }
        let page: arkret_models_kernel::governance::authorization::EffectiveGrantSnapshot = self
            .send_operation(Operation::SelfAuthzEffectiveGrantReadResolveV1, request)
            .await?;
        if page.grants.len() > usize::from(limit)
            || page
                .grants
                .windows(2)
                .any(|pair| pair[0].grant.id.as_str() >= pair[1].grant.id.as_str())
            || page.has_more != page.next_cursor.is_some()
            || (page.has_more && page.grants.is_empty())
            || page
                .next_cursor
                .as_ref()
                .is_some_and(|c| c.is_empty() || Some(c) == request.cursor.as_ref())
            || request
                .evaluation_at
                .is_some_and(|t| t != page.evaluated_at)
        {
            return Err(crate::Error::Protocol(
                "invalid effective grant page".into(),
            ));
        }
        Ok(page)
    }

    pub async fn realm_actor_material(
        &self,
        request: &arkret_models_applet::RealmActorMaterialRequestBody,
        requester: &arkret_wire::ActorId,
        authority: &arkret_identity::VerifiedRealmAuthority,
        resolution: &arkret_models_identity::AuthenticatedServiceResolution,
        keys: &(dyn arkret_identity::RealmAuthorityKeyDirectory + Sync),
    ) -> Result<arkret_identity::VerifiedRealmActorMaterial> {
        request.validate()?;
        let started = web_time::Instant::now();
        let outcome: arkret_models_applet::RealmActorMaterialResponseBody = self
            .send_operation(Operation::SelfRealmActorMaterialReadResolveV1, request)
            .await?;
        outcome.validate_for_request(request, requester, arkret_canonical::Timestamp::now())?;
        let mut material_keys = MaterialCommitKeys {
            base: keys,
            commit_key: None,
        };
        if let arkret_models_applet::RealmActorMaterial::Event { commit, .. } = &outcome.material {
            let method = &commit.signature.verification_method;
            let did = arkret_identity::verification_method_did(method.as_str())
                .map_err(|e| crate::Error::Protocol(e.to_string()))?;
            let station = arkret_wire::project_did_to_core_id(&did)?;
            if !authority.authorizes_issuer_at(
                &station,
                Some(&commit.authority_ref),
                commit.committed_at,
            ) || authority.authority_service_at(commit.governance_generation) != Some(&station)
            {
                return Err(crate::Error::Protocol(
                    "private Event Commit has no verified issuing tenure".into(),
                ));
            }
            let history = if &station == authority.current_service_id() {
                resolution.clone()
            } else {
                self.resolve_service_from_did(&did, arkret_wire::ServiceKind::Station)
                    .await?
            };
            let document = arkret_identity::authenticated_service_document_at(
                &history,
                &station,
                commit.committed_at,
            )
            .map_err(|e| crate::Error::Protocol(e.to_string()))?;
            arkret_identity::validate_verification_method_relationship(
                &document,
                method,
                &document.id,
                arkret_identity::DidVerificationRelationship::AssertionMethod,
            )
            .map_err(|e| crate::Error::Protocol(e.to_string()))?;
            let key = arkret_identity::public_key_material_from_document(&document, method)
                .map_err(|e| crate::Error::Protocol(e.to_string()))?;
            material_keys.commit_key = Some((method.clone(), commit.signature.created_at, key));
        }
        arkret_wire::ProtocolTimeToleranceScenario::RealmActorMaterial
            .remaining(
                outcome.issued_at,
                outcome.expires_at,
                arkret_canonical::Timestamp::now(),
                started.elapsed(),
            )
            .ok_or_else(|| crate::Error::Protocol("actor material request expired".into()))?;
        arkret_identity::verify_realm_actor_material(
            outcome,
            request,
            requester,
            authority,
            resolution,
            &material_keys,
            arkret_canonical::Timestamp::now(),
        )
        .map_err(|error| crate::Error::Protocol(error.to_string()))
    }
    pub async fn applet_authority_material(
        &self,
        applet_id: &arkret_wire::AppletId,
        request: &arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialRequestBody,
    ) -> Result<
        arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialResponseBody,
    > {
        request.validate()?;
        let (source, _) = self.service_signature_identity.as_ref().ok_or_else(|| {
            crate::Error::Protocol("Applet authority material requires a Service signer".into())
        })?;
        let material: arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialResponseBody = self.send_operation(bind(Operation::EdgeAppletAuthorityMaterialReadResolveV1, applet_id)?,
            request,
        ).await?;
        material.validate_for_request(applet_id, request)?;
        if &material.service_id != source {
            return Err(crate::Error::Protocol(
                "Applet material belongs to another authenticated Service".into(),
            ));
        }
        let registration: arkret_models_applet::AppletRegistrationPayload =
            serde_json::from_value(serde_json::to_value(&material.registration.event.payload)?)?;
        if &registration.applet_id != applet_id || registration.service_id != material.service_id {
            return Err(crate::Error::Protocol(
                "Applet material registration belongs to another Applet or Service".into(),
            ));
        }
        let service = arkret_wire::ActorId::service(registration.service_id.clone());
        for original in &material.grant_events {
            let payload: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
                serde_json::from_value(serde_json::to_value(&original.event.payload)?)?;
            if !matches!(&payload.grant.subject, arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(subject) if subject == &service)
                || payload.grant.constraints.iter().filter(|constraint| {
                    constraint.constraint_kind == arkret_models_kernel::governance::grant_constraint::GrantConstraintKind::AuthorityControl
                        && constraint.constraint_subkind == Some(arkret_models_kernel::governance::grant_constraint::GrantConstraintSubkind::AppletAuthority)
                }).any(|binding| binding.registration_epoch.as_ref() != Some(&registration.registration_epoch))
            {
                return Err(crate::Error::Protocol("Applet material historical grants differ from their original registration Service or epoch".into()));
            }
        }
        Ok(material)
    }
    /// Configure a Service transport carrier; native Event proofs remain independent.
    pub fn with_service_http_signer(
        mut self,
        source: DidCoreId,
        destination: DidCoreId,
        signer: crate::HttpMessageSigner,
    ) -> Self {
        self.auth = None;
        self.own_station_context = None;
        self.realm_actor_control_signature_identity = None;
        self.mimi_provider_identity = None;
        self.http_message_signer = Some(signer);
        self.service_signature_identity = Some((source, destination));
        self.managed_device_signature_identity = None;
        self
    }
    /// Configure accepted Device transport. Every HTTP attempt, including an
    /// automatic retry, uses a fresh Signature-Input nonce over the same metadata.
    pub fn with_managed_device_http_signer(
        mut self,
        metadata: arkret_models_applet::AppletManagedDeviceMetadata,
        destination: DidCoreId,
        signer: crate::HttpMessageSigner,
    ) -> Result<Self> {
        metadata.validate()?;
        self.auth = None;
        self.own_station_context = None;
        self.realm_actor_control_signature_identity = None;
        self.mimi_provider_identity = None;
        self.http_message_signer = Some(signer);
        self.service_signature_identity = None;
        self.managed_device_signature_identity = Some((metadata, destination));
        Ok(self)
    }
    /// Configure only the registered Realm control HTTP scenario. This key
    /// cannot authenticate business content, Device inventory or login.
    pub fn with_realm_actor_control_http_signer(
        mut self,
        metadata: arkret_models_applet::RealmActorControlHttpMetadata,
        destination: DidCoreId,
        signer: crate::HttpMessageSigner,
    ) -> Result<Self> {
        metadata.validate()?;
        self.auth = None;
        self.own_station_context = None;
        self.http_message_signer = Some(signer);
        self.service_signature_identity = None;
        self.managed_device_signature_identity = None;
        self.mimi_provider_identity = None;
        self.realm_actor_control_signature_identity = Some((metadata, destination));
        Ok(self)
    }

    pub async fn applet_ping(&self) -> Result<AppletPingResponseBody> {
        self.get_operation(Operation::EdgeAppletReadPingV1).await
    }

    pub async fn applet_describe(&self) -> Result<ServiceDescribe> {
        self.get_operation(Operation::EdgeAppletReadDescribeV1)
            .await
    }

    pub async fn applet_install_prepare(
        &self,
        request: &AppletInstallPrepareRequestBody,
    ) -> Result<AppletInstallPrepareResponseBody> {
        request
            .install_intent
            .validate_for(&request.applet_package)?;
        self.send_operation(Operation::SelfAppletInstallReadPreviewV1, request)
            .await
    }

    pub async fn applet_install(
        &self,
        idempotency_key: &str,
        request: &VerifiedSubmission<AppletInstallRequestBody>,
    ) -> Result<AppletInstallResponseBody> {
        let options = ClientRequestOptions::new().idempotency_key(idempotency_key);
        let outcome: AppletInstallResponseBody = self
            .send_operation_with_options(Operation::SelfAppletCommandInstallV1, request, &options)
            .await?;
        outcome
            .validate_for_request(request)
            .map_err(|error| crate::Error::Protocol(error.to_string()))?;
        Ok(outcome)
    }

    pub async fn applet_revoke_preview(
        &self,
        applet_id: &arkret_wire::AppletId,
        request: &AppletRevokePreviewRequestBody,
    ) -> Result<AppletRevokePreviewResponseBody> {
        let path = bind(Operation::SelfAppletRevokeReadPreviewV1, applet_id)?;
        self.send_operation(path, request).await
    }

    pub async fn applet_revoke(
        &self,
        applet_id: &arkret_wire::AppletId,
        idempotency_key: &str,
        request: &VerifiedSubmission<AppletRevokeRequestBody>,
    ) -> Result<AppletRevokeResponseBody> {
        let path = bind(Operation::SelfAppletCommandRevokeV1, applet_id)?;
        let options = ClientRequestOptions::new().idempotency_key(idempotency_key);
        let outcome: AppletRevokeResponseBody = self
            .send_operation_with_options(path, request, &options)
            .await?;
        outcome
            .validate_for_applet(applet_id, request)
            .map_err(|error| crate::Error::Protocol(error.to_string()))?;
        Ok(outcome)
    }

    pub async fn applet_transaction(
        &self,
        idempotency_key: &str,
        request: &VerifiedSubmission<AppletTransactionRequestBody>,
    ) -> Result<AppletTransactionResponseBody> {
        let options = ClientRequestOptions::new().idempotency_key(idempotency_key);
        self.send_operation_with_options(
            Operation::EdgeAppletTransactionCommandSubmitV1,
            request,
            &options,
        )
        .await
    }

    /// Send the registered transaction with the exact two service identities
    /// and the generated service-to-service RFC 9421 signature scenario.
    pub async fn applet_transaction_from_service(
        &self,
        idempotency_key: &str,
        request: &VerifiedSubmission<AppletTransactionRequestBody>,
        source_id: &DidCoreId,
        destination_id: &DidCoreId,
    ) -> Result<AppletTransactionResponseBody> {
        request.validate()?;
        if request.source_id() != source_id {
            return Err(crate::Error::Protocol(
                "Applet body source differs from its authenticated service".to_owned(),
            ));
        }
        let body = arkret_canonical::canonical::canonical_json_bytes(request)?;
        let builder = self
            .service_request(Operation::EdgeAppletTransactionCommandSubmitV1)?
            .header(crate::HEADER_SOURCE_SERVICE_ID, source_id.as_str())
            .header(
                crate::HEADER_DESTINATION_SERVICE_ID,
                destination_id.as_str(),
            )
            .header(crate::HEADER_IDEMPOTENCY_KEY, idempotency_key)
            .header(CONTENT_TYPE, "application/json")
            .body(body);
        self.send_json_protocol_replay_safe_for_scenario(
            builder,
            HttpSignatureScenario::ServiceToServiceV1,
        )
        .await
    }

    /// Query a known complete Realm actor as its current governing Station.
    /// The client must carry that Station's Service HTTP signer.
    pub async fn applet_actor(
        &self,
        source: &DidCoreId,
        destination: &DidCoreId,
        actor_id: &arkret_wire::ActorId,
    ) -> Result<AppletActorView> {
        actor_id.validate()?;
        if actor_id.as_realm_actor_id().is_none() {
            return Err(crate::Error::Protocol(
                "Applet lookup requires a Realm ActorId".into(),
            ));
        }
        let body = arkret_models_applet::AppletActorResolveRequestBody {
            actor_id: actor_id.clone(),
        };
        let request = self
            .canonical_json_body(
                self.service_request(Operation::EdgeAppletActorReadResolveV1)?,
                &body,
            )?
            .header(crate::HEADER_SOURCE_SERVICE_ID, source.as_str())
            .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str());
        let outcome: AppletActorView = self
            .send_json_protocol_replay_safe_for_scenario(
                request,
                HttpSignatureScenario::ServiceToServiceV1,
            )
            .await?;
        if !outcome.exists || outcome.actor_id.as_ref() != Some(actor_id) {
            return Err(crate::Error::Protocol(
                "Applet lookup returned another complete actor".into(),
            ));
        }
        Ok(outcome)
    }

    /// Resolve an exact external tuple at the governing Station as an authorized Bridge Service.
    pub async fn applet_resolve_ghost(
        &self,
        source: &DidCoreId,
        destination: &DidCoreId,
        query: &AppletGhostLookupQuery,
    ) -> Result<AppletGhostLookupResponseBody> {
        query.validate()?;
        let request = self
            .service_request(Operation::EdgeAppletGhostReadResolveV1)?
            .query(&[
                ("applet_id", query.applet_id.as_str()),
                ("realm_id", query.realm_id.as_str()),
                ("protocol", query.protocol.as_str()),
                ("instance_id", query.instance_id.as_str()),
                ("external_id", query.external_id.as_str()),
            ])
            .header(crate::HEADER_SOURCE_SERVICE_ID, source.as_str())
            .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str());
        let response: AppletGhostLookupResponseBody = self
            .send_json_protocol_replay_safe_for_scenario(
                request,
                HttpSignatureScenario::ServiceToServiceV1,
            )
            .await?;
        response.validate_for_query(query)?;
        Ok(response)
    }

    pub async fn applet_realm(
        &self,
        source: &DidCoreId,
        destination: &DidCoreId,
        realm_id_or_alias: &str,
    ) -> Result<AppletRealmView> {
        reject_path_segment(realm_id_or_alias)?;
        let path = bind(Operation::EdgeAppletRealmReadResolveV1, realm_id_or_alias)?;
        let request = self
            .service_request(path)?
            .header(crate::HEADER_SOURCE_SERVICE_ID, source.as_str())
            .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str());
        let view: AppletRealmView = self
            .send_json_protocol_replay_safe_for_scenario(
                request,
                HttpSignatureScenario::ServiceToServiceV1,
            )
            .await?;
        if view.exists
            && realm_id_or_alias.starts_with("ak:realm:")
            && view
                .realm_id
                .as_ref()
                .is_none_or(|id| id.as_str() != realm_id_or_alias)
        {
            return Err(crate::Error::Protocol(
                "Applet lookup returned another Realm".into(),
            ));
        }
        Ok(view)
    }

    pub async fn applet_third_party_location(
        &self,
        source: &DidCoreId,
        destination: &DidCoreId,
        protocol: &str,
        instance_id: Option<&str>,
        external_id: &str,
    ) -> Result<AppletRealmView> {
        let invalid = |value: &str| {
            value.is_empty() || value.starts_with("ak:") || value.chars().count() > 256
        };
        if !arkret_wire::valid_ghost_protocol(protocol)
            || invalid(external_id)
            || instance_id.is_some_and(invalid)
        {
            return Err(crate::Error::Protocol("invalid Applet location".into()));
        }
        let mut query = vec![("protocol", protocol), ("external_id", external_id)];
        if let Some(instance) = instance_id {
            query.push(("instance_id", instance));
        }
        let request = self
            .service_request(Operation::EdgeAppletThirdPartyLocationReadResolveV1)?
            .query(&query)
            .header(crate::HEADER_SOURCE_SERVICE_ID, source.as_str())
            .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str());
        let view: AppletRealmView = self
            .send_json_protocol_replay_safe_for_scenario(
                request,
                HttpSignatureScenario::ServiceToServiceV1,
            )
            .await?;
        if view.exists
            && view.external_ref.as_ref().is_none_or(|value| {
                value.protocol != protocol
                    || value.external_id != external_id
                    || instance_id.is_some_and(|id| Some(id) != value.instance_id.as_deref())
            })
        {
            return Err(crate::Error::Protocol(
                "Applet lookup returned another location".into(),
            ));
        }
        Ok(view)
    }

    pub async fn applet_protocol(
        &self,
        source: &DidCoreId,
        destination: &DidCoreId,
        protocol: &str,
    ) -> Result<AppletProtocolMetadata> {
        if !arkret_wire::valid_ghost_protocol(protocol) {
            return Err(crate::Error::Protocol("invalid Applet protocol".into()));
        }
        let path = bind(Operation::EdgeAppletProtocolResourceGetV1, protocol)?;
        let request = self
            .service_request(path)?
            .header(crate::HEADER_SOURCE_SERVICE_ID, source.as_str())
            .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str());
        let metadata: AppletProtocolMetadata = self
            .send_json_protocol_replay_safe_for_scenario(
                request,
                HttpSignatureScenario::ServiceToServiceV1,
            )
            .await?;
        if metadata.protocol != protocol {
            return Err(crate::Error::Protocol("Applet protocol mismatch".into()));
        }
        Ok(metadata)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod authority_material_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod native_retry_tests;
