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
        self.send_operation(
            Operation::SelfAuthzEffectiveGrantReadResolveV1,
            &arkret_wire::EffectiveGrantsRequestBody {
                realm_id: realm.clone(),
                subject_actor_id: Some(subject.clone()),
                evaluation_at: None,
            },
        )
        .await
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
mod native_retry_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use arkret_models_applet::AppletManagedDeviceMetadata;
    use arkret_signatures::http_signature::{
        HttpSignatureScenario, SignatureVerificationPolicy, verify_signed_canonical_json_message,
    };
    use arkret_signatures::{
        Ed25519DetachedJwsSigner, EventProofBuilder, PublicKeyMaterial, SignEventOptions,
        sign_event, verify_ed25519_detached_jws_proof_with_digest_suite,
    };
    use arkret_wire::{
        AccountId, ActorId, AppletId, AuthoredEvent, DeviceId, DidCoreId, Event,
        EventAdmissionSubmission, EventId, EventKind, ScopeRef, StrandId,
    };
    use ed25519_dalek::SigningKey;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::Operation;
    use crate::{Client, ClientRequestOptions, HttpMessageSigner, RetryConfig};

    async fn read_request(
        stream: &mut tokio::net::TcpStream,
    ) -> (String, Vec<(String, String)>, Vec<u8>) {
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let count = stream.read(&mut chunk).await.unwrap();
            assert!(count > 0);
            bytes.extend_from_slice(&chunk[..count]);
            if let Some(offset) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                break offset + 4;
            }
            assert!(bytes.len() < 64 * 1024);
        };
        let head = std::str::from_utf8(&bytes[..header_end]).unwrap();
        let mut lines = head.split("\r\n");
        let line = lines.next().unwrap().to_owned();
        let headers: Vec<_> = lines
            .filter(|line| !line.is_empty())
            .map(|line| {
                let (name, value) = line.split_once(':').unwrap();
                (name.to_ascii_lowercase(), value.trim().to_owned())
            })
            .collect();
        let length: usize = header(&headers, "content-length").parse().unwrap();
        while bytes.len() < header_end + length {
            let count = stream.read(&mut chunk).await.unwrap();
            assert!(count > 0);
            bytes.extend_from_slice(&chunk[..count]);
        }
        assert_eq!(bytes.len(), header_end + length);
        (line, headers, bytes[header_end..].to_vec())
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
        let values: Vec<_> = headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .collect();
        assert_eq!(values.len(), 1, "exactly one {name}");
        values[0].1.as_str()
    }

    #[tokio::test]
    async fn realm_control_retry_refreshes_only_transport_nonce_and_rejects_business_operations() {
        use arkret_models_applet::{RealmActorControlHttpMetadata, RealmActorMaterialRequestBody};
        use arkret_wire::{
            CommittedEventRef, CurrentSelector, RealmActorId, RealmId, StreamCommitId, StreamRef,
        };
        let key = SigningKey::from_bytes(&[91; 32]);
        let method = "did:webvh:zcontrol:applet.example#managed-controller";
        let public = key.verifying_key();
        let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [92; 32]);
        let realm = RealmId::from_event_id(&event);
        let actor = ActorId::realm(
            RealmActorId::new(
                realm.clone(),
                DidCoreId::new("ak:did_core:webvh:zcontrol").unwrap(),
            )
            .unwrap(),
        );
        let station = DidCoreId::new("ak:did_core:webvh:zgovernor").unwrap();
        let metadata = RealmActorControlHttpMetadata {
            actor_id: actor.clone(),
            control_ref: CommittedEventRef {
                event_id: event,
                commit_id: StreamCommitId::from_digest([93; 32]),
                stream_ref: StreamRef::RealmControl { realm_id: realm },
                stream_position: 7,
            },
        };
        let body = RealmActorMaterialRequestBody::Current {
            actor_id: actor.clone(),
            request_nonce: arkret_canonical::base64url_encode([95; 32]),
            selectors: vec![CurrentSelector::RealmActorControl { actor_id: actor }],
        };
        let expected_body = arkret_canonical::canonical_json_bytes(&body).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = metadata.clone();
        let receiver = tokio::spawn(async move {
            let path = "/_arkret/self/realm-actors/material/resolve";
            let target = format!("http://{address}{path}");
            let policy = SignatureVerificationPolicy::for_scenario(
                HttpSignatureScenario::RealmActorDirectV1,
                &["content-digest", "idempotency-key"],
            )
            .unwrap();
            let mut nonces = BTreeSet::new();
            for attempt in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let (line, headers, body) = read_request(&mut socket).await;
                assert_eq!(line, format!("POST {path} HTTP/1.1"));
                assert_eq!(body, expected_body);
                assert_eq!(header(&headers, "idempotency-key"), "exact-control-query");
                assert!(!headers.iter().any(|(name, _)| matches!(
                    name.as_str(),
                    "authorization" | "dpop" | "source-service-id" | "arkret-managed-device"
                )));
                let verified = verify_signed_canonical_json_message(
                    "POST",
                    &target,
                    &address.to_string(),
                    path,
                    headers.iter().map(|(name, value)| (name, value)),
                    false,
                    &body,
                    &public,
                    &policy,
                    arkret_canonical::Timestamp::now().as_second(),
                )
                .unwrap();
                assert_eq!(verified.signature_input.key_id, method);
                let presented = RealmActorControlHttpMetadata::from_header_value(header(
                    &headers,
                    RealmActorControlHttpMetadata::HEADER,
                ))
                .unwrap();
                assert_eq!(presented.actor_id, expected.actor_id);
                assert_eq!(presented.control_ref, expected.control_ref);
                assert!(nonces.insert(verified.signature_input.nonce.clone()));
                let mut changed = headers.clone();
                changed
                    .iter_mut()
                    .find(|(name, _)| name == "destination-service-id")
                    .unwrap()
                    .1 = "ak:did_core:webvh:zanother".into();
                assert!(
                    verify_signed_canonical_json_message(
                        "POST",
                        &target,
                        &address.to_string(),
                        path,
                        changed.iter().map(|(name, value)| (name, value)),
                        false,
                        &body,
                        &public,
                        &policy,
                        arkret_canonical::Timestamp::now().as_second()
                    )
                    .is_err()
                );
                let status = if attempt == 0 {
                    "503 Service Unavailable"
                } else {
                    "200 OK"
                };
                socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnull").as_bytes()).await.unwrap();
            }
        });
        let client = Client::builder(format!("http://{address}").parse().unwrap())
            .allow_insecure_localhost()
            .timeout(Duration::from_secs(5))
            .retry(
                RetryConfig {
                    base_delay: Duration::from_millis(1),
                    ..RetryConfig::standard(1)
                }
                .with_jitter(false),
            )
            .build()
            .unwrap()
            .with_realm_actor_control_http_signer(
                metadata,
                station,
                HttpMessageSigner::new(method, key),
            )
            .unwrap();
        for (method, path) in [
            (
                reqwest::Method::POST,
                "/_arkret/self/keys/keypackages/claim",
            ),
            (
                reqwest::Method::POST,
                "/_arkret/self/keys/keypackages/upload",
            ),
            (reqwest::Method::GET, "/_arkret/self/device-messages"),
        ] {
            assert!(
                arkret_wire::ServiceOperationId::from_http_request(method.as_str(), path).is_some()
            );
            assert!(
                client.request(method, path).is_err(),
                "control key must not authenticate {path}"
            );
        }
        let result: Value = client
            .send_operation_with_options(
                Operation::SelfRealmActorMaterialReadResolveV1,
                &body,
                &ClientRequestOptions::new().idempotency_key("exact-control-query"),
            )
            .await
            .unwrap();
        assert!(result.is_null());
        receiver.await.unwrap();
    }

    #[tokio::test]
    async fn managed_device_attempts_refresh_nonce_without_changing_original_event_or_idempotency()
    {
        for retries in [0, 1] {
            let device_key = SigningKey::from_bytes(&[81; 32]);
            let public_key = device_key.verifying_key();
            let fingerprint =
                arkret_canonical::ed25519_pubkey_to_did_key_multibase(public_key.as_bytes());
            let method = format!("did:key:{fingerprint}#{fingerprint}");
            let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
            let account = AccountId::new(
                DidCoreId::new("ak:did_core:webvh:zmanaged").unwrap(),
                station.clone(),
            );
            let realm = arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [82; 32],
            ));
            let scope = ScopeRef::Realm {
                realm_id: realm.clone(),
            };
            let applet_id =
                AppletId::new("ak:applet:01964137-0000-7000-8000-000000000081").unwrap();
            let metadata = AppletManagedDeviceMetadata {
                actor_id: ActorId::realm(
                    arkret_wire::RealmActorId::new(
                        scope.require_realm_id().unwrap().clone(),
                        account.principal_id.clone(),
                    )
                    .unwrap(),
                ),
                device_id: DeviceId::new("ak:device:01964137-0000-7000-8000-000000000081").unwrap(),
                authorization_event_id: EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [83; 32],
                ),
                applet_id: applet_id.clone(),
                effective_scope: scope.clone(),
            };
            // D4-3 removes the second nonce from the covered metadata. Even a
            // canonical, correctly sized legacy nonce must not be ignored.
            let mut legacy = serde_json::to_value(&metadata).unwrap();
            assert_eq!(legacy.as_object().unwrap().len(), 5);
            legacy["nonce"] = arkret_canonical::base64url_encode([84; 16]).into();
            let legacy_header = arkret_canonical::base64url_encode(
                arkret_canonical::canonical_json_bytes(&legacy).unwrap(),
            );
            assert!(AppletManagedDeviceMetadata::from_header_value(&legacy_header).is_err());
            let event = Event {
                event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [85; 32]),
                kind: EventKind::MessageCreate,
                scope_ref: scope,
                actor_id: metadata.actor_id.clone(),
                created_at: "2026-10-17T00:00:00.000Z".parse().unwrap(),
                semantic_refs: Vec::new(),
                payload: serde_json::from_value(json!({
                    "strand_id": StrandId::from_event_id(&EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [86; 32])),
                    "track_name": "discussion",
                    "content": {"kind": "ak.content.text", "body": "one immutable Device original"}
                })).unwrap(),
                executed_by: None,
                authorization_ref: Some(arkret_wire::GrantId::from_event_id(&EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [87; 32])).into()),
                applet_id: Some(applet_id),
                external_ref: None,
                producer_proof: None,
            };
            let mut authored = AuthoredEvent::finalize_with_digest_suite(
                event,
                arkret_canonical::DigestSuite::Sha256,
            )
            .unwrap();
            sign_event(
                &mut authored,
                &Ed25519DetachedJwsSigner::new(
                    device_key.clone(),
                    format!("did:webvh:zmanaged:managed.example#{}", metadata.device_id),
                ),
                SignEventOptions::new()
                    .with_created_at("2026-10-17T00:00:00.000Z".parse().unwrap()),
            )
            .unwrap();
            let submission = EventAdmissionSubmission::new(authored.into_event());
            let original = arkret_canonical::canonical::canonical_json_bytes(&submission).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let target = format!("http://{address}/_arkret/self/events");
            let expected_station = station.clone();
            let expected_metadata = metadata.clone();
            let expected_body = original.clone();
            let expected_method = method.clone();
            // This receiver tests transport signatures and replay identity. It
            // does not fabricate Realm admission, Commit or authorization state.
            let receiver = tokio::spawn(async move {
                let mut nonces = BTreeSet::new();
                let mut originals = BTreeMap::new();
                let mut signatures = BTreeSet::new();
                let policy = SignatureVerificationPolicy::for_scenario(
                    HttpSignatureScenario::AppletManagedDeviceV1,
                    &["content-digest", "idempotency-key"],
                )
                .unwrap();
                for attempt in 0..=retries {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let (line, headers, body) = read_request(&mut stream).await;
                    assert_eq!(line, "POST /_arkret/self/events HTTP/1.1");
                    assert_eq!(body, expected_body);
                    assert_eq!(
                        header(&headers, "destination-service-id"),
                        expected_station.as_str()
                    );
                    assert!(!headers.iter().any(|(name, _)| matches!(
                        name.as_str(),
                        "authorization" | "dpop" | "source-service-id"
                    )));
                    let verified = verify_signed_canonical_json_message(
                        "POST",
                        &target,
                        &address.to_string(),
                        "/_arkret/self/events",
                        headers.iter().map(|(name, value)| (name, value)),
                        false,
                        &body,
                        &public_key,
                        &policy,
                        arkret_canonical::Timestamp::now().as_second(),
                    )
                    .unwrap();
                    assert_eq!(verified.signature_input.key_id, expected_method);
                    let presented = AppletManagedDeviceMetadata::from_header_value(header(
                        &headers,
                        AppletManagedDeviceMetadata::HEADER,
                    ))
                    .unwrap();
                    assert_eq!(presented, expected_metadata);
                    let nonce = &verified.signature_input.nonce;
                    assert_eq!(arkret_canonical::base64url_decode(nonce).unwrap().len(), 16);
                    assert!(
                        nonces.insert(nonce.clone()),
                        "a consumed HTTP nonce cannot authenticate a retry"
                    );
                    assert!(signatures.insert(header(&headers, "signature").to_owned()));
                    let received: EventAdmissionSubmission = serde_json::from_slice(&body).unwrap();
                    let event = &received.event;
                    assert_eq!(event.actor_id, expected_metadata.actor_id);
                    assert!(
                        event
                            .producer_proof
                            .as_ref()
                            .unwrap()
                            .verification_method
                            .as_str()
                            .ends_with(expected_metadata.device_id.as_str())
                    );
                    verify_ed25519_detached_jws_proof_with_digest_suite(
                        event.producer_proof.as_ref().unwrap(),
                        &EventProofBuilder::new().envelope_bytes(event).unwrap(),
                        &event.actor_id,
                        &PublicKeyMaterial::Ed25519Raw {
                            bytes: public_key.to_bytes().to_vec(),
                        },
                        arkret_canonical::DigestSuite::Sha256,
                    )
                    .unwrap();
                    let key = header(&headers, "idempotency-key").to_owned();
                    if let Some(original) = originals.get(&key) {
                        assert_eq!(original, &body);
                    } else {
                        originals.insert(key, body.clone());
                    }
                    // Altering the stable authorization invalidates the transport signature.
                    let mut altered = headers.clone();
                    let mut altered_metadata = presented;
                    altered_metadata.authorization_event_id =
                        EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [84; 32]);
                    altered
                        .iter_mut()
                        .find(|(name, _)| {
                            name.eq_ignore_ascii_case(AppletManagedDeviceMetadata::HEADER)
                        })
                        .unwrap()
                        .1 = altered_metadata.to_header_value().unwrap();
                    assert!(
                        verify_signed_canonical_json_message(
                            "POST",
                            &target,
                            &address.to_string(),
                            "/_arkret/self/events",
                            altered.iter().map(|(name, value)| (name, value)),
                            false,
                            &body,
                            &public_key,
                            &policy,
                            arkret_canonical::Timestamp::now().as_second()
                        )
                        .is_err()
                    );
                    let status = if attempt < retries {
                        "503 Service Unavailable"
                    } else {
                        "200 OK"
                    };
                    stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnull").as_bytes()).await.unwrap();
                }
                assert_eq!(nonces.len(), retries + 1);
                assert_eq!(originals.len(), 1);
            });
            let client = Client::builder(url::Url::parse(&format!("http://{address}/")).unwrap())
                .allow_insecure_localhost()
                .timeout(Duration::from_secs(10))
                .retry(
                    RetryConfig {
                        base_delay: Duration::from_millis(1),
                        ..RetryConfig::standard(retries)
                    }
                    .with_jitter(false),
                )
                .build()
                .unwrap()
                .with_managed_device_http_signer(
                    metadata,
                    station,
                    HttpMessageSigner::new(method, device_key),
                )
                .unwrap();
            let answer: Value = client
                .send_operation_with_options(
                    Operation::SelfEventsCommandSubmitV1,
                    &submission,
                    &ClientRequestOptions::new().idempotency_key("same-original-device-event"),
                )
                .await
                .unwrap();
            assert!(answer.is_null());
            receiver.await.unwrap();
            assert_eq!(
                arkret_canonical::canonical::canonical_json_bytes(&submission).unwrap(),
                original
            );
        }
    }
    #[tokio::test]
    async fn managed_device_claim_retries_original_body_with_fresh_transport_nonce() {
        use arkret_models_crypto::{
            KeyPackagesClaimRequestBody, PeerKeyPackageRequesterAuthorization,
        };
        use ed25519_dalek::Signer as _;
        let key = SigningKey::from_bytes(&[92; 32]);
        let public = key.verifying_key();
        let fingerprint = arkret_canonical::ed25519_pubkey_to_did_key_multibase(public.as_bytes());
        let transport_method = format!("did:key:{fingerprint}#{fingerprint}");
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let account = AccountId::new(
            DidCoreId::new("ak:did_core:webvh:zmanaged").unwrap(),
            station.clone(),
        );
        let device = DeviceId::new("ak:device:01964137-0000-7000-8000-000000000092").unwrap();
        let authorization = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [93; 32]);
        let scope = ScopeRef::Realm {
            realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [94; 32],
            )),
        };
        let metadata = AppletManagedDeviceMetadata {
            actor_id: ActorId::realm(
                arkret_wire::RealmActorId::new(
                    scope.require_realm_id().unwrap().clone(),
                    account.principal_id.clone(),
                )
                .unwrap(),
            ),
            device_id: device.clone(),
            authorization_event_id: authorization.clone(),
            applet_id: AppletId::new("ak:applet:01964137-0000-7000-8000-000000000092").unwrap(),
            effective_scope: scope.clone(),
        };
        let method = format!("did:webvh:zmanaged:managed.example#{device}");
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let mut entropy = [0u8; 32];
        getrandom::fill(&mut entropy).unwrap();
        let id = arkret_canonical::base64url_encode(entropy);
        let mut body:KeyPackagesClaimRequestBody=serde_json::from_value(json!({
            "claim_request_id":id,"target_actor_id":metadata.actor_id,"requester_actor_id":metadata.actor_id,"intended_scope":scope,"mls_group_id":scope.canonical_mls_group_id().unwrap(),"claim_kind":"realm_membership","required_capabilities":["ak.content.v1"],
            "expires_at":arkret_canonical::format_timestamp_canonical(at+jiff::SignedDuration::from_mins(1)),"target_device_ids":[device],"service_binding":{"source_id":station,"destination_id":station},
            "requester_authorization":{"kind":"realm_device","verification_method":method,"requester_device_id":device,"device_authorize_event_id":authorization,"signed_at":arkret_canonical::format_timestamp_canonical(at),"signature":{"verification_method":method,"signature":"AA"}}
        })).unwrap();
        let input = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
            &body.unsigned_request(),
            &body.service_binding,
            &body.requester_authorization,
        )
        .unwrap();
        let PeerKeyPackageRequesterAuthorization::RealmDevice { signature, .. } =
            &mut body.requester_authorization
        else {
            unreachable!()
        };
        *signature = arkret_signatures::keypackages::keypackage_signature_from_bytes(
            &method,
            &key.sign(&input).to_bytes(),
        )
        .unwrap();
        body.validate_shape().unwrap();
        let original = arkret_canonical::canonical_json_bytes(&body).unwrap();
        let expected = original.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected_metadata = metadata.clone();
        let receiver = tokio::spawn(async move {
            let policy = SignatureVerificationPolicy::for_scenario(
                HttpSignatureScenario::AppletManagedDeviceV1,
                &["content-digest", "idempotency-key"],
            )
            .unwrap();
            // A lost outcome permits only the same signed claim and idempotency key.
            let mut previous_nonce = None;
            for _ in 0..2 {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(10), listener.accept())
                        .await
                        .expect("missing managed claim attempt")
                        .unwrap();
                let (line, headers, bytes) = read_request(&mut stream).await;
                assert_eq!(line, "POST /_arkret/self/keys/keypackages/claim HTTP/1.1");
                assert_eq!(bytes, expected);
                assert_eq!(header(&headers, "idempotency-key"), id);
                assert!(!headers.iter().any(|(name, _)| matches!(
                    name.as_str(),
                    "authorization" | "dpop" | "source-service-id"
                )));
                let verified = verify_signed_canonical_json_message(
                    "POST",
                    &format!("http://{address}/_arkret/self/keys/keypackages/claim"),
                    &address.to_string(),
                    "/_arkret/self/keys/keypackages/claim",
                    headers.iter().map(|(k, v)| (k, v)),
                    false,
                    &bytes,
                    &public,
                    &policy,
                    arkret_canonical::Timestamp::now().as_second(),
                )
                .unwrap();
                let received: KeyPackagesClaimRequestBody = serde_json::from_slice(&bytes).unwrap();
                let input = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
                    &received.unsigned_request(),
                    &received.service_binding,
                    &received.requester_authorization,
                )
                .unwrap();
                let PeerKeyPackageRequesterAuthorization::RealmDevice {
                    verification_method,
                    signature,
                    ..
                } = &received.requester_authorization
                else {
                    unreachable!()
                };
                arkret_signatures::keypackages::verify_keypackage_signing_input(
                    public.as_bytes(),
                    verification_method.as_str(),
                    &input,
                    signature,
                )
                .unwrap();
                let metadata = AppletManagedDeviceMetadata::from_header_value(header(
                    &headers,
                    AppletManagedDeviceMetadata::HEADER,
                ))
                .unwrap();
                assert_eq!(metadata, expected_metadata);
                let nonce = verified.signature_input.nonce;
                assert_eq!(
                    arkret_canonical::base64url_decode(&nonce).unwrap().len(),
                    16
                );
                assert_ne!(previous_nonce.as_ref(), Some(&nonce));
                previous_nonce = Some(nonce);
                let status = "503 Service Unavailable";
                stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/problem+json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").as_bytes()).await.unwrap();
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(300), listener.accept())
                    .await
                    .is_err()
            );
        });
        let client = Client::builder(url::Url::parse(&format!("http://{address}/")).unwrap())
            .allow_insecure_localhost()
            .timeout(Duration::from_secs(10))
            .retry(
                RetryConfig {
                    base_delay: Duration::from_millis(1),
                    ..RetryConfig::standard(1)
                }
                .with_jitter(false),
            )
            .build()
            .unwrap()
            .with_managed_device_http_signer(
                metadata,
                station,
                HttpMessageSigner::new(transport_method, key),
            )
            .unwrap();
        assert!(matches!(
            client.keypackages_claim(&body).await,
            Err(crate::Error::Api { status: 503, .. })
        ));
        receiver.await.unwrap();
        assert_eq!(
            arkret_canonical::canonical_json_bytes(&body).unwrap(),
            original
        );
    }
}
