//! Server-describe, identity, and directory endpoint methods on [`Client`].

use arkret_models_discovery::{
    DirectoryRealmSearchResponseBody, DirectoryResolveRealmRequestBody,
    DirectorySearchRealmsRequestBody, PublicRealmDirectoryEntry, ServiceDescribe,
    ServiceRequirements,
};
use arkret_models_identity::actor_profile_operations::{
    ActorProfileResolveRequestBody, ActorProfileResolveResponseBody,
};
use arkret_models_identity::{
    AuthenticatedServiceResolution, PrincipalResolutionAuditEvidence,
    PrincipalResolutionAuditRequestBody, PublicPrincipalResolution,
};
use arkret_wire::{DidCoreId, ServiceKind, ServiceOperationId as Operation};

use crate::request::bind;
use crate::{Client, Error, Result};

impl Client {
    /// Reconstruct a Human PCR founding anchor from this Station's public
    /// method history. The committed DID selects a SCID, never an HTTP origin.
    /// The historical cut is independently checked against the original event.
    pub async fn hosted_registration_anchor(
        &self,
        target: &arkret_models_identity::ResolutionCommitment,
    ) -> Result<arkret_models_identity::PrincipalRegistrationAnchor> {
        let (scid, ..) = arkret_identity::did_webvh_parts(&target.did)
            .ok_or_else(|| Error::Protocol("expected a webvh registration DID".into()))?;
        if scid.is_empty() || !scid.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Error::Protocol("invalid webvh SCID".into()));
        }
        let log = self.hosted_method_file(&scid, "did.jsonl").await?;
        let history = arkret_identity::verify_did_webvh_v1_log_bytes(&target.did, &log)
            .map_err(|e| Error::Protocol(e.to_string()))?;
        let witnesses = if history
            .requires_witnesses()
            .map_err(|e| Error::Protocol(e.to_string()))?
        {
            let bytes = self.hosted_method_file(&scid, "did-witness.json").await?;
            // Online records may arrive in any order. Authenticate and
            // normalize them before freezing the original registration cut.
            arkret_identity::verify_did_webvh_v1_online_history_bytes(
                &target.did,
                &log,
                Some(&bytes),
            )
            .map_err(|error| Error::Protocol(error.to_string()))?
            .matched_witness_records
        } else {
            Vec::new()
        };
        arkret_identity::recover_principal_registration_anchor(
            target,
            &history.raw_entries,
            &witnesses,
        )
        .map_err(|e| Error::Protocol(e.to_string()))
    }

    async fn hosted_method_file(&self, scid: &str, file: &str) -> Result<Vec<u8>> {
        let mut url = self.base_url.clone();
        url.set_path(&format!("/u/{scid}/{file}"));
        url.set_query(None);
        url.set_fragment(None);
        self.validate_egress_url(&url)?;
        // Method files are not Arkret operations. Never apply a session
        // grant, DPoP proof or service signer to their requests.
        let request = self.http.get(url.clone());
        let request = request.timeout(crate::SERVICE_RESOLUTION_FETCH_TIMEOUT);
        #[cfg(not(target_arch = "wasm32"))]
        let response = request
            .send()
            .await
            .map_err(crate::client_internals::transport_error)?;
        #[cfg(target_arch = "wasm32")]
        let response = crate::endpoints::fetch_prepared(
            request
                .build()
                .map_err(crate::client_internals::transport_error)?,
        )
        .await?;
        if response.status() != reqwest::StatusCode::OK || response.url() != &url {
            return Err(Error::Protocol(
                "Station method file unavailable or redirected".into(),
            ));
        }
        crate::client_internals::read_body_limited(
            response,
            arkret_identity::DID_WEB_MAX_DOCUMENT_BYTES * 32,
        )
        .await
    }

    /// Read this authenticated Account's current principal projection and unique PCR.
    pub async fn current_principal(
        &self,
        request: &arkret_wire::AccountId,
    ) -> Result<arkret_models_identity::CurrentPrincipalResponseBody> {
        request.validate()?;
        let outcome: arkret_models_identity::CurrentPrincipalResponseBody = self
            .get_operation(Operation::SelfAccountCurrentPrincipalResourceGetV1)
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Read the own-Station verified route and signing keys of the media
    /// service anchored by one joined Realm
    /// (`sync/server-trusted-results.md` §5.9).
    ///
    /// `accepted_service_id` is the `service_id` the caller already installed
    /// from the Realm's accepted `settings.media_service` cell. A route that
    /// does not match it is rejected here rather than adopted.
    pub async fn media_service_binding(
        &self,
        request: &arkret_models_identity::MediaServiceBindingRequestBody,
        accepted_service_id: &DidCoreId,
    ) -> Result<arkret_models_identity::MediaServiceBindingResponseBody> {
        request.validate()?;
        let outcome: arkret_models_identity::MediaServiceBindingResponseBody = self
            .send_operation(Operation::SelfMediaServiceBindingReadResolveV1, request)
            .await?;
        outcome.validate_for_request(request, accepted_service_id)?;
        Ok(outcome)
    }

    /// Read the authenticated account's exact Principal Control Realm lineage.
    ///
    /// The authority pair is an explicit selector: the server must not choose
    /// an implicit current PCR when more than one lineage exists.
    pub async fn principal_resolution_audit(
        &self,
        request: &PrincipalResolutionAuditRequestBody,
    ) -> Result<PrincipalResolutionAuditEvidence> {
        request.validate()?;
        let evidence: PrincipalResolutionAuditEvidence = self
            .send_operation(Operation::SelfIdentityResolutionAuditReadListV1, request)
            .await?;
        evidence.validate_for_request(request)?;
        Ok(evidence)
    }

    /// Resolve co-member global Actor Profiles through the only outward
    /// carrier for PCR-resident profile state.
    ///
    /// `realm_id` is the authorization basis: the caller and every returned
    /// actor must be current effective joined members of it, and it must not be
    /// a Principal Control Realm. Every requested actor comes back exactly once
    /// across `profiles` and `failures`, and every per-actor failure is the
    /// single `profile_unavailable` value, so the response cannot be used to
    /// probe membership or account existence.
    ///
    /// Only that batch-wide invariant is enforced here. Whether an individual
    /// row's Event, projection and actor agree is a per-row fact, so it is left
    /// to the consumer through
    /// [`validate_resolved_actor_profile`](arkret_models_collaboration::actor_profile_resolution::validate_resolved_actor_profile):
    /// a caller degrades that one actor to unavailable rather than losing the
    /// rows that were fine, which is what the single-valued per-actor failure
    /// vocabulary is for. The returned profile projection is already bound to
    /// an accepted authority commit reference.
    pub async fn actor_profile_resolve(
        &self,
        request: &ActorProfileResolveRequestBody,
    ) -> Result<ActorProfileResolveResponseBody> {
        request.validate()?;
        let outcome: ActorProfileResolveResponseBody = self
            .send_operation(Operation::SelfActorProfileReadResolveV1, request)
            .await?;
        outcome.validate_covers(&request.actor_ids)?;
        Ok(outcome)
    }

    /// Fetch the current public principal resolution projection without
    /// persisting a remote binding.
    ///
    /// This surface carries no PCR material and therefore has no history
    /// selector. Sensitive callers must still verify the projection attestation
    /// and run the method adapter themselves.
    pub async fn open_principal_resolution(
        &self,
        principal_id: &DidCoreId,
        station_id: &DidCoreId,
    ) -> Result<PublicPrincipalResolution> {
        let path = bind(
            Operation::OpenPrincipalResolutionResourceGetV1,
            principal_id.as_str(),
        )?;
        let builder = self
            .public_request(path)?
            .query(&[("station_id", station_id.as_str())]);
        let resolution: PublicPrincipalResolution = self.send_json(builder).await?;
        resolution
            .validate_attestation_binding()
            .map_err(|error| Error::Protocol(error.to_string()))?;
        Ok(resolution)
    }

    /// Fetch the current authenticated resolution closure for one stable service id.
    ///
    /// Unlike `ServiceDescribe`, this response retains the signed route record,
    /// method-native history evidence, and normalized DID document together.
    /// The returned shape is not trusted until
    /// [`arkret_identity::verify_current_service_resolution`] verifies it.
    pub async fn open_service_resolution(
        &self,
        service_id: &DidCoreId,
    ) -> Result<AuthenticatedServiceResolution> {
        let path = bind(
            Operation::OpenServiceResolutionResourceGetV1,
            service_id.as_str(),
        )?;
        let builder = self.public_request(path)?;
        self.send_json_limited(builder, 1024 * 1024).await
    }

    pub async fn describe(&self) -> Result<ServiceDescribe> {
        let builder = self.public_request(Operation::ServerReadDescribeV1)?;
        let description: ServiceDescribe = self.send_json(builder).await?;
        description.validate()?;
        Ok(description)
    }

    /// Fetches the description for exactly one co-located service role.
    pub async fn describe_for_role(&self, service_kind: ServiceKind) -> Result<ServiceDescribe> {
        if !service_kind.valid_in("service_describe") {
            return Err(Error::Protocol(format!(
                "service_kind {} is not valid for service describe",
                service_kind.as_str()
            )));
        }
        if service_kind == ServiceKind::DirectoryService {
            return self.directory_describe().await;
        }
        let builder = self
            .public_request(Operation::ServerReadDescribeV1)?
            .query(&[("service_kind", service_kind.as_str())]);
        let description: ServiceDescribe = self.send_json(builder).await?;
        description.validate()?;
        ServiceRequirements::new()
            .service_kind(service_kind)
            .verify(&description)?;
        Ok(description)
    }

    pub async fn directory_describe(&self) -> Result<ServiceDescribe> {
        let builder = self.public_request(Operation::FindDirectoryReadDescribeV1)?;
        let description: ServiceDescribe = self.send_json(builder).await?;
        description.validate()?;
        ServiceRequirements::new()
            .service_kind(ServiceKind::DirectoryService)
            .verify(&description)?;
        Ok(description)
    }

    pub async fn directory_search_realms(
        &self,
        request: &DirectorySearchRealmsRequestBody,
    ) -> Result<DirectoryRealmSearchResponseBody> {
        let builder = self.public_request(Operation::FindDirectoryRealmReadSearchV1)?;
        let page: DirectoryRealmSearchResponseBody = self
            .send_json(self.canonical_json_body(builder, request)?)
            .await?;
        if page.has_more != page.next_cursor.is_some() || page.next_cursor.as_deref() == Some("") {
            return Err(Error::Protocol(
                "inconsistent directory search pagination".into(),
            ));
        }
        Ok(page)
    }

    pub async fn directory_resolve_realm(
        &self,
        request: &DirectoryResolveRealmRequestBody,
    ) -> Result<PublicRealmDirectoryEntry> {
        let builder = self.public_request(Operation::FindDirectoryRealmReadResolveV1)?;
        self.send_json(self.canonical_json_body(builder, request)?)
            .await
    }
}
