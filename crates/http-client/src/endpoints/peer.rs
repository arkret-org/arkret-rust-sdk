//! Typed service-authenticated peer query endpoints.

use arkret_models_crypto::keys::{PeerKeysQueryRequestBody, PeerKeysQueryResponseBody};
use arkret_wire::ServiceOperationId as Operation;

use crate::{Client, Result};

impl Client {
    /// Query the governing Station on behalf of the authenticated original account.
    /// The caller supplies the independently verified Realm chain and its
    /// current station route. A response header cannot establish that route.
    pub async fn peer_exact_current_state(
        &self,
        authority: &arkret_identity::VerifiedRealmAuthority,
        request: &arkret_models_applet::exact_current_state::PeerExactCurrentStateReadRequestBody,
        route: &arkret_models_identity::identity_resolution::VerifiedServiceRoute,
    ) -> Result<arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody> {
        use arkret_models_applet::exact_current_state::validate_peer_exact_source;

        use crate::client_internals::{MAX_RESPONSE_BODY_BYTES, read_body_limited};
        let unavailable = || Error::Protocol("revision_unavailable".into());
        request.validate()?;
        let destination = authority.current_service_id();
        // A verified historical chain has no live current assertion.
        let current = || {
            let now = Timestamp::now();
            authority
                .current_assertion_expires_at()
                .is_some_and(|expiry| now < expiry)
                && route.is_routable_at(now)
        };
        if authority.realm_id() != &request.realm_id
            || route.service_id() != destination
            || route.service_kind() != "station"
            || !current()
            || self.base_url().scheme() != "https"
            || self.base_url().as_str() != route.base_url()
            || !route.base_url().ends_with('/')
        {
            return Err(unavailable());
        }
        let expected_url = self.base_url().join(
            Operation::PeerCurrentStateReadExactV1
                .descriptor()
                .http_path
                .trim_start_matches('/'),
        )?;
        let builder = self
            .service_request(Operation::PeerCurrentStateReadExactV1)?
            .header(
                crate::HEADER_SOURCE_SERVICE_ID,
                request.requester_account_id.station_id.as_str(),
            )
            .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(arkret_canonical::canonical_json_bytes(request)?);
        let raw = self
            .execute_with_replay_policy(
                builder,
                true,
                Some(arkret_signatures::http_signature::HttpSignatureScenario::ServiceToServiceV1),
            )
            .await
            .map_err(|error| match error {
                Error::Http(_) => unavailable(),
                other => other,
            })?;
        if raw.status().is_redirection() || raw.url() != &expected_url || !current() {
            return Err(unavailable());
        }
        let raw = Self::require_success(raw).await?;
        if raw.status() != reqwest::StatusCode::OK {
            return Err(unavailable());
        }
        validate_peer_exact_source(
            destination,
            route.service_id(),
            raw.headers()
                .get_all(crate::HEADER_SOURCE_SERVICE_ID)
                .iter()
                .map(|field| field.as_bytes()),
        )
        .map_err(|_| unavailable())?;
        let bytes = read_body_limited(raw, MAX_RESPONSE_BODY_BYTES)
            .await
            .map_err(|_| unavailable())?;
        if !current() {
            return Err(unavailable());
        }
        let response: arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody =
            crate::client_internals::decode_json(&bytes).map_err(|_| unavailable())?;
        response
            .validate_for_request(&request.self_request(), authority.current_generation())
            .map_err(|_| unavailable())?;
        Ok(response)
    }

    /// Read one destination Station's device directory and published prekey
    /// bundles on behalf of a local account (`device-lifecycle.md` §8.2.1).
    ///
    /// The requesting Station authenticates itself; it never forwards the
    /// client's SessionGrant or DPoP proof. Rows come back with the origin's own
    /// attestation, and a fetch that fails is a `device_directory_unavailable`
    /// failure row rather than an omitted row or an empty device set.
    pub async fn peer_keys_query(
        &self,
        request: &PeerKeysQueryRequestBody,
    ) -> Result<PeerKeysQueryResponseBody> {
        request.validate()?;
        request.destination_station_id()?;
        let outcome: PeerKeysQueryResponseBody = self
            .send_operation(Operation::PeerKeysReadLookupV1, request)
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }
}

use arkret_canonical::Timestamp;
use arkret_models_applet::{PeerRealmActorMaterialRequestBody, RealmActorMaterialResponseBody};
use arkret_models_collaboration::call_invitation::{
    CallInvitationAdmissionDecision, CallInvitationAdmissionRequestBody,
    CallInvitationSendRequestBody, CallInvitationSendResponseBody, ConsentCurrentReadRequestBody,
    ConsentCurrentReadResponseBody,
};
use arkret_models_collaboration::consent_operations::{
    ConsentRequestResponseBody, PeerConsentRequestBody,
};
use arkret_models_collaboration::consent_private::{
    ConsentPrivateEffectsPublishRequestBody, ConsentPrivateEffectsPublishResponseBody,
    ConsentPrivateProxyRequestBody, ConsentPrivateProxyResponseBody,
};
use arkret_models_collaboration::contact_operations::{
    PeerContactSubmitRequestBody, PeerContactSubmitResponseBody,
};
use arkret_models_collaboration::objects::blob::BlobUploadResponseBody;
use arkret_models_collaboration::objects::capture_blob::CaptureBlobUpload;
use arkret_models_collaboration::objects::media::{
    CallMediaTokenExchangeResponseBody, PeerCallMediaTokenRequestBody,
};
use arkret_models_crypto::{
    KeyPackagesClaimRequestBody, PeerKeyPackagesClaimQueryRequestBody,
    PeerKeyPackagesClaimQueryResponseBody,
};
use arkret_models_kernel::account_lifecycle::{
    AccountStatusPublicationRequestBody, AccountStatusPublicationResponseBody,
    AccountStatusResolveRequestBody, AccountStatusResolveResponseBody,
};
use arkret_models_kernel::governance::erasure::{ErasureReceipt, ErasureReceiptSubmitResponseBody};
use arkret_models_kernel::governance::invite_addressing::{
    InviteDeliveryRequestBody, InviteDeliveryResponseBody,
};
use arkret_wire::{DidCoreId, IdempotencyKey, TrustDomainId};

use crate::request::{PlannedRequest, Target, bind};
use crate::{Error, HEADER_IDEMPOTENCY_KEY};

/// Independently established domains for a signed Station-to-Station request.
/// This transport layer does not verify the authority of returned originals.
#[derive(Clone, Copy, Debug)]
pub struct PeerTrustDomains<'a> {
    pub source: &'a TrustDomainId,
    pub destination: &'a TrustDomainId,
}

impl Client {
    fn service_pair(&self) -> Result<&(DidCoreId, DidCoreId)> {
        self.service_signature_identity
            .as_ref()
            .filter(|_| self.http_message_signer.is_some())
            .ok_or_else(|| {
                Error::Protocol("a configured service signer and destination are required".into())
            })
    }

    fn peer_request(
        &self,
        target: impl Into<Target>,
        domains: PeerTrustDomains<'_>,
    ) -> Result<PlannedRequest> {
        self.service_pair()?;
        Ok(self
            .operation_request(target)?
            .header("Source-Trust-Domain", domains.source.as_str())
            .header("Destination-Trust-Domain", domains.destination.as_str()))
    }

    async fn peer_json<T: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        operation: Operation,
        domains: PeerTrustDomains<'_>,
        request: &T,
        key: Option<&str>,
    ) -> Result<R> {
        let mut builder = self.peer_request(operation, domains)?;
        if let Some(key) = key {
            crate::client_internals::validate_header_value(HEADER_IDEMPOTENCY_KEY, key)?;
            let max = match operation {
                Operation::PeerContactCommandSubmitV1 => 512,
                Operation::PeerInvitesCommandSubmitV1 => 256,
                _ => 128,
            };
            if key.len() > max {
                return Err(Error::Protocol(
                    "peer idempotency key exceeds operation limit".into(),
                ));
            }
            builder = builder.header(HEADER_IDEMPOTENCY_KEY, key);
        }
        self.send_json(self.canonical_json_body(builder, request)?)
            .await
    }

    pub async fn peer_publish_account_status(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &AccountStatusPublicationRequestBody,
        key: &IdempotencyKey,
    ) -> Result<AccountStatusPublicationResponseBody> {
        request.validate_shape()?;
        let response: AccountStatusPublicationResponseBody = self
            .peer_json(
                Operation::PeerAccountStatusCommandSubmitV1,
                domains,
                request,
                Some(key.as_str()),
            )
            .await?;
        response.validate_for_request(request)?;
        Ok(response)
    }

    pub async fn peer_resolve_account_status(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &AccountStatusResolveRequestBody,
    ) -> Result<AccountStatusResolveResponseBody> {
        request.validate()?;
        if self.service_pair()?.1 != request.account_authority_id {
            return Err(Error::Protocol("account authority mismatch".into()));
        }
        let response: AccountStatusResolveResponseBody = self
            .peer_json(
                Operation::PeerAccountStatusReadResolveV1,
                domains,
                request,
                None,
            )
            .await?;
        response.validate_for_request(request)?;
        Ok(response)
    }

    pub async fn peer_relay_call_invitation(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &CallInvitationSendRequestBody,
    ) -> Result<CallInvitationSendResponseBody> {
        request
            .invitation
            .validate_for_envelope(&request.envelope)?;
        self.peer_json(
            Operation::PeerCallInvitationCommandRelayV1,
            domains,
            request,
            None,
        )
        .await
    }

    pub async fn peer_call_invitation_admission(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &CallInvitationAdmissionRequestBody,
        generation: u64,
    ) -> Result<CallInvitationAdmissionDecision> {
        request.validate()?;
        let decision: CallInvitationAdmissionDecision = self
            .peer_json(
                Operation::PeerCallInvitationAdmissionReadResolveV1,
                domains,
                request,
                None,
            )
            .await?;
        decision.validate_for_request(request, generation, Timestamp::now())?;
        Ok(decision)
    }

    /// Verify the signed participant binding with the media authority before use.
    pub async fn peer_issue_call_media_token(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &PeerCallMediaTokenRequestBody,
    ) -> Result<CallMediaTokenExchangeResponseBody> {
        self.peer_json(
            Operation::PeerCallMediaTokenExchangeIssueV1,
            domains,
            request,
            None,
        )
        .await
    }

    pub async fn peer_consent_proxy(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &ConsentPrivateProxyRequestBody,
    ) -> Result<ConsentPrivateProxyResponseBody> {
        request.validate_for_send(&self.service_pair()?.0, Timestamp::now())?;
        let outcome: ConsentPrivateProxyResponseBody = self
            .peer_json(Operation::PeerConsentCommandProxyV1, domains, request, None)
            .await?;
        outcome.validate_for_request(request, Timestamp::now())?;
        Ok(outcome)
    }

    pub async fn peer_request_consent(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &PeerConsentRequestBody,
        key: &IdempotencyKey,
    ) -> Result<ConsentRequestResponseBody> {
        request.request().validate()?;
        if self.service_pair()?.1 != request.holder_account_id.station_id {
            return Err(Error::Protocol("consent holder Station mismatch".into()));
        }
        self.peer_json(
            Operation::PeerConsentCommandRequestV1,
            domains,
            request,
            Some(key.as_str()),
        )
        .await
    }

    pub async fn peer_publish_consent_effects(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &ConsentPrivateEffectsPublishRequestBody,
        realm: &arkret_wire::RealmId,
        current_service: &DidCoreId,
        generation: u64,
    ) -> Result<ConsentPrivateEffectsPublishResponseBody> {
        let (source, destination) = self.service_pair()?;
        request.validate_for_authority(
            source,
            destination,
            realm,
            current_service,
            generation,
            Timestamp::now(),
        )?;
        let outcome: ConsentPrivateEffectsPublishResponseBody = self
            .peer_json(
                Operation::PeerConsentEffectCommandPublishV1,
                domains,
                request,
                None,
            )
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Independently verify the PCR authority and JWS before using this result.
    pub async fn peer_consent_current(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &ConsentCurrentReadRequestBody,
        generation: u64,
    ) -> Result<ConsentCurrentReadResponseBody> {
        request.validate()?;
        let outcome: ConsentCurrentReadResponseBody = self
            .peer_json(Operation::PeerConsentReadCurrentV1, domains, request, None)
            .await?;
        outcome.validate_for_request(request, generation, Timestamp::now())?;
        Ok(outcome)
    }

    pub async fn peer_submit_contact(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &PeerContactSubmitRequestBody,
        key: &IdempotencyKey,
    ) -> Result<PeerContactSubmitResponseBody> {
        let outcome: PeerContactSubmitResponseBody = self
            .peer_json(
                Operation::PeerContactCommandSubmitV1,
                domains,
                request,
                Some(key.as_str()),
            )
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    pub async fn peer_submit_erasure_receipt(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &ErasureReceipt,
        key: &IdempotencyKey,
    ) -> Result<ErasureReceiptSubmitResponseBody> {
        request.validate_minimal()?;
        let outcome: ErasureReceiptSubmitResponseBody = self
            .peer_json(
                Operation::PeerErasureReceiptCommandSubmitV1,
                domains,
                request,
                Some(key.as_str()),
            )
            .await?;
        let id = match &outcome {
            ErasureReceiptSubmitResponseBody::Accepted(row) => &row.receipt_id,
            ErasureReceiptSubmitResponseBody::Rejected(row) => &row.receipt_id,
        };
        if id != &request.receipt_id {
            return Err(Error::Protocol(
                "peer returned another receipt identity".into(),
            ));
        }
        Ok(outcome)
    }

    pub async fn peer_erasure_receipt(
        &self,
        domains: PeerTrustDomains<'_>,
        receipt_id: &str,
        issuer: &DidCoreId,
    ) -> Result<ErasureReceipt> {
        let builder = self
            .peer_request(
                bind(Operation::PeerErasureReceiptResourceGetV1, receipt_id)?,
                domains,
            )?
            .query(&[("issuer_id", issuer.as_str())]);
        let receipt: ErasureReceipt = self.send_json(builder).await?;
        receipt.validate_minimal()?;
        if receipt.receipt_id != receipt_id || &receipt.issuer_id != issuer {
            return Err(Error::Protocol("erasure receipt or issuer mismatch".into()));
        }
        Ok(receipt)
    }

    pub async fn peer_deliver_invite(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &InviteDeliveryRequestBody,
        key: &IdempotencyKey,
    ) -> Result<InviteDeliveryResponseBody> {
        request.validate_for_submission()?;
        if self.service_pair()?.1 != request.invite_address.account_id.station_id {
            return Err(Error::Protocol(
                "invite destination Station mismatch".into(),
            ));
        }
        self.peer_json(
            Operation::PeerInvitesCommandSubmitV1,
            domains,
            request,
            Some(key.as_str()),
        )
        .await
    }

    pub async fn peer_claim_key_packages(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &KeyPackagesClaimRequestBody,
    ) -> Result<PeerKeyPackagesClaimQueryResponseBody> {
        let invalid = |_| Error::Protocol("invalid peer KeyPackage claim".into());
        request.validate_shape().map_err(invalid)?;
        let (source, destination) = self.service_pair()?;
        if source != &request.service_binding.source_id
            || destination != &request.service_binding.destination_id
        {
            return Err(Error::Protocol("claim service binding mismatch".into()));
        }
        let outcome: PeerKeyPackagesClaimQueryResponseBody = self
            .peer_json(
                Operation::PeerKeysKeypackagesCommandClaimV1,
                domains,
                request,
                Some(request.claim_request_token.as_str()),
            )
            .await?;
        outcome.validate_command_shape().map_err(invalid)?;
        if outcome.claim_request_token != request.claim_request_token {
            return Err(Error::Protocol("claim token mismatch".into()));
        }
        if let Some(claim) = &outcome.claim_outcome {
            claim.validate_for_request(request).map_err(invalid)?;
        }
        if let Some(receipt) = &outcome.terminal_receipt
            && receipt.request_digest.as_str() != arkret_canonical::canonical_sha256(request)?
        {
            return Err(Error::Protocol("terminal claim digest mismatch".into()));
        }
        Ok(outcome)
    }

    pub async fn peer_resolve_key_package_claim(
        &self,
        domains: PeerTrustDomains<'_>,
        request: &PeerKeyPackagesClaimQueryRequestBody,
    ) -> Result<PeerKeyPackagesClaimQueryResponseBody> {
        request
            .validate_shape()
            .map_err(|_| Error::Protocol("invalid peer KeyPackage claim query".into()))?;
        let outcome: PeerKeyPackagesClaimQueryResponseBody = self
            .peer_json(
                Operation::PeerKeysKeypackageClaimReadResolveV1,
                domains,
                request,
                None,
            )
            .await?;
        outcome
            .validate_shape()
            .map_err(|_| Error::Protocol("invalid peer KeyPackage claim outcome".into()))?;
        // A consume receipt commits to the signed consume request, not the claim.
        if outcome.claim_request_token != request.claim_request_token
            || outcome
                .claim_outcome
                .as_ref()
                .is_some_and(|claim| claim.claim_receipt.request_digest != request.request_digest)
            || outcome
                .terminal_receipt
                .as_ref()
                .is_some_and(|receipt| receipt.request_digest != request.request_digest)
        {
            return Err(Error::Protocol(
                "claim token or request digest mismatch".into(),
            ));
        }
        Ok(outcome)
    }

    pub async fn peer_realm_actor_material(
        &self,
        request: &PeerRealmActorMaterialRequestBody,
    ) -> Result<RealmActorMaterialResponseBody> {
        request.validate_source(&self.service_pair()?.0)?;
        let outcome: RealmActorMaterialResponseBody = self
            .send_operation(Operation::PeerRealmActorMaterialReadResolveV1, request)
            .await?;
        outcome.validate_for_request(
            &request.request,
            &arkret_wire::ActorId::account(request.requester_account_id.clone()),
            Timestamp::now(),
        )?;
        Ok(outcome)
    }

    /// Upload frozen ciphertext only. A matching Blob result does not authorize publication.
    pub async fn upload_capture_blob(
        &self,
        upload: &CaptureBlobUpload<'_>,
        key: &IdempotencyKey,
    ) -> Result<BlobUploadResponseBody> {
        upload
            .artifact()
            .validate_service(&self.service_pair()?.0)?;
        let form = upload.multipart()?;
        let builder = self
            .operation_request(Operation::EdgeCaptureBlobCommandUploadV1)?
            .header(HEADER_IDEMPOTENCY_KEY, key.as_str())
            .header("Content-Type", form.content_type())
            .body(form.parts().concat());
        let outcome = self.send_json(builder).await?;
        upload.check_response(&outcome)?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod peer_transport_tests {
    use super::*;

    #[test]
    fn peer_plan_separates_trust_domains_and_replaces_session_credentials() {
        let client = Client::builder("https://example.org/".parse().unwrap())
            .auth(crate::Auth::Bearer("session".into()))
            .build()
            .unwrap()
            .with_service_http_signer(
                DidCoreId::new("ak:did_core:web:source.example").unwrap(),
                DidCoreId::new("ak:did_core:web:destination.example").unwrap(),
                crate::HttpMessageSigner::new(
                    "did:web:source.example#key",
                    ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
                ),
            );
        let source = TrustDomainId::new("ak:trust_domain:origin.example").unwrap();
        let destination = TrustDomainId::new("ak:trust_domain:target.example").unwrap();
        let request = client
            .peer_request(
                Operation::PeerAccountStatusReadResolveV1,
                PeerTrustDomains {
                    source: &source,
                    destination: &destination,
                },
            )
            .unwrap()
            .build()
            .unwrap();
        let headers = request.headers();
        assert_eq!(headers["source-trust-domain"], source.as_str());
        assert_eq!(headers["destination-trust-domain"], destination.as_str());
        assert_eq!(
            headers[crate::HEADER_SOURCE_SERVICE_ID],
            "ak:did_core:web:source.example"
        );
        assert_eq!(
            headers[crate::HEADER_DESTINATION_SERVICE_ID],
            "ak:did_core:web:destination.example"
        );
        assert!(!headers.contains_key("authorization"));
    }

    #[test]
    fn peer_plans_require_service_credentials_even_with_session_authentication() {
        let client = Client::builder("https://example.org/".parse().unwrap())
            .auth(crate::Auth::Bearer("session".into()))
            .build()
            .unwrap();
        let domain = TrustDomainId::new("ak:trust_domain:example.org").unwrap();
        assert!(
            client
                .peer_request(
                    Operation::PeerAccountStatusReadResolveV1,
                    PeerTrustDomains {
                        source: &domain,
                        destination: &domain
                    }
                )
                .is_err()
        );
    }
}
