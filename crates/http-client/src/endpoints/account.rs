//! Session-grant, account-subscribe, contacts, and direct-conversation
//! endpoint methods on [`Client`].

use arkret_identity::VerifiedSubmission;
use arkret_models_collaboration::consent_operations::{
    ConsentRequestRequestBody, ConsentRequestResponseBody,
};
use arkret_models_collaboration::contact_operations::{
    ContactAcceptRequestBody, ContactOperationRequestBody, ContactPage, ContactPrestateRequestBody,
    ContactPrestateResponseBody, ContactRejectRequestBody, ContactRejectResponseBody,
    ContactRequestResponseBody, ContactRespondResponseBody, ContactScopeUpdateRequestBody,
    ContactScopeUpdateResponseBody, ContactTombstoneRequestBody, ContactTombstoneResponseBody,
};
use arkret_models_collaboration::direct_conversation::{
    DirectConversationResolveRequestBody, DirectConversationResolveResponseBody,
};
use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountSubscribeBatch, AccountSubscribeFrame, AccountSubscribeFrameKind,
    AccountSubscribeParameters, AccountSubscribeReadAction, AccountSyncRoundBudget,
    StreamTraceValidator,
};
use arkret_models_identity::{
    AccountHandoffRequestBody, AccountHandoffResponseBody, AccountLogoutRequestBody,
    AccountLogoutResponseBody, AccountOnboardingState, IdentityAbandonmentRequestBody,
    IdentityAbandonmentResponseBody,
};
use arkret_models_kernel::account_operations::{
    AccountRegisterRequestBody, AccountRegisterResponseBody, AccountView,
};
use arkret_models_kernel::device_pairing::{
    AccountDevicePairRequestBody, AccountDevicePairResponseBody, DevicePairingCodeClaimRequestBody,
    DevicePairingCodeClaimResponseBody, DevicePairingCreateRequestBody,
    DevicePairingCreateResponseBody, DevicePairingResolveRequestBody,
    DevicePairingResolveResponseBody, DevicePairingStatusRequestBody,
    DevicePairingStatusResponseBody,
};
use arkret_models_kernel::governance::invite_addressing::InviteReceivePolicy;
#[cfg(all(test, not(target_arch = "wasm32")))]
use arkret_models_kernel::session_grants::{
    AgentSessionGrantProofInput, AgentSessionGrantSigningInput, AgentSessionGrantTarget,
    RequestedAgentSessionGrantScope,
};
use arkret_models_kernel::session_grants::{
    SessionGrantRefreshRequestBody, SessionGrantRequestBody, SessionGrantResponseBody,
};
use arkret_wire::ServiceOperationId as Operation;
use reqwest::header::CONTENT_TYPE;

use crate::client_internals::{Response, trim_ascii};
use crate::{AccountSubscribeFolder, Client, ClientRequestOptions, Error, Result};

#[cfg(not(target_arch = "wasm32"))]
type BoxAccountSubscribeFrameStream =
    std::pin::Pin<Box<dyn futures_util::Stream<Item = Result<AccountSubscribeFrame>> + Send>>;

#[cfg(target_arch = "wasm32")]
type BoxAccountSubscribeFrameStream =
    std::pin::Pin<Box<dyn futures_util::Stream<Item = Result<AccountSubscribeFrame>>>>;

impl Client {
    /// A transport timeout leaves this same request id unresolved. Recover with the original key.
    pub async fn request_account_erasure(
        &self,
        request: &arkret_models_identity::AccountRequestErasureRequestBody,
    ) -> Result<arkret_models_identity::AccountRequestErasureResponseBody> {
        if !matches!(&self.auth,Some(crate::Auth::Dpop(auth)) if auth.access_token().is_some()) {
            return Err(Error::Protocol("erasure requires a DPoP grant".into()));
        }
        let response: arkret_models_identity::AccountRequestErasureResponseBody = self
            .send_operation(Operation::GateAccountErasureRequestCommandCreateV1, request)
            .await?;
        response.validate()?;
        if response.application.request_id != request.request_id {
            return Err(Error::Protocol("erasure request id mismatch".into()));
        }
        Ok(response)
    }

    /// Send only the signed recovery object, even if the former session is still configured.
    pub async fn recover_account_erasure(
        &self,
        request: &arkret_models_identity::AccountErasureRecoverRequestBody,
    ) -> Result<arkret_models_identity::AccountRequestErasureResponseBody> {
        let mut client = self.clone();
        client.auth = None;
        let response: arkret_models_identity::AccountRequestErasureResponseBody = client
            .send_operation(
                Operation::GateAccountErasureRequestCommandRecoverV1,
                request,
            )
            .await?;
        response.validate()?;
        if response.application.request_id != request.request_id
            || response.application.account_id != request.account_id
        {
            return Err(Error::Protocol(
                "recovered a different erasure application".into(),
            ));
        }
        Ok(response)
    }

    /// Reuse the original holder's proof callback with only the scoped read token.
    pub async fn account_erasure_status(
        &self,
        accepted: &arkret_models_identity::AccountRequestErasureResponseBody,
    ) -> Result<arkret_models_kernel::governance::erasure::AccountErasureStatusResponseBody> {
        self.account_erasure_status_page(accepted, None).await
    }

    /// Read one page from the original holder's frozen evidence cut.
    pub async fn account_erasure_status_page(
        &self,
        accepted: &arkret_models_identity::AccountRequestErasureResponseBody,
        cursor: Option<&arkret_wire::Cursor>,
    ) -> Result<arkret_models_kernel::governance::erasure::AccountErasureStatusResponseBody> {
        accepted.validate()?;
        let mut client = self.clone();
        let Some(crate::Auth::Dpop(holder)) = &mut client.auth else {
            return Err(Error::Protocol("erasure holder key unavailable".into()));
        };
        holder.access_token = Some(accepted.read_grant.erasure_status_token.clone());
        let target = crate::request::bind(
            Operation::GateAccountErasureRequestResourceGetV1,
            &accepted.application.request_id,
        )?;
        let mut request = client.operation_request(target)?;
        if let Some(cursor) = cursor {
            request = request.query(&[("cursor", cursor.as_str())]);
        }
        let response: arkret_models_kernel::governance::erasure::AccountErasureStatusResponseBody =
            client.send_json(request).await?;
        if response.application != accepted.application {
            return Err(Error::Protocol("erasure application changed".into()));
        }
        if cursor.is_some() && response.peers.is_empty() && response.receipts.is_empty() {
            return Err(Error::Protocol(
                "empty erasure evidence continuation".into(),
            ));
        }
        Ok(response)
    }

    /// A read can renew once on the exact expiry signal. Neither a missing application
    /// nor a transport failure permits a second create or a background polling loop.
    pub async fn account_erasure_status_with_recovery<F, Fut>(
        &self,
        accepted: &mut arkret_models_identity::AccountRequestErasureResponseBody,
        sign: F,
    ) -> Result<arkret_models_kernel::governance::erasure::AccountErasureStatusResponseBody>
    where
        F: FnOnce(arkret_models_identity::ErasureApplication) -> Fut,
        Fut: Future<Output = Result<arkret_models_identity::AccountErasureRecoverRequestBody>>,
    {
        self.account_erasure_status_page_with_recovery(accepted, None, sign)
            .await
    }

    /// A replacement read grant retains the same holder and cursor binding.
    pub async fn account_erasure_status_page_with_recovery<F, Fut>(
        &self,
        accepted: &mut arkret_models_identity::AccountRequestErasureResponseBody,
        cursor: Option<&arkret_wire::Cursor>,
        sign: F,
    ) -> Result<arkret_models_kernel::governance::erasure::AccountErasureStatusResponseBody>
    where
        F: FnOnce(arkret_models_identity::ErasureApplication) -> Fut,
        Fut: Future<Output = Result<arkret_models_identity::AccountErasureRecoverRequestBody>>,
    {
        use arkret_wire::recovery::{Recovery, select};
        let failure = match self.account_erasure_status_page(accepted, cursor).await {
            Ok(status) => return Ok(status),
            Err(error) => error,
        };
        let Error::Api { status, error, .. } = &failure else {
            return Err(failure);
        };
        let input = std::collections::BTreeMap::from([(
            "request_id".into(),
            serde_json::Value::String(accepted.application.request_id.to_string()),
        )]);
        if select(
            Operation::GateAccountErasureRequestResourceGetV1,
            "erasure_status_token",
            *status,
            error,
            &input,
            0,
        ) != Some(Recovery::Once("refresh_auth_and_retry"))
        {
            return Err(failure);
        }
        let proof = sign(accepted.application.clone()).await?;
        if proof.account_id != accepted.application.account_id
            || proof.request_id != accepted.application.request_id
        {
            return Err(Error::Protocol(
                "erasure recovery proof changed application".into(),
            ));
        }
        let renewed = self.recover_account_erasure(&proof).await?;
        if renewed.application != accepted.application {
            return Err(Error::Protocol(
                "erasure recovery changed application".into(),
            ));
        }
        accepted.read_grant = renewed.read_grant;
        self.account_erasure_status_page(accepted, cursor).await
    }

    pub async fn agent_action_requests(
        &self,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<arkret_wire::AgentActionRequestPage> {
        let mut builder = self.operation_request(Operation::SelfAgentActionRequestReadListV1)?;
        if let Some(cursor) = cursor {
            builder = builder.query(&[("cursor", cursor)]);
        }
        if let Some(limit) = limit {
            if !(1..=200).contains(&limit) {
                return Err(Error::Protocol("invalid request page limit".into()));
            }
            builder = builder.query(&[("limit", limit)]);
        }
        let page: arkret_wire::AgentActionRequestPage = self.send_json(builder).await?;
        if page.has_more != page.next_cursor.is_some() || page.subscribe_after_cursor.is_empty() {
            return Err(Error::Protocol("invalid request page cursors".into()));
        }
        for item in &page.requests {
            item.attestation.verify_descriptor(&item.descriptor)?;
            if let Some(
                arkret_wire::AgentActionRequestDecision::Approved {
                    request_event_id, ..
                }
                | arkret_wire::AgentActionRequestDecision::ClosedExpired {
                    request_event_id, ..
                },
            ) = &item.terminal_decision
                && request_event_id != &item.attestation.request_event_id
            {
                return Err(Error::Protocol("decision request mismatch".into()));
            }
        }
        Ok(page)
    }

    pub async fn settle_agent_action_request(
        &self,
        request: &arkret_wire::SelfAgentActionRequestSettleRequestBody,
        expected_request_event_id: &arkret_wire::EventId,
    ) -> Result<arkret_wire::AgentActionRequestDecision> {
        let decision: arkret_wire::AgentActionRequestDecision = self
            .send_operation(Operation::SelfAgentActionRequestCommandSettleV1, request)
            .await?;
        let id = match &decision {
            arkret_wire::AgentActionRequestDecision::Approved {
                request_event_id, ..
            }
            | arkret_wire::AgentActionRequestDecision::ClosedExpired {
                request_event_id, ..
            } => request_event_id,
        };
        if id != expected_request_event_id {
            return Err(Error::Protocol("decision request mismatch".into()));
        }
        Ok(decision)
    }

    pub async fn peer_settle_agent_action_request(
        &self,
        request: &arkret_wire::PeerAgentActionRequestSettleRequestBody,
    ) -> Result<arkret_wire::AgentActionRequestDecision> {
        request.attestation.signing_bytes()?;
        let decision: arkret_wire::AgentActionRequestDecision = self
            .send_operation(Operation::PeerAgentActionRequestCommandSettleV1, request)
            .await?;
        let id = match &decision {
            arkret_wire::AgentActionRequestDecision::Approved {
                request_event_id, ..
            }
            | arkret_wire::AgentActionRequestDecision::ClosedExpired {
                request_event_id, ..
            } => request_event_id,
        };
        if id != &request.attestation.request_event_id {
            return Err(Error::Protocol("decision request mismatch".into()));
        }
        Ok(decision)
    }

    pub async fn contact_prestate(
        &self,
        request: &ContactPrestateRequestBody,
    ) -> Result<ContactPrestateResponseBody> {
        let response: ContactPrestateResponseBody = self
            .send_operation(Operation::SelfContactPrestateReadResolveV1, request)
            .await?;
        response.validate_for_request(request)?;
        Ok(response)
    }

    async fn send_contact_command<T: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        operation: Operation,
        request: &T,
        event_id: &arkret_wire::EventId,
    ) -> Result<R> {
        let options = ClientRequestOptions::new().idempotency_key(event_id.as_str());
        let builder = self.apply_request_options(self.operation_request(operation)?, &options)?;
        let builder = self.canonical_json_body(builder, request)?;
        if operation.descriptor().retry_safe == Some(true) {
            self.send_json_protocol_replay_safe(builder).await
        } else {
            self.send_json(builder).await
        }
    }

    pub async fn contacts_reject(
        &self,
        request: &VerifiedSubmission<ContactRejectRequestBody>,
    ) -> Result<ContactRejectResponseBody> {
        self.send_contact_command(
            Operation::SelfContactCommandRejectV1,
            request,
            &request.signed_event.event_id,
        )
        .await
    }

    pub async fn contacts_scope_update(
        &self,
        request: &VerifiedSubmission<ContactScopeUpdateRequestBody>,
    ) -> Result<ContactScopeUpdateResponseBody> {
        self.send_contact_command(
            Operation::SelfContactScopeCommandUpdateV1,
            request,
            &request.signed_event.event_id,
        )
        .await
    }

    pub async fn invite_receive_policy(
        &self,
        account: &arkret_wire::AccountId,
    ) -> Result<InviteReceivePolicy> {
        let policy: InviteReceivePolicy = self
            .get_operation(Operation::SelfInviteReceivePolicyResourceGetV1)
            .await?;
        if policy.schema != InviteReceivePolicy::SCHEMA || &policy.account_id != account {
            return Err(Error::Protocol(
                "invite policy schema or holder mismatch".into(),
            ));
        }
        Ok(policy)
    }

    pub async fn dismiss_account_data_entry(
        &self,
        request: &arkret_models_identity::StationCasEntryDismissRequestBody,
        key: &arkret_wire::IdempotencyKey,
    ) -> Result<()> {
        let builder = self
            .operation_request(Operation::SelfAccountDataEntryCommandDismissV1)?
            .header(crate::HEADER_IDEMPOTENCY_KEY, key.as_str());
        let response = self
            .send_response(self.canonical_json_body(builder, request)?)
            .await?;
        if response.status() != reqwest::StatusCode::NO_CONTENT {
            return Err(Error::Protocol(
                "account data dismissal requires empty HTTP 204".into(),
            ));
        }
        Ok(())
    }

    pub async fn replace_invite_receive_policy(
        &self,
        policy: &InviteReceivePolicy,
    ) -> Result<InviteReceivePolicy> {
        self.send_operation(Operation::SelfInviteReceivePolicyResourceReplaceV1, policy)
            .await
    }

    pub async fn consent_request(
        &self,
        request: &ConsentRequestRequestBody,
        idempotency_key: &arkret_wire::IdempotencyKey,
    ) -> Result<ConsentRequestResponseBody> {
        request.validate()?;
        let options = ClientRequestOptions::new().idempotency_key(idempotency_key.as_str());
        let outcome: ConsentRequestResponseBody = self
            .send_operation_with_options(Operation::SelfConsentCommandRequestV1, request, &options)
            .await?;
        Ok(outcome)
    }
}

/// Validated account-subscribe frame stream bound to its request context.
pub struct AccountSubscribeFrameStream {
    inner: BoxAccountSubscribeFrameStream,
    trace: StreamTraceValidator,
    failed: bool,
    round_budget: AccountSyncRoundBudget,
}

impl AccountSubscribeFrameStream {
    pub async fn next_frame(&mut self) -> Result<Option<AccountSubscribeFrame>> {
        use futures_util::StreamExt;

        if self.failed {
            return Err(Error::Protocol(
                "account subscribe stream was already rejected".to_owned(),
            ));
        }
        let frame = match self.inner.next().await {
            Some(Ok(frame)) => frame,
            Some(Err(error)) => {
                self.failed = true;
                return Err(error);
            }
            None => {
                self.trace.finish()?;
                return Ok(None);
            }
        };
        self.failed = true;
        self.round_budget
            .observe(arkret_canonical::canonical_json_bytes(&frame)?.len())?;
        self.trace.push(&frame)?;
        self.failed = false;
        Ok(Some(frame))
    }

    pub fn reconnect_cursor(&self) -> Option<&str> {
        self.trace.reconnect_cursor()
    }

    pub const fn is_terminal(&self) -> bool {
        self.trace.is_terminal()
    }
}

impl Client {
    /// `POST /_arkret/gate/account/authentication-handoffs`
    /// (`ak.gate.account.authentication_handoff.exchange.create.v1`): exchange an OIDC
    /// authorization code for a short-lived DPoP-bound account handoff.
    pub async fn auth_create_account_handoff(
        &self,
        req: &AccountHandoffRequestBody,
    ) -> Result<AccountHandoffResponseBody> {
        req.validate()?;
        let mut bound = self.clone();
        let Some(crate::Auth::Dpop(auth)) = &mut bound.auth else {
            return Err(Error::Protocol(
                "account handoff requires proof-only DPoP".into(),
            ));
        };
        if auth.access_token().is_some() {
            return Err(Error::Protocol(
                "account handoff forbids Authorization".into(),
            ));
        }
        let proof = auth.proof.clone();
        let digest = req.canonical_request_digest()?;
        auth.proof = std::sync::Arc::new(move |attempt| {
            proof(attempt.canonical_request_digest(digest.clone()))
        });
        let outcome: AccountHandoffResponseBody = bound
            .send_operation(
                Operation::GateAccountAuthenticationHandoffExchangeCreateV1,
                req,
            )
            .await?;
        outcome.validate()?;
        if outcome.request_id != req.request_id {
            return Err(Error::Protocol(
                "handoff response answers another request".into(),
            ));
        }
        Ok(outcome)
    }

    /// Read the current server-authored onboarding projection using the live
    /// DPoP-bound account handoff. Clients call this before reconciling local
    /// onboarding artifacts after reload, callback, or an uncertain result.
    pub async fn auth_account_onboarding_state(&self) -> Result<AccountOnboardingState> {
        let snapshot: AccountOnboardingState = self
            .get_operation(Operation::GateAccountReadOnboardingV1)
            .await?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// `POST /_arkret/gate/account/session-grants`
    /// (`ak.gate.account.session_grant.command.issue.v1`): exchange a body-borne
    /// passkey / OIDC / device / DID proof for a session grant. This is
    /// the only session-grant issuance path registered in the spec HTTP
    /// binding (`x-arkret-auth.proof_in_body: true`); challenge
    /// acquisition is deployment-local per `identity-did.md` §5.1.
    pub async fn auth_issue_session_grant(
        &self,
        req: &SessionGrantRequestBody,
    ) -> Result<SessionGrantResponseBody> {
        req.validate()
            .map_err(|error| Error::Protocol(error.to_string()))?;
        self.post_protocol_replay_safe(Operation::GateAccountSessionGrantCommandIssueV1, req)
            .await
    }

    /// `POST /_arkret/gate/account/session-grants/refresh`
    /// (`ak.gate.account.session_grant.command.refresh.v1`): rotate a
    /// DPoP-bound session grant without changing the grant audience.
    pub async fn auth_refresh_session_grant(
        &self,
        req: &SessionGrantRefreshRequestBody,
    ) -> Result<SessionGrantResponseBody> {
        self.post_protocol_replay_safe(Operation::GateAccountSessionGrantCommandRefreshV1, req)
            .await
    }

    /// `POST /_arkret/gate/account/logout`
    /// (`ak.gate.account.command.logout.v1`): terminate the current
    /// DPoP-bound account session at the Account Authority.
    pub async fn auth_account_logout(&self) -> Result<AccountLogoutResponseBody> {
        self.send_operation(
            Operation::GateAccountCommandLogoutV1,
            &AccountLogoutRequestBody::default(),
        )
        .await
    }

    pub async fn account_viewer(&self) -> Result<AccountView> {
        self.get_operation(Operation::SelfAccountReadViewerV1).await
    }

    pub async fn account_register(
        &self,
        request: &VerifiedSubmission<AccountRegisterRequestBody>,
    ) -> Result<AccountRegisterResponseBody> {
        request.validate()?;
        let outcome: AccountRegisterResponseBody = self
            .send_operation(Operation::GateAccountCommandRegisterV1, request)
            .await?;
        outcome.validate_against_request(request)?;
        Ok(outcome)
    }

    /// Explicitly abandon a provisional identity using fresh account authentication.
    /// Exact request-id replay returns the recorded terminal.
    pub async fn auth_abandon_identity_creation(
        &self,
        request: &IdentityAbandonmentRequestBody,
    ) -> Result<IdentityAbandonmentResponseBody> {
        request.validate()?;
        self.send_operation(
            Operation::GateAccountIdentityCreationCommandAbandonV1,
            request,
        )
        .await
    }

    pub async fn account_device_pair(
        &self,
        request: &VerifiedSubmission<AccountDevicePairRequestBody>,
    ) -> Result<AccountDevicePairResponseBody> {
        self.send_operation(Operation::GateAccountDevicePairingCommandApproveV1, request)
            .await
    }

    /// Create the pairing in a single target-signed request.
    pub async fn device_pairing_create(
        &self,
        request: &DevicePairingCreateRequestBody,
        idempotency_key: &arkret_wire::IdempotencyKey,
    ) -> Result<DevicePairingCreateResponseBody> {
        self.send_operation_with_options(
            Operation::GateAccountDevicePairingCommandCreateV1,
            request,
            &ClientRequestOptions::new().idempotency_key(idempotency_key.as_str()),
        )
        .await
    }

    /// `POST /_arkret/gate/account/device-pairings/claim-code`
    /// (`ak.gate.account.device_pairing.command.claim_code.v1`). Authenticated,
    /// an accepted device of the account exchanges the eight-
    /// character code for the same bootstrap and byte-equivalent target proof
    /// the short-link resolve returns. Claiming authorizes nothing.
    pub async fn device_pairing_claim_code(
        &self,
        request: &DevicePairingCodeClaimRequestBody,
        claim_request_id: &arkret_wire::RequestId,
    ) -> Result<DevicePairingCodeClaimResponseBody> {
        self.send_operation_with_options(
            Operation::GateAccountDevicePairingCommandClaimCodeV1,
            request,
            &ClientRequestOptions::new().idempotency_key(claim_request_id.as_str()),
        )
        .await
    }

    /// `POST /_arkret/open/device-pairing/resolve`
    /// (`ak.open.device_pairing.read.resolve.v1`). Anonymous callers receive
    /// only the public `DevicePairingBootstrap`; an authenticated current active
    /// device of the exact same account receives the `{bootstrap, target_proof, candidate_pop}`
    /// preview triple without claiming or mutating the request.
    pub async fn device_pairing_resolve(
        &self,
        request: &DevicePairingResolveRequestBody,
    ) -> Result<DevicePairingResolveResponseBody> {
        self.send_operation(Operation::OpenDevicePairingReadResolveV1, request)
            .await
    }

    /// `POST /_arkret/open/device-pairing/requests/status`
    /// (`ak.open.device_pairing.read.status.v1`). Unauthenticated, body-only: the
    /// new device polls whether a sibling has authorized its staged request.
    pub async fn device_pairing_status(
        &self,
        request: &DevicePairingStatusRequestBody,
    ) -> Result<DevicePairingStatusResponseBody> {
        let outcome: DevicePairingStatusResponseBody = self
            .send_operation(Operation::OpenDevicePairingReadStatusV1, request)
            .await?;
        outcome.validate()?;
        Ok(outcome)
    }
    fn account_subscribe_parameters(
        &self,
        request: &AccountSubscribeParameters,
        accept: &str,
    ) -> Result<crate::request::PlannedRequest> {
        request.validate()?;
        // The typed Account folder installs original CommittedEventView rows.
        // Request their proofs before the first observation, including retries.
        let mut request = request.clone();
        request.include_authority_signatures.get_or_insert(true);
        let builder = self
            .request_unbounded(Operation::SelfAccountStreamSubscribeV1)?
            .header("accept", accept)
            .header("content-type", "application/json")
            .body(arkret_canonical::canonical_json_bytes(&request)?);
        Ok(builder)
    }

    async fn account_subscribe(
        &self,
        request: &AccountSubscribeParameters,
        options: &ClientRequestOptions,
    ) -> Result<Response> {
        // Long-lived NDJSON stream — exempt from the per-request default
        // total timeout (see `DEFAULT_REQUEST_TIMEOUT`).
        let builder = self.account_subscribe_parameters(request, "application/x-ndjson")?;
        self.send_response(self.apply_request_options(builder, options)?)
            .await
    }

    /// Subscribe and return one validated account delta snapshot.
    ///
    /// `/_arkret/self/account/subscribe` is a long-lived NDJSON stream:
    /// the server keeps pushing frames and does not close the response
    /// on its own, so reading the whole body up front would never
    /// return (and would buffer the stream without bound). The body is
    /// therefore read incrementally. With `catchup=true`, all baseline
    /// deltas are folded until a valid `catchup_complete`; without catch-up,
    /// the first validated delta completes this one-shot call.
    ///
    /// Benign keepalive and checkpoint frames are validated while waiting.
    /// Control interrupts (`dropped` / `resync_required` /
    /// `unauthorized`) surface as [`Error::AccountStreamInterrupt`] so
    /// the caller can reconcile per client-sync.md §2.2 — they are never
    /// silently consumed.
    pub async fn account_subscribe_batch(
        &self,
        request: &AccountSubscribeParameters,
    ) -> Result<AccountSubscribeBatch> {
        self.account_subscribe_batch_with_options(request, &ClientRequestOptions::default())
            .await
    }

    pub async fn account_subscribe_batch_with_options(
        &self,
        request: &AccountSubscribeParameters,
        options: &ClientRequestOptions,
    ) -> Result<AccountSubscribeBatch> {
        use futures_util::StreamExt;

        fn decode_subscribe_line(line: &[u8]) -> Result<Option<AccountSubscribeFrame>> {
            let trimmed = trim_ascii(line);
            if trimmed.is_empty() {
                return Ok(None);
            }
            let frame: AccountSubscribeFrame = crate::client_internals::decode_json(trimmed)
                .map_err(|error| Error::Protocol(error.to_string()))?;
            Ok(Some(frame))
        }

        fn push_frame(
            folder: &mut AccountSubscribeFolder,
            frame: AccountSubscribeFrame,
            catchup: bool,
        ) -> Result<bool> {
            let is_delta = frame.kind == AccountSubscribeFrameKind::Delta;
            let is_dropped = frame.kind == AccountSubscribeFrameKind::Dropped;
            let had_pending_frames = folder.has_pending_frames();
            let interrupt = frame.interrupt()?;
            let stopped = folder.push(frame)?;
            if is_dropped && had_pending_frames {
                return Ok(true);
            }
            if let Some(interrupt) = interrupt {
                return Err(Error::AccountStreamInterrupt(interrupt));
            }
            Ok(stopped || (!catchup && is_delta))
        }

        fn finish_folder(folder: AccountSubscribeFolder) -> Result<AccountSubscribeBatch> {
            match folder.finish()? {
                AccountSubscribeReadAction::Batch(batch) => Ok(batch),
                AccountSubscribeReadAction::ReconnectAfter { .. } => Err(Error::Protocol(
                    "account subscribe terminated before a delta snapshot".to_owned(),
                )),
            }
        }

        let builder = self.account_subscribe_parameters(request, "application/x-ndjson")?;
        let response = self
            .send_response(self.apply_request_options(builder, options)?)
            .await?;
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !content_type.contains("application/x-ndjson") {
            return Err(Error::Protocol(
                "account subscribe requires application/x-ndjson".to_owned(),
            ));
        }

        let catchup = request.catchup.unwrap_or(false);
        let mut folder = AccountSubscribeFolder::for_request(request);
        if crate::subscribe_body::streaming_bodies_available() {
            let lines = crate::subscribe_body::ndjson_lines(response.bytes_stream());
            let mut lines = std::pin::pin!(lines);
            while let Some(line) = lines.next().await {
                if let Some(frame) = decode_subscribe_line(line?.as_bytes())?
                    && push_frame(&mut folder, frame, catchup)?
                {
                    return finish_folder(folder);
                }
            }
        } else {
            for line in crate::subscribe_body::bounded_response_lines(response).await? {
                if let Some(frame) = decode_subscribe_line(line.as_bytes())?
                    && push_frame(&mut folder, frame, catchup)?
                {
                    return finish_folder(folder);
                }
            }
        }
        finish_folder(folder)
    }

    /// S-6 (savfox SDK gap): NDJSON-streamed account subscribe. Yields
    /// one [`AccountSubscribeFrame`] per line; transient per-line
    /// decode errors surface as `Err` items but the stream continues
    /// until the underlying HTTP body ends.
    pub async fn account_subscribe_frames(
        &self,
        request: &AccountSubscribeParameters,
    ) -> Result<AccountSubscribeFrameStream> {
        self.account_subscribe_frames_with_options(request, &ClientRequestOptions::default())
            .await
    }

    pub async fn account_subscribe_frames_with_options(
        &self,
        request: &AccountSubscribeParameters,
        options: &ClientRequestOptions,
    ) -> Result<AccountSubscribeFrameStream> {
        use futures_util::StreamExt;

        let response = self.account_subscribe(request, options).await?;
        let inner: BoxAccountSubscribeFrameStream =
            if crate::subscribe_body::streaming_bodies_available() {
                Box::pin(
                    crate::subscribe_body::ndjson_lines(response.bytes_stream()).filter_map(
                        |line| async move {
                            match line.and_then(|line| {
                                AccountSubscribeFrame::from_ndjson_line(&line).map_err(Error::from)
                            }) {
                                Ok(Some(frame)) => Some(Ok(frame)),
                                Ok(None) => None,
                                Err(error) => Some(Err(error)),
                            }
                        },
                    ),
                )
            } else {
                let lines = crate::subscribe_body::bounded_response_lines(response).await?;
                Box::pin(
                    futures_util::stream::iter(lines).filter_map(|line| async move {
                        match AccountSubscribeFrame::from_ndjson_line(&line) {
                            Ok(Some(frame)) => Some(Ok(frame)),
                            Ok(None) => None,
                            Err(error) => Some(Err(Error::from(error))),
                        }
                    }),
                )
            };
        Ok(AccountSubscribeFrameStream {
            inner,
            trace: StreamTraceValidator::new(
                request.catchup.unwrap_or(false),
                request.after.clone(),
            ),
            failed: false,
            round_budget: Default::default(),
        })
    }

    pub async fn contacts_request(
        &self,
        request: &VerifiedSubmission<ContactOperationRequestBody>,
    ) -> Result<ContactRequestResponseBody> {
        self.send_contact_command(
            Operation::SelfContactCommandRequestV1,
            request,
            &request.signed_event.event_id,
        )
        .await
    }

    pub async fn contacts_respond(
        &self,
        request: &VerifiedSubmission<ContactAcceptRequestBody>,
    ) -> Result<ContactRespondResponseBody> {
        self.send_contact_command(
            Operation::SelfContactCommandRespondV1,
            request,
            &request.signed_event.event_id,
        )
        .await
    }

    pub async fn contacts_list(&self) -> Result<ContactPage> {
        self.get_operation(Operation::SelfContactReadListV1).await
    }

    pub async fn contacts_tombstone(
        &self,
        request: &VerifiedSubmission<ContactTombstoneRequestBody>,
    ) -> Result<ContactTombstoneResponseBody> {
        self.send_contact_command(
            Operation::SelfContactCommandTombstoneV1,
            request,
            &request.signed_event.event_id,
        )
        .await
    }

    /// Query-only resolver for the pair's single stable Direct Conversation.
    ///
    /// This never creates. A Direct Conversation Realm is created only by the founder derived from
    /// the pair's root Contact round, through the `direct_conversation_genesis` admission variant
    /// of `ak.realm.create`. `AwaitingFounder` never becomes create authority no matter how
    /// long the caller waits: base v1 has no timeout fallback or takeover.
    pub async fn direct_conversation_resolve(
        &self,
        request: &DirectConversationResolveRequestBody,
    ) -> Result<DirectConversationResolveResponseBody> {
        self.send_operation(Operation::SelfDirectConversationReadResolveV1, request)
            .await
    }
}

#[cfg(test)]
mod tests;
