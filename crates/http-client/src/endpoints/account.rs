//! Session-grant, account-subscribe, contacts, and direct-conversation
//! endpoint methods on [`Client`].

use arkret_identity::VerifiedSubmission;
use arkret_models_collaboration::account_operations::{
    AccountRegisterRequestBody, AccountRegisterResponseBody, AccountView,
};
use arkret_models_collaboration::consent_operations::{
    ConsentRequestRequestBody, ConsentRequestResponseBody,
};
use arkret_models_collaboration::contact_operations::{
    ContactAcceptRequestBody, ContactCommitRequestBody, ContactOperationRequestBody,
    ContactOperationResponseBody, ContactPage, ContactRejectRequestBody,
    ContactScopeUpdateRequestBody, ContactTombstoneRequestBody,
};
use arkret_models_collaboration::device_pairing::{
    AccountDevicePairRequestBody, AccountDevicePairResponseBody, DevicePairingBootstrap,
    DevicePairingCodeClaimRequestBody, DevicePairingCodeClaimResponseBody,
    DevicePairingFinalizeRequestBody, DevicePairingFinalizeResponseBody,
    DevicePairingResolveRequestBody, DevicePairingStageRequestBody, DevicePairingStageResponseBody,
    DevicePairingStatusRequestBody, DevicePairingStatusResponseBody,
};
use arkret_models_collaboration::direct_conversation::{
    DirectConversationResolveRequestBody, DirectConversationResolveResponseBody,
};
use arkret_models_collaboration::governance::invite_addressing::InviteReceivePolicy;
#[cfg(all(test, not(target_arch = "wasm32")))]
use arkret_models_collaboration::session_grants::{
    AgentSessionGrantProofInput, AgentSessionGrantSigningInput, RequestedAgentSessionGrantScope,
    SessionGrantDpopBindingProof,
};
use arkret_models_collaboration::session_grants::{
    SessionGrantRefreshRequestBody, SessionGrantRequestBody, SessionGrantResponseBody,
};
use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountSubscribeBatch, AccountSubscribeFrame, AccountSubscribeFrameKind,
    AccountSubscribeParameters, AccountSubscribeReadAction, AccountSyncRoundBudget,
    StreamTraceValidator,
};
use arkret_models_identity::{
    AccountCursorRevokeRequestBody, AccountCursorRevokeResponseBody, AccountHandoffRequestBody,
    AccountHandoffResponseBody, AccountLogoutRequestBody, AccountLogoutResponseBody,
    AccountOnboardingState, IdentityAbandonmentRequestBody, IdentityAbandonmentResponseBody,
    IdentityBindingChallengeRequestBody, IdentityBindingChallengeResponseBody,
};
use arkret_wire::ServiceOperationId as Operation;
use reqwest::Response;
use reqwest::header::CONTENT_TYPE;

use crate::client_internals::trim_ascii;
use crate::{AccountSubscribeFolder, Client, ClientRequestOptions, Error, Result};

#[cfg(not(target_arch = "wasm32"))]
type BoxAccountSubscribeFrameStream =
    std::pin::Pin<Box<dyn futures_util::Stream<Item = Result<AccountSubscribeFrame>> + Send>>;

#[cfg(target_arch = "wasm32")]
type BoxAccountSubscribeFrameStream =
    std::pin::Pin<Box<dyn futures_util::Stream<Item = Result<AccountSubscribeFrame>>>>;

impl Client {
    // Contact prepare and commit each carry their own frozen phase key in
    // both the canonical request and the HTTP header (Contact §2).
    async fn send_contact_phase<T: serde::Serialize>(
        &self,
        operation: Operation,
        request: &T,
        key: &arkret_wire::IdempotencyKey,
    ) -> Result<ContactOperationResponseBody> {
        let options = ClientRequestOptions::new().idempotency_key(key.as_str());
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
    ) -> Result<ContactOperationResponseBody> {
        let key = match &**request {
            ContactRejectRequestBody::Prepare(body) => &body.idempotency_key,
            ContactRejectRequestBody::Commit(body) => &body.idempotency_key,
        };
        self.send_contact_phase(Operation::SelfContactCommandRejectV1, request, key)
            .await
    }

    pub async fn contacts_scope_update(
        &self,
        request: &VerifiedSubmission<ContactScopeUpdateRequestBody>,
    ) -> Result<ContactOperationResponseBody> {
        let key = match &**request {
            ContactScopeUpdateRequestBody::Prepare(body) => &body.idempotency_key,
            ContactScopeUpdateRequestBody::Commit(body) => &body.idempotency_key,
        };
        self.send_contact_phase(Operation::SelfContactCommandScopeUpdateV1, request, key)
            .await
    }

    /// Retry one frozen, verified Contact commit at its registered operation.
    pub async fn submit_contact_event(
        &self,
        request: &VerifiedSubmission<ContactCommitRequestBody>,
    ) -> Result<ContactOperationResponseBody> {
        let operation = match request.signed_event.kind {
            arkret_wire::EventKind::ContactRequested => Operation::SelfContactCommandRequestV1,
            arkret_wire::EventKind::ContactAccepted => Operation::SelfContactCommandRespondV1,
            arkret_wire::EventKind::ContactRejected => Operation::SelfContactCommandRejectV1,
            arkret_wire::EventKind::ContactScopeUpdate => {
                Operation::SelfContactCommandScopeUpdateV1
            }
            arkret_wire::EventKind::ContactTombstone => Operation::SelfContactCommandTombstoneV1,
            _ => return Err(Error::Protocol("unregistered Contact commit Event".into())),
        };
        self.send_contact_phase(operation, request, &request.idempotency_key)
            .await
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
        outcome.validate()?;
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
    /// (`ak.gate.account.exchange.create_handoff.v1`): exchange an OIDC
    /// authorization code for a short-lived DPoP-bound account handoff.
    pub async fn auth_create_account_handoff(
        &self,
        req: &AccountHandoffRequestBody,
    ) -> Result<AccountHandoffResponseBody> {
        let outcome: AccountHandoffResponseBody = self
            .send_operation(Operation::GateAccountExchangeCreateHandoffV1, req)
            .await?;
        outcome.validate()?;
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

    /// `POST /_arkret/gate/account/identity-binding-challenges`
    /// (`ak.gate.account.command.issue_identity_binding_challenge.v1`). The
    /// client must use `Authorization: DPoP <account_handoff_grant>` and a
    /// matching per-request DPoP proof.
    pub async fn auth_issue_identity_binding_challenge(
        &self,
        req: &IdentityBindingChallengeRequestBody,
    ) -> Result<IdentityBindingChallengeResponseBody> {
        self.send_operation(
            Operation::GateAccountCommandIssueIdentityBindingChallengeV1,
            req,
        )
        .await
    }

    /// `POST /_arkret/gate/account/session-grants`
    /// (`ak.gate.account.command.issue_session_grant.v1`): exchange a body-borne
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
        self.post_protocol_replay_safe(Operation::GateAccountCommandIssueSessionGrantV1, req)
            .await
    }

    /// `POST /_arkret/gate/account/session-grants/refresh`
    /// (`ak.gate.account.command.refresh_session_grant.v1`): rotate a
    /// DPoP-bound session grant without changing the grant audience.
    pub async fn auth_refresh_session_grant(
        &self,
        req: &SessionGrantRefreshRequestBody,
    ) -> Result<SessionGrantResponseBody> {
        req.validate()
            .map_err(|error| Error::Protocol(error.to_string()))?;
        self.post_protocol_replay_safe(Operation::GateAccountCommandRefreshSessionGrantV1, req)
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
            Operation::GateAccountCommandAbandonIdentityCreationV1,
            request,
        )
        .await
    }

    pub async fn account_device_pair(
        &self,
        request: &VerifiedSubmission<AccountDevicePairRequestBody>,
    ) -> Result<AccountDevicePairResponseBody> {
        self.send_operation(Operation::GateAccountCommandPairDeviceV1, request)
            .await
    }

    /// `POST /_arkret/open/device-pairing/requests`
    /// (`ak.open.device_pairing.command.stage.v1`). Unauthenticated: the
    /// not-yet-authorized device stages its device key and gets back a short
    /// `device_pairing_request_id` + `pairing_code` to encode into its QR.
    pub async fn device_pairing_stage(
        &self,
        request: &DevicePairingStageRequestBody,
    ) -> Result<DevicePairingStageResponseBody> {
        self.send_operation(Operation::OpenDevicePairingCommandStageV1, request)
            .await
    }

    /// `POST /_arkret/gate/account/device-pairing/finalizations`
    /// (`ak.gate.account.command.finalize_device_pairing.v1`). Authenticated
    /// with `Authorization: DPoP <account_handoff_grant>` and a matching DPoP
    /// proof: the staged candidate attaches its signed target proof and the
    /// record moves one way from `staged` to `ready_for_claim`. This is the
    /// only server-facing carrier of the target proof; the anonymous stage and
    /// resolve surfaces MUST NOT receive it.
    pub async fn auth_finalize_device_pairing(
        &self,
        request: &DevicePairingFinalizeRequestBody,
    ) -> Result<DevicePairingFinalizeResponseBody> {
        self.send_operation(
            Operation::GateAccountCommandFinalizeDevicePairingV1,
            request,
        )
        .await
    }

    /// `POST /_arkret/gate/account/device-pairing/code-claims`
    /// (`ak.gate.account.read.claim_device_pairing_code.v1`). Authenticated,
    /// body-only: an accepted device of the account exchanges the eight-
    /// character code for the same bootstrap and byte-equivalent target proof
    /// the short-link resolve returns. Claiming authorizes nothing.
    pub async fn device_pairing_claim_code(
        &self,
        request: &DevicePairingCodeClaimRequestBody,
    ) -> Result<DevicePairingCodeClaimResponseBody> {
        self.send_operation(Operation::GateAccountReadClaimDevicePairingCodeV1, request)
            .await
    }

    /// `POST /_arkret/open/device-pairing/resolve`
    /// (`ak.open.device_pairing.read.resolve.v1`). Unauthenticated, body-only: an
    /// already-authorized device exchanges a scanned/pasted pairing token for the
    /// staged `DevicePairingBootstrap`, then drives `account_device_pair`.
    pub async fn device_pairing_resolve(
        &self,
        request: &DevicePairingResolveRequestBody,
    ) -> Result<DevicePairingBootstrap> {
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
        // The conditional members are the §5.4.1 pre-assembly entry point, so a
        // shape the schema rejects must not reach the caller as a usable state.
        outcome.validate()?;
        Ok(outcome)
    }

    fn account_subscribe_parameters(
        &self,
        request: &AccountSubscribeParameters,
        accept: &str,
    ) -> Result<crate::request::PlannedRequest> {
        request.validate()?;
        let mut builder = self
            .request_unbounded(Operation::SelfAccountStreamSubscribeV1)?
            .header("accept", accept);
        if let Some(after) = request.after.as_deref() {
            builder = builder.query(&[("after", after)]);
        }
        if let Some(catchup) = request.catchup {
            builder = builder.query(&[("catchup", catchup)]);
        }
        if let Some(replace) = request.replace_filter {
            builder = builder.query(&[("replace_filter", replace)]);
        }
        if let Some(page) = &request.realm_list_parameters {
            let encoded = String::from_utf8(arkret_canonical::canonical_json_bytes(page)?)
                .map_err(|error| Error::Protocol(error.to_string()))?;
            builder = builder.query(&[("realm_list_parameters", encoded)]);
        }
        if let Some(filter) = &request.filter {
            let encoded = String::from_utf8(arkret_canonical::canonical_json_bytes(filter)?)
                .map_err(|error| Error::Protocol(error.to_string()))?;
            builder = builder.query(&[("filter", encoded)]);
        }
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
            let frame: AccountSubscribeFrame = serde_json::from_slice(trimmed)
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

    pub async fn account_cursor_revoke(
        &self,
        request: &AccountCursorRevokeRequestBody,
    ) -> Result<AccountCursorRevokeResponseBody> {
        self.send_operation(Operation::SelfAccountCommandRevokeCursorV1, request)
            .await
    }

    pub async fn contacts_request(
        &self,
        request: &VerifiedSubmission<ContactOperationRequestBody>,
    ) -> Result<ContactOperationResponseBody> {
        let key = match &**request {
            ContactOperationRequestBody::Prepare(body) => &body.idempotency_key,
            ContactOperationRequestBody::Commit(body) => &body.idempotency_key,
        };
        self.send_contact_phase(Operation::SelfContactCommandRequestV1, request, key)
            .await
    }

    pub async fn contacts_respond(
        &self,
        request: &VerifiedSubmission<ContactAcceptRequestBody>,
    ) -> Result<ContactOperationResponseBody> {
        let key = match &**request {
            ContactAcceptRequestBody::Prepare(body) => &body.idempotency_key,
            ContactAcceptRequestBody::Commit(body) => &body.idempotency_key,
        };
        self.send_contact_phase(Operation::SelfContactCommandRespondV1, request, key)
            .await
    }

    pub async fn contacts_list(&self) -> Result<ContactPage> {
        self.get_operation(Operation::SelfContactReadListV1).await
    }

    pub async fn contacts_tombstone(
        &self,
        request: &VerifiedSubmission<ContactTombstoneRequestBody>,
    ) -> Result<ContactOperationResponseBody> {
        let key = match &**request {
            ContactTombstoneRequestBody::Prepare(body) => &body.idempotency_key,
            ContactTombstoneRequestBody::Commit(body) => &body.idempotency_key,
        };
        self.send_contact_phase(Operation::SelfContactCommandTombstoneV1, request, key)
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
mod tests {
    use arkret_models_collaboration::sync_frames::account_subscribe::AccountFilter;
    use url::Url;

    use super::*;
    fn client() -> Client {
        Client::new(Url::parse("https://alice.example/").unwrap()).unwrap()
    }

    fn empty_request() -> AccountSubscribeParameters {
        AccountSubscribeParameters {
            after: None,
            catchup: None,
            filter: None,

            realm_list_parameters: None,
            replace_filter: None,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn split_request(raw: &[u8]) -> (String, String, Vec<u8>) {
        let idx = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        let head = std::str::from_utf8(&raw[..idx]).unwrap();
        let body = raw[idx + 4..].to_vec();
        let mut lines = head.splitn(2, "\r\n");
        let request_line = lines.next().unwrap_or("").to_owned();
        let headers = lines.next().unwrap_or("").to_owned();
        (request_line, headers, body)
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;

        let mut raw = Vec::new();
        let mut buffer = [0u8; 2048];
        loop {
            let count = socket.read(&mut buffer).await.unwrap();
            if count == 0 {
                break;
            }
            raw.extend_from_slice(&buffer[..count]);
            let Some(header_end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
                continue;
            };
            let headers = std::str::from_utf8(&raw[..header_end]).unwrap();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    line.split_once(':').and_then(|(name, value)| {
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                })
                .unwrap_or(0);
            if raw.len() >= header_end + 4 + content_length {
                break;
            }
        }
        raw
    }

    /// Built from the wire structs rather than a JSON literal: the literal this
    /// replaced still carried a retired `nonce` member and no `issued_at`, and
    /// nothing failed until the body was actually deserialized at run time.
    #[cfg(not(target_arch = "wasm32"))]
    fn session_grant_request() -> SessionGrantRequestBody {
        AgentSessionGrantSigningInput {
            principal_id: arkret_wire::DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
            requested_scope: vec!["ak.message.create".to_owned()],
            agent_key_authorization_ref: arkret_wire::EventId::new(
                "ak:event:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g",
            )
            .unwrap(),
            agent_scope_request: RequestedAgentSessionGrantScope {
                realm_ids: Vec::new(),
                strand_ids: Vec::new(),
                track_names: Vec::new(),
            },
            approval_evidence_refs: None,
            dpop_binding_proof: SessionGrantDpopBindingProof {
                proof_jwt: "holder.proof.jwt".to_owned(),
            },
            proof: AgentSessionGrantProofInput {
                challenge: arkret_wire::base64url::base64url_encode([0u8; 16]),
                audience_id: arkret_wire::DidCoreId::new("ak:did_core:web:service.example")
                    .unwrap(),
                issued_at: "2026-08-08T12:00:00.000Z".parse().unwrap(),
                expires_at: "2026-08-08T12:04:00.000Z".parse().unwrap(),
                verification_method: arkret_wire::DidUrl::new(
                    "did:web:agent.example#runtime-key-1",
                )
                .unwrap(),
            },
        }
        .attach_signature(arkret_wire::NonEmptyString::new("detached.jws").unwrap())
        .unwrap()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn session_grant_outcome_json() -> String {
        serde_json::json!({
            "account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:service.example"
            },
            "issuer_id": "ak:did_core:web:authority.example",
            "session_grant": arkret_wire::SessionGrantSecret::from_bytes([42; 32]),
            "expires_at": "2026-08-08T12:04:00.000Z",
            "session_grant_id": "ak:session_grant:0190c6aa-1234-7000-8000-000000000001",
            "session_public_key": r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
            "audience_id": "ak:did_core:web:service.example",
            "granted_scope": []
        })
        .to_string()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn session_grant_refresh_request() -> SessionGrantRefreshRequestBody {
        let mut value = serde_json::json!({
            "session_grant": arkret_wire::SessionGrantSecret::from_bytes([42; 32]),
            "device_id": "ak:device:01964137-0000-7000-8000-000000000041",
            "audience_id": "ak:did_core:web:service.example",
            "accepted_device_possession_proof": {
                "context": "ak.session_grant_accepted_device_possession_proof.v1",
                "purpose": "session_grant_refresh",
                "predecessor_session_grant_ref": {"issuer_id":"ak:did_core:web:authority.example","id":"ak:session_grant:0190c6aa-1234-7000-8000-000000000001"},
                "account_id": {
                    "principal_id": "ak:did_core:web:alice.example",
                    "station_id": "ak:did_core:web:service.example"
                },
                "device_id": "ak:device:01964137-0000-7000-8000-000000000041",
                "audience_id": "ak:did_core:web:service.example",
                "holder_jkt": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "session_intent_digest": format!("sha256:{}", "11".repeat(32)),
                "issued_at": "2026-08-08T11:59:00.000Z",
                "expires_at": "2026-08-08T12:04:00.000Z",
                "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "verification_method": "did:web:alice.example#device-1"
            }
        });
        let proof = &value["accepted_device_possession_proof"];
        let digest = arkret_models_collaboration::session_grant_bodies::session_grant_refresh_request_digest(
            &arkret_wire::SessionGrantSecret::from_bytes([42; 32]),
            &serde_json::from_value(proof["predecessor_session_grant_ref"].clone()).unwrap(),
            &serde_json::from_value(proof["account_id"]["principal_id"].clone()).unwrap(),
            &serde_json::from_value(proof["device_id"].clone()).unwrap(),
            &serde_json::from_value(proof["audience_id"].clone()).unwrap(),
            proof["holder_jkt"].as_str().unwrap(),
        ).unwrap();
        value["accepted_device_possession_proof"]["session_intent_digest"] =
            serde_json::to_value(digest).unwrap();
        serde_json::from_value(value).unwrap()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn session_grant_refresh_outcome_json() -> String {
        serde_json::json!({
            "session_grant_id": "ak:session_grant:0190c6aa-1234-7000-8000-000000000002",
            "account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:service.example"
            },
            "issuer_id": "ak:did_core:web:authority.example",
            "session_grant": arkret_wire::SessionGrantSecret::from_bytes([43; 32]),
            "session_public_key": r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
            "expires_at": "2026-08-08T12:04:00.000Z",
            "audience_id": "ak:did_core:web:service.example",
            "granted_scope": [],
            "previous_session_grant_id": "ak:session_grant:0190c6aa-1234-7000-8000-000000000001"
        })
        .to_string()
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn start_exact_replay_server(
        success_body: String,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<(Vec<u8>, Vec<u8>)>,
    ) {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let first_raw = read_http_request(&mut first).await;
            {
                let body = serde_json::json!({
                    "type": "https://arkret.org/problems/checkpoint_unavailable",
                    "title": "Checkpoint unavailable",
                    "status": 503,
                    "detail": "retry",
                    "instance": "attempt-1"
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                first.write_all(response.as_bytes()).await.unwrap();
            }
            drop(first);

            let (mut second, _) = listener.accept().await.unwrap();
            let second_raw = read_http_request(&mut second).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                success_body.len(),
                success_body
            );
            second.write_all(response.as_bytes()).await.unwrap();
            (first_raw, second_raw)
        });
        (addr, server)
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn start_timeout_replay_server(
        success_body: String,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<(Vec<u8>, Vec<u8>)>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut first, _) =
                tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                    .await
                    .expect("first replay request did not connect")
                    .unwrap();
            let first_raw = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                read_http_request(&mut first),
            )
            .await
            .expect("first replay request body did not arrive");
            received_tx.send(()).unwrap();
            // Keep the first committed request open until the actual timeout
            // causes a retry. No server sleep competes with its response budget.
            // This budget must exceed the 31-second virtual-clock advance
            // used below to expire the committed first attempt.
            let (mut second, _) =
                tokio::time::timeout(std::time::Duration::from_secs(90), listener.accept())
                    .await
                    .expect("committed request was not retried")
                    .unwrap();
            let second_raw = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                read_http_request(&mut second),
            )
            .await
            .expect("retried request body did not arrive");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                success_body.len(),
                success_body
            );
            second.write_all(response.as_bytes()).await.unwrap();
            drop(first);
            (first_raw, second_raw)
        });
        (addr, server, received_rx)
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn expire_committed_attempt<T: std::fmt::Debug>(
        received: tokio::sync::oneshot::Receiver<()>,
        request: &mut tokio::task::JoinHandle<T>,
    ) {
        tokio::select! {
            biased;
            observed = tokio::time::timeout(std::time::Duration::from_secs(5), received) => {
                observed.expect("first committed request was not observed")
                    .expect("replay server ended before receiving a request");
            }
            outcome = request => {
                panic!("request ended before the server observed its first body: {outcome:?}");
            }
        }
        // Freeze only after real TCP/request progress: a paused runtime must
        // not auto-advance the deadline while the socket is still connecting.
        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(31)).await;
        tokio::time::resume();
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn replay_builder(addr: std::net::SocketAddr) -> crate::ClientBuilder {
        use arkret_wire::{AccountId, ActorId, DidCoreId};
        Client::builder(Url::parse(&format!("http://{addr}/")).unwrap())
            .allow_insecure_localhost()
            .retry_identity(
                ActorId::account(AccountId::new(
                    DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                    DidCoreId::new("ak:did_core:web:service.example").unwrap(),
                )),
                DidCoreId::new("ak:did_core:web:authority.example").unwrap(),
            )
            .retry(crate::RetryConfig {
                base_delay: std::time::Duration::from_millis(1),
                ..crate::RetryConfig::standard(1).with_jitter(false)
            })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn exact_replay_client(addr: std::net::SocketAddr, timeout_ms: u64) -> Client {
        replay_builder(addr)
            .timeout(std::time::Duration::from_millis(timeout_ms))
            .build()
            .unwrap()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn assert_exact_replay_capture(first: &[u8], second: &[u8], expected_path: &str) {
        let (first_line, first_headers, first_body) = split_request(first);
        let (second_line, second_headers, second_body) = split_request(second);
        assert!(first_line.starts_with(&format!("POST {expected_path} ")));
        assert!(second_line.starts_with(&format!("POST {expected_path} ")));
        assert_eq!(first_body, second_body);
        assert!(
            !first_headers
                .to_ascii_lowercase()
                .contains("idempotency-key:")
        );
        assert!(
            !second_headers
                .to_ascii_lowercase()
                .contains("idempotency-key:")
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn session_grant_retry_after_commit_timeout_reuses_exact_body_without_idempotency_key() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration as StdDuration;

        let (addr, server, received) =
            start_timeout_replay_server(session_grant_outcome_json()).await;

        let proof_calls = Arc::new(AtomicUsize::new(0));
        let proof_calls_for_auth = Arc::clone(&proof_calls);
        let client = replay_builder(addr)
            .auth(crate::Auth::Dpop(crate::DpopAuth::proof_only(move |_| {
                Ok(format!(
                    "outer-proof-{}",
                    proof_calls_for_auth.fetch_add(1, Ordering::SeqCst)
                ))
            })))
            .timeout(StdDuration::from_secs(30))
            .build()
            .unwrap();

        let mut request = tokio::spawn(async move {
            client
                .auth_issue_session_grant(&session_grant_request())
                .await
        });
        expire_committed_attempt(received, &mut request).await;
        tokio::time::timeout(StdDuration::from_secs(5), request)
            .await
            .expect("retried issuance did not finish")
            .unwrap()
            .unwrap();
        let (first, second) = tokio::time::timeout(StdDuration::from_secs(5), server)
            .await
            .expect("issuance replay server did not finish")
            .unwrap();
        let (_, first_headers, first_body) = split_request(&first);
        let (_, second_headers, second_body) = split_request(&second);
        assert_eq!(first_body, second_body);
        assert!(
            !first_headers
                .to_ascii_lowercase()
                .contains("idempotency-key:")
        );
        assert!(
            !second_headers
                .to_ascii_lowercase()
                .contains("idempotency-key:")
        );
        let dpop = |headers: &str| {
            headers
                .lines()
                .find_map(|line| {
                    line.split_once(':')
                        .filter(|(name, _)| name.eq_ignore_ascii_case("dpop"))
                        .map(|(_, value)| value.trim().to_owned())
                })
                .unwrap()
        };
        assert_ne!(dpop(&first_headers), dpop(&second_headers));
        assert_eq!(proof_calls.load(Ordering::SeqCst), 3);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn session_grant_refresh_timeout_reuses_exact_body_without_idempotency_key() {
        let (addr, server, received) =
            start_timeout_replay_server(session_grant_refresh_outcome_json()).await;
        let client = exact_replay_client(addr, 30_000);
        let mut request = tokio::spawn(async move {
            client
                .auth_refresh_session_grant(&session_grant_refresh_request())
                .await
        });
        expire_committed_attempt(received, &mut request).await;
        tokio::time::timeout(std::time::Duration::from_secs(5), request)
            .await
            .expect("retried refresh did not finish")
            .unwrap()
            .unwrap();
        let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("refresh replay server did not finish")
            .unwrap();
        assert_exact_replay_capture(
            &first,
            &second,
            "/_arkret/gate/account/session-grants/refresh",
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn session_grant_issue_and_refresh_replay_exact_body_after_5xx() {
        let (addr, server) = start_exact_replay_server(session_grant_outcome_json()).await;
        exact_replay_client(addr, 1_000)
            .auth_issue_session_grant(&session_grant_request())
            .await
            .unwrap();
        let (first, second) = server.await.unwrap();
        assert_exact_replay_capture(&first, &second, "/_arkret/gate/account/session-grants");

        let (addr, server) = start_exact_replay_server(session_grant_refresh_outcome_json()).await;
        exact_replay_client(addr, 1_000)
            .auth_refresh_session_grant(&session_grant_refresh_request())
            .await
            .unwrap();
        let (first, second) = server.await.unwrap();
        assert_exact_replay_capture(
            &first,
            &second,
            "/_arkret/gate/account/session-grants/refresh",
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn terminal_session_grant_replay_is_not_automatically_reissued() {
        use std::time::Duration as StdDuration;

        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut socket).await;
            let body = serde_json::json!({
                "type": "https://arkret.org/problems/session_grant_replay_terminal",
                "title": "Session grant replay terminal",
                "status": 409,
                "detail": "recorded grant is superseded",
                "instance": "request-1",
                "session_grant_id": "ak:session_grant:0190c6aa-1234-7000-8000-000000000001",
                "state": "superseded"
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            drop(socket);

            tokio::time::timeout(StdDuration::from_millis(80), listener.accept())
                .await
                .is_ok()
        });

        let client = replay_builder(addr).build().unwrap();
        let error = client
            .auth_issue_session_grant(&session_grant_request())
            .await
            .unwrap_err();
        match error {
            Error::Api { error, .. } => assert!(
                error
                    .session_grant_replay_terminal_details()
                    .unwrap()
                    .is_some()
            ),
            other => panic!("unexpected error: {other}"),
        }
        assert!(
            !server.await.unwrap(),
            "terminal outcome must not be retried"
        );
    }

    #[test]
    fn account_subscribe_query_preserves_canonical_empty_filter_and_false() {
        let request = AccountSubscribeParameters {
            after: Some("ak:cursor:resume".to_owned()),
            filter: Some(
                serde_json::from_value(
                    serde_json::json!({"realm_ids":[],"lazy_load_members":false}),
                )
                .unwrap(),
            ),
            realm_list_parameters: Some(Default::default()),
            replace_filter: Some(true),
            ..empty_request()
        };
        let built = client()
            .account_subscribe_parameters(&request, "application/x-ndjson")
            .unwrap()
            .build()
            .unwrap();
        let query = built
            .url()
            .query_pairs()
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(
            query.get("filter").unwrap(),
            "{\"lazy_load_members\":false,\"realm_ids\":[]}"
        );
        assert_eq!(query.get("realm_list_parameters").unwrap(), "{}");
        assert_eq!(query.get("replace_filter").unwrap(), "true");
        assert!(!query.keys().any(|name| name.starts_with("filter.")));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn auth_account_logout_posts_canonical_path_with_dpop() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use crate::{Auth, DpopAuth};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let capture = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let raw = buf[..n].to_vec();
            let body = r#"{"revoked":true}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.shutdown().await.ok();
            raw
        });

        let expected_htu = format!("http://{addr}/_arkret/gate/account/logout");
        let secret = arkret_wire::SessionGrantSecret::from_bytes([42; 32]);
        let expected_secret = secret.as_str().to_owned();
        let callback_secret = expected_secret.clone();
        let client = Client::builder(Url::parse(&format!("http://{addr}/")).unwrap())
            .allow_insecure_localhost()
            .auth(Auth::Dpop(DpopAuth::with_dpop_token(
                secret.into_string(),
                move |request| {
                    assert_eq!(request.method, "POST");
                    assert_eq!(request.htu, expected_htu);
                    assert_eq!(
                        request.access_token.as_deref(),
                        Some(callback_secret.as_str())
                    );
                    Ok("proof.jwt".to_owned())
                },
            )))
            .build()
            .unwrap();

        let outcome = client.auth_account_logout().await.unwrap();
        assert!(outcome.revoked);

        let raw = capture.await.unwrap();
        let (request_line, headers, body) = split_request(&raw);
        assert!(
            request_line.starts_with("POST /_arkret/gate/account/logout "),
            "unexpected request line: {request_line}"
        );
        assert!(
            headers.lines().any(|line| line
                .split_once(':')
                .is_some_and(|(name, value)| name.eq_ignore_ascii_case("authorization")
                    && value.trim_start() == format!("DPoP {expected_secret}"))),
            "missing Authorization header: {headers}"
        );
        assert!(
            headers
                .lines()
                .any(|line| line.eq_ignore_ascii_case("dpop: proof.jwt")),
            "missing DPoP header: {headers}"
        );
        assert_eq!(body, b"{}");
    }

    #[test]
    fn account_subscribe_request_rejects_unregistered_subscriptions() {
        for value in [
            serde_json::json!({"subscriptions": {}}),
            serde_json::json!({"subscriptions": null}),
        ] {
            assert!(serde_json::from_value::<AccountSubscribeParameters>(value).is_err());
        }
    }

    #[test]
    fn account_subscribe_request_options_attach_wait_for_header() {
        use crate::client_internals::REVERSE_LOOKUPS;
        REVERSE_LOOKUPS.with(|count| count.set(0));
        let options = ClientRequestOptions::new().wait_for("ak:cursor:01904100");
        let built = client()
            .account_subscribe_parameters(&empty_request(), "application/x-ndjson")
            .and_then(|request| client().apply_request_options(request, &options))
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(
            built
                .headers()
                .get(crate::HEADER_WAIT_FOR)
                .and_then(|value| value.to_str().ok()),
            Some("ak:cursor:01904100")
        );
        let count = REVERSE_LOOKUPS.with(|count| count.get());
        eprintln!("typed account subscribe with wait-for: {count} registry reverse lookups");
        assert_eq!(count, 0);
    }

    #[test]
    fn account_subscribe_filter_extensions_are_closed_at_parse() {
        assert!(
            serde_json::from_value::<AccountFilter>(serde_json::json!({"custom":{"nested":true}}))
                .is_err()
        );
        assert!(serde_json::from_value::<AccountFilter>(serde_json::json!({"realms":[]})).is_err());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn account_subscribe_batch_returns_buffered_deltas_when_dropped_follows() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut request_count = 0usize;
            for body in [
                concat!(
                    "{\"kind\":\"delta\",\"cursor\":\"ak:cursor:d1\",\"partial\":false}\n",
                    "{\"kind\":\"delta\",\"cursor\":\"ak:cursor:d2\",\"partial\":false}\n",
                    "{\"kind\":\"dropped\",\"cursor\":\"ak:cursor:drop\",\"reconnect_after_ms\":500}\n"
                ),
                "{\"kind\":\"dropped\",\"cursor\":\"ak:cursor:drop\",\"reconnect_after_ms\":500}\n",
            ] {
                request_count += 1;
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await.unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(response.as_bytes()).await.unwrap();
                socket.shutdown().await.ok();
            }
            request_count
        });

        let client = Client::builder(Url::parse(&format!("http://{addr}/")).unwrap())
            .allow_insecure_localhost()
            .build()
            .unwrap();
        let first = client
            .account_subscribe_batch(&AccountSubscribeParameters {
                after: Some("ak:cursor:init".to_owned()),
                catchup: Some(true),
                filter: None,
                realm_list_parameters: None,
                replace_filter: None,
            })
            .await
            .unwrap();
        assert_eq!(first.frames.len(), 2);
        assert_eq!(first.cursor, "ak:cursor:d2");
        assert_eq!(first.reconnect_after_ms, Some(500));

        let second = client
            .account_subscribe_batch(&AccountSubscribeParameters {
                after: Some(first.cursor),
                catchup: Some(true),
                filter: None,
                realm_list_parameters: None,
                replace_filter: None,
            })
            .await;
        assert!(matches!(
            second,
            Err(Error::AccountStreamInterrupt(
                arkret_models_collaboration::sync_frames::account_subscribe::AccountStreamInterrupt::Dropped { .. }
            ))
        ));
        assert_eq!(server.await.unwrap(), 2);
    }
}
