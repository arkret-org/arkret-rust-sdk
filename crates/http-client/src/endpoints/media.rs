//! Real-time media endpoint methods on [`Client`].

use arkret_models_collaboration::objects::media::{
    CallMediaTokenExchangeRequestBody, CallMediaTokenExchangeResponseBody,
    MediaIceConfigurationRequestBody, MediaIceConfigurationResponseBody,
};
use arkret_wire::ServiceOperationId as Operation;

use crate::{Client, Result};

impl Client {
    pub async fn call_invitation_send(
        &self,
        request: &arkret_models_collaboration::call_invitation::CallInvitationSendRequestBody,
    ) -> Result<arkret_models_collaboration::call_invitation::CallInvitationSendResponseBody> {
        request
            .invitation
            .validate_for_envelope(&request.envelope)?;
        self.send_operation(Operation::SelfCallInvitationCommandSendV1, request)
            .await
    }

    /// Structural transport only. Before editing, installation or permission
    /// decisions use `OwnStationStateClient::consent_current`, which binds an
    /// independent registered PCR and authority before verifying the JWS.
    pub async fn consent_current_read(
        &self,
        request: &arkret_models_collaboration::call_invitation::ConsentCurrentReadRequestBody,
    ) -> Result<arkret_models_collaboration::call_invitation::ConsentCurrentReadResponseBody> {
        request.validate()?;
        let outcome: arkret_models_collaboration::call_invitation::ConsentCurrentReadResponseBody =
            self.send_operation(Operation::SelfConsentReadCurrentV1, request)
                .await?;
        outcome.validate_for_request(
            request,
            outcome.governance_generation,
            arkret_canonical::Timestamp::now(),
        )?;
        Ok(outcome)
    }

    /// Structural transport for the unsigned Human fixed-origin own-Station PCR
    /// self read at generation 0 (`consent-model.md` §6.3.1). Callers MUST only
    /// invoke this branch after independently anchoring the holder as a Human
    /// fixed-origin PCR on its authenticated owning Station; Organization PCRs
    /// and peer proxy reads MUST use `consent_current_read`.
    pub async fn human_self_consent_current_read(
        &self,
        request: &arkret_models_collaboration::call_invitation::ConsentCurrentReadRequestBody,
    ) -> Result<arkret_models_collaboration::call_invitation::HumanSelfConsentCurrentReadResponseBody>
    {
        request.validate()?;
        let outcome: arkret_models_collaboration::call_invitation::HumanSelfConsentCurrentReadResponseBody =
            self.send_operation(Operation::SelfConsentReadCurrentV1, request)
                .await?;
        outcome.validate_for_request(request, arkret_canonical::Timestamp::now())?;
        Ok(outcome)
    }
    pub async fn media_ice_config(
        &self,
        request: &MediaIceConfigurationRequestBody,
    ) -> Result<MediaIceConfigurationResponseBody> {
        let outcome: MediaIceConfigurationResponseBody = self
            .send_operation(Operation::SelfCallIceConfigurationReadResolveV1, request)
            .await?;
        outcome.validate_for_request(request, arkret_canonical::Timestamp::now())?;
        Ok(outcome)
    }

    /// exchange a committed `session_focus` for a backend media
    /// token + `participant_binding` via
    /// `ak.self.call.media_token.exchange.issue.v1` (`POST /_arkret/self/calls/media-tokens/issue`,
    /// `media-service-binding.md` §3).
    ///
    /// Returns the raw signed outcome; callers MUST verify the response against
    /// the realm media-service anchors and the issuing request before use (the
    /// `arkret` crate provides `verify_call_media_token_outcome`): check that
    /// `service_signature` / `participant_binding.issuer_kid` resolve to an
    /// anchored `service_id`, the signed lifetime and remaining duration are valid, and the binding
    /// tuple matches.
    pub async fn media_token_exchange(
        &self,
        request: &CallMediaTokenExchangeRequestBody,
    ) -> Result<CallMediaTokenExchangeResponseBody> {
        request.validate()?;
        self.send_operation(Operation::SelfCallMediaTokenExchangeIssueV1, request)
            .await
    }
}
