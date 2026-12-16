use arkret_models_collaboration::governance::invite_addressing::{
    InviteDeliveryResponseBody, InviteLocatorIssueRequestBody, InviteLocatorIssueResponseBody,
    InviteLocatorResolveRequestBody, InviteLocatorRevokeRequestBody,
    InviteLocatorRevokeResponseBody, PrincipalLocator, SelfInviteDispatchRequestBody,
};
use arkret_wire::ServiceOperationId as Operation;

use crate::{Client, Result};

impl Client {
    /// Resolve public introduction evidence without forwarding session credentials.
    pub async fn resolve_invite_locator(
        &self,
        request: &InviteLocatorResolveRequestBody,
    ) -> Result<PrincipalLocator> {
        request.validate_minimal()?;
        let builder = self.canonical_json_body(
            self.public_request(Operation::OpenInviteLocatorReadResolveV1)?,
            request,
        )?;
        let locator: PrincipalLocator = self.send_json(builder).await?;
        locator.validate_minimal()?;
        Ok(locator)
    }

    pub async fn issue_invite_locator(
        &self,
        request: &InviteLocatorIssueRequestBody,
    ) -> Result<InviteLocatorIssueResponseBody> {
        request.validate_minimal()?;
        self.send_operation(Operation::SelfInviteLocatorCommandIssueV1, request)
            .await
    }

    /// Revoke one owned locator; retries retain the first revocation timestamp.
    pub async fn revoke_invite_locator(
        &self,
        request: &InviteLocatorRevokeRequestBody,
    ) -> Result<InviteLocatorRevokeResponseBody> {
        request.validate_minimal()?;
        let outcome: InviteLocatorRevokeResponseBody = self
            .send_operation(Operation::SelfInviteLocatorCommandRevokeV1, request)
            .await?;
        if outcome.locator_id != request.locator_id {
            return Err(crate::Error::Protocol(
                "revocation answers another invite locator".to_owned(),
            ));
        }
        Ok(outcome)
    }

    /// Dispatch an accepted invitation or submit the original signed invitation.
    pub async fn dispatch_invite(
        &self,
        request: &SelfInviteDispatchRequestBody,
        idempotency_key: &str,
    ) -> Result<InviteDeliveryResponseBody> {
        request.validate_minimal()?;
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 256 {
            return Err(crate::Error::Protocol(
                "invalid invite idempotency key".into(),
            ));
        }
        crate::client_internals::validate_header_value(
            crate::HEADER_IDEMPOTENCY_KEY,
            idempotency_key,
        )?;
        let builder = self
            .operation_request(Operation::SelfInvitesCommandDispatchV1)?
            .header(crate::HEADER_IDEMPOTENCY_KEY, idempotency_key);
        self.send_json(self.canonical_json_body(builder, request)?)
            .await
    }
}
