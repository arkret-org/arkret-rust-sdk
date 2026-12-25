//! These operations never install authority or advance local pins.
use arkret_signatures::reconfirmation::{
    candidate_pop_digest, verify_exchange, verify_response_binding,
};
use arkret_wire::{
    EndpointReconfirmationExchangeRequestBody as Exchange,
    EndpointReconfirmationRegisterRequestBody as Register,
    EndpointReconfirmationResponseBody as Response, ServiceOperationId as Operation, WireError,
};

use crate::{Client, ClientRequestOptions, Result};

impl Client {
    pub async fn register_endpoint_reconfirmation(&self, request: &Register) -> Result<Response> {
        let key =
            arkret_canonical::canonical_sha256(&request.candidate).map_err(WireError::from)?;
        let options = ClientRequestOptions::new().idempotency_key(&key);
        let response: Response = self
            .send_operation_with_options(
                Operation::SelfEndpointReconfirmationCommandRegisterV1,
                request,
                &options,
            )
            .await?;
        verify_response_binding(&response, arkret_canonical::Timestamp::now())?;
        if response.candidate != request.candidate {
            return Err(WireError::Protocol("reconfirmation candidate replaced".into()).into());
        }
        Ok(response)
    }
    pub async fn exchange_endpoint_reconfirmation(&self, request: &Exchange) -> Result<Response> {
        verify_exchange(request, arkret_canonical::Timestamp::now())?;
        let key = arkret_canonical::canonical_sha256(request).map_err(WireError::from)?;
        let options = ClientRequestOptions::new().idempotency_key(&key);
        let response: Response = self
            .send_operation_with_options(
                Operation::GateStationEndpointReconfirmationCommandExchangeV1,
                request,
                &options,
            )
            .await?;
        verify_response_binding(&response, arkret_canonical::Timestamp::now())?;
        let digest = candidate_pop_digest(&response.candidate)?;
        if request.account_id != response.candidate.account_id
            || request.endpoint_subject != response.candidate.endpoint_subject
            || request
                .candidate_digest
                .as_ref()
                .is_some_and(|d| d != &digest)
            || (request.candidate_pop_signature.is_some()
                && request.candidate_pop_signature != response.candidate_pop_signature)
        {
            return Err(WireError::Protocol(
                "reconfirmation response does not match holder".into(),
            )
            .into());
        }
        Ok(response)
    }
}
