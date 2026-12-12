//! Typed service-authenticated peer query endpoints.

use arkret_models_crypto::keys::{PeerKeysQueryRequestBody, PeerKeysQueryResponseBody};
use arkret_wire::ServiceOperationId as Operation;

use crate::{Client, Result};

impl Client {
    /// Query the governing Station on behalf of the authenticated original account.
    pub async fn peer_exact_current_state(
        &self,
        destination: &arkret_wire::DidCoreId,
        request: &arkret_models_collaboration::exact_current_state::PeerExactCurrentStateReadRequestBody,
        expected_governance_generation: u64,
    ) -> Result<arkret_models_collaboration::exact_current_state::ExactCurrentStateReadResponseBody>
    {
        request.validate()?;
        let builder = self
            .service_request(Operation::PeerCurrentStateReadExactV1)?
            .header(
                crate::HEADER_SOURCE_SERVICE_ID,
                request.requester_account_id.station_id.as_str(),
            )
            .header(crate::HEADER_DESTINATION_SERVICE_ID, destination.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(arkret_canonical::canonical_json_bytes(request)?);
        let response: arkret_models_collaboration::exact_current_state::ExactCurrentStateReadResponseBody =
            self.send_json_protocol_replay_safe_for_scenario(builder, arkret_signatures::http_signature::HttpSignatureScenario::ServiceToServiceV1).await?;
        response.validate_for_request(&request.self_request(), expected_governance_generation)?;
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

impl Client {
    /// Service-authenticated self-only Watch query to the verified governor.
    /// The caller supplies its fresh nonce-bound governing generation.
    pub async fn peer_strand_watch_current(
        &self,
        request: &arkret_models_collaboration::strand_watch_operations::StrandWatchCurrentRequestBody,
        expected_governance_generation: u64,
    ) -> Result<arkret_models_collaboration::strand_watch_operations::StrandWatchCurrentResponseBody>
    {
        use arkret_models_collaboration::strand_watch_operations::StrandWatchCurrentResponseBody;
        request.validate()?;
        let outcome: StrandWatchCurrentResponseBody = self
            .send_operation(Operation::PeerStrandWatchReadCurrentV1, request)
            .await?;
        outcome
            .validate_for_generation(request, expected_governance_generation)
            .map_err(|error| crate::Error::Protocol(error.to_owned()))?;
        Ok(outcome)
    }
}

impl Client {}
