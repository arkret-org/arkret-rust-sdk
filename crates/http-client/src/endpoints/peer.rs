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
        let unavailable = || crate::Error::Protocol("revision_unavailable".into());
        request.validate()?;
        let destination = authority.current_service_id();
        // A verified historical chain has no live current assertion.
        let current = || {
            let now = arkret_canonical::Timestamp::now();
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
                crate::Error::Http(_) => unavailable(),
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
            serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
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
