//! Validation of ICE configurations returned by the authenticated owning Station.

use arkret_models_collaboration::objects::media::{
    MediaIceConfigurationResponseBody, MediaIceServer,
};
use arkret_wire::{ActorId, CallId, EndpointId, ScopeRef};
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Strongly-typed ICE configuration parsed from a validated
/// [`MediaIceConfigurationResponseBody`] (`webrtc-signaling.md` §4 / §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceConfig {
    pub scope_ref: ScopeRef,
    pub endpoint: EndpointId,
    pub call_id: CallId,
    pub actor_id: ActorId,
    /// STUN / TURN servers offered for this call leg.
    pub ice_servers: Vec<MediaIceServer>,
    /// Issuance time, including time spent ringing before connection.
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: arkret_canonical::Timestamp,
    /// Credential lifetime in milliseconds.
    pub ttl_ms: u64,
    /// Refresh lead — clients SHOULD re-fetch once remaining ≤ this (always
    /// `< ttl_ms` per §4.1).
    pub refresh_lead_ms: u64,
    /// `true` when the caller MUST relay through TURN (no host/srflx).
    pub turn_required: bool,
}

impl IceConfig {
    /// TURN servers only.
    pub fn turn_servers(&self) -> impl Iterator<Item = &MediaIceServer> {
        self.ice_servers.iter().filter(|server| server.is_turn())
    }
}

fn validate_ice_server_credential_privacy(server: &MediaIceServer) -> Result<()> {
    const FORBIDDEN_PREFIXES: &[&str] = &["did:web:", "did:key:", "did:webvh:", "did:webs:"];
    for value in [&server.username, &server.credential].into_iter().flatten() {
        if FORBIDDEN_PREFIXES
            .iter()
            .any(|prefix| value.contains(prefix))
        {
            return Err(Error::Protocol(
                "ICE server credential leaks a DID; use a Realm-scoped pairwise pseudonym"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validate an ICE config response and project it into a strongly-typed
/// [`IceConfig`] (`webrtc-signaling.md` §4 client rules).
///
/// Transport-layer TLS + authenticated owning-Station session binding protect
/// the response in transit; no application-layer response signature is used.
///
/// Checks (fail closed):
/// - `refresh_lead_ms < ttl_ms` and `ttl_ms > 0`;
/// - `issued_at + ttl_ms` does not overflow;
/// - relay-only responses contain only authenticated TURN servers;
/// - every TURN credential passes the pairwise-pseudonym privacy guard.
pub fn verify_ice_config_outcome(outcome: &MediaIceConfigurationResponseBody) -> Result<IceConfig> {
    if outcome.ttl_ms == 0 || outcome.refresh_lead_ms >= outcome.ttl_ms {
        return Err(Error::Protocol(
            "ice_config_denied: refresh_lead_ms must be below a positive ttl_ms".to_owned(),
        ));
    }

    outcome.expires_at().map_err(|err| {
        Error::Protocol(format!(
            "ice_config_denied: expiry computation failed: {err}"
        ))
    })?;

    if outcome.turn_required.unwrap_or(false)
        && (outcome.ice_servers.is_empty()
            || outcome.ice_servers.iter().any(|server| {
                server
                    .urls
                    .iter()
                    .any(|url| !url.starts_with("turn:") && !url.starts_with("turns:"))
                    || server.username.as_deref().is_none_or(str::is_empty)
                    || server.credential.as_deref().is_none_or(str::is_empty)
            }))
    {
        return Err(Error::Protocol(
            "ice_config_denied: relay-only requires authenticated TURN servers".to_owned(),
        ));
    }
    for server in &outcome.ice_servers {
        if server.urls.is_empty() {
            return Err(Error::Protocol(
                "ice_config_denied: ice server entry has no urls".to_owned(),
            ));
        }
        validate_ice_server_credential_privacy(server)?;
    }

    Ok(IceConfig {
        scope_ref: outcome.scope_ref.clone(),
        endpoint: outcome.endpoint.clone(),
        call_id: outcome.call_id.clone(),
        actor_id: outcome.actor_id.clone(),
        ice_servers: outcome.ice_servers.clone(),
        issued_at: outcome.issued_at,
        ttl_ms: outcome.ttl_ms,
        refresh_lead_ms: outcome.refresh_lead_ms,
        turn_required: outcome.turn_required.unwrap_or(false),
    })
}

#[cfg(test)]
mod tests {
    use arkret_wire::{RealmId, XExtensionMap};

    use super::*;

    fn actor(name: &str) -> arkret_wire::DidCoreId {
        arkret_wire::DidCoreId::new(format!("ak:did_core:webvh:z6mkfixture{name}")).unwrap()
    }

    fn realm() -> RealmId {
        RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs").unwrap()
    }

    fn ice_outcome() -> MediaIceConfigurationResponseBody {
        MediaIceConfigurationResponseBody {
            scope_ref: ScopeRef::realm(realm()),
            call_id: CallId::new("ak:call:AVxshP1cCAeTx94DZvt3ODhEjNR9Da4hbdzLBzwPU-T1").unwrap(),
            actor_id: ActorId::service(actor("alice")),
            endpoint: EndpointId::Device {
                device_id: arkret_wire::DeviceId::new(
                    "ak:device:01904100-0000-7000-8000-000000000005",
                )
                .unwrap(),
            },
            ice_servers: vec![
                MediaIceServer {
                    extensions: Default::default(),
                    urls: vec!["stun:stun.example.com".to_owned()],
                    username: None,
                    credential: None,
                    credential_type: None,
                },
                MediaIceServer {
                    extensions: Default::default(),
                    urls: vec!["turn:turn.example.com".to_owned()],
                    username: Some("1718000000:rand".to_owned()),
                    credential: Some("secret".to_owned()),
                    credential_type: None,
                },
            ],
            ttl_ms: 300_000,
            refresh_lead_ms: 60_000,
            issued_at: "2026-05-27T12:29:56.000Z".parse().unwrap(),
            turn_required: None,
            constraints: None,
            next_retry_at: None,
            extensions: XExtensionMap::default(),
        }
    }

    #[test]
    fn simultaneous_calls_cannot_exchange_ice_credentials() {
        use arkret_models_collaboration::objects::media::{
            MediaIceConfigurationRequestBody, MediaIceMode,
        };
        let mut response = ice_outcome();
        let request = MediaIceConfigurationRequestBody {
            actor_id: response.actor_id.clone(),
            endpoint: response.endpoint.clone(),
            scope_ref: response.scope_ref.clone(),
            call_id: response.call_id.clone(),
            mode: MediaIceMode::Turn,
        };
        response
            .validate_for_request(&request, response.issued_at)
            .unwrap();
        response.call_id =
            CallId::new("ak:call:AV2POYJXMfLYPg5u4jsNfpIyQjrEWx4_pWcsA9U7yXJQ").unwrap();
        assert!(
            response
                .validate_for_request(&request, response.issued_at)
                .is_err()
        );
    }

    #[test]
    fn ice_config_verifies_parses_and_classifies_servers() {
        let outcome = ice_outcome();
        let config = verify_ice_config_outcome(&outcome).unwrap();
        assert_eq!(config.ttl_ms, 300_000);
        assert_eq!(config.turn_servers().count(), 1);
        assert!(!config.turn_required);
    }

    #[test]
    fn ice_clock_guard_preserves_credential_expiry() {
        let outcome = ice_outcome();
        let issued = outcome.issued_at;
        outcome
            .validate_time_at(issued - jiff::SignedDuration::from_millis(30000))
            .unwrap();
        assert!(
            outcome
                .validate_time_at(issued - jiff::SignedDuration::from_millis(30001))
                .is_err()
        );
        assert!(
            outcome
                .validate_time_at(outcome.expires_at().unwrap())
                .is_err()
        );
    }

    #[test]
    fn relay_only_rejects_mixed_or_empty_servers() {
        let mut outcome = ice_outcome();
        outcome.turn_required = Some(true);
        assert!(verify_ice_config_outcome(&outcome).is_err());
        outcome.ice_servers.retain(MediaIceServer::is_turn);
        assert!(verify_ice_config_outcome(&outcome).is_ok());
        outcome.ice_servers.clear();
        assert!(verify_ice_config_outcome(&outcome).is_err());
    }

    #[test]
    fn ice_config_rejects_bad_ttl_and_overflow() {
        let mut bad_ttl = ice_outcome();
        bad_ttl.refresh_lead_ms = bad_ttl.ttl_ms;
        assert!(verify_ice_config_outcome(&bad_ttl).is_err());

        let mut zero_ttl = ice_outcome();
        zero_ttl.ttl_ms = 0;
        zero_ttl.refresh_lead_ms = 0;
        assert!(verify_ice_config_outcome(&zero_ttl).is_err());

        let mut overflow = ice_outcome();
        overflow.ttl_ms = u64::MAX;
        assert!(verify_ice_config_outcome(&overflow).is_err());
    }

    #[test]
    fn ice_config_rejects_turn_credential_leaking_did() {
        let mut leaky = ice_outcome();
        leaky.ice_servers[1].username = Some("did:webvh:z6mkfixture:alice.example".to_owned());
        assert!(verify_ice_config_outcome(&leaky).is_err());
    }
}
