//! Unsigned ICE protocol fixture material; no TURN allocation or live service admission.

use anyhow::Result;
use arkret_models_collaboration::objects::media::{
    MediaIceConfigurationRequestBody, MediaIceConfigurationResponseBody, MediaIceServer,
};
use chrono::{DateTime, Utc};

use crate::service_identity::ServiceIdentityFixture;

/// Structural fixture material only: the fixed public TURN tag and placeholder
/// credential provide no privacy, live issuance, allocation or admission evidence.
pub fn signed_config(
    request: &MediaIceConfigurationRequestBody,
    _authority: &ServiceIdentityFixture,
    issued_at: DateTime<Utc>,
) -> Result<MediaIceConfigurationResponseBody> {
    let outcome = MediaIceConfigurationResponseBody {
        scope_ref: request.scope_ref.clone(),
        call_id: request.call_id.clone(),
        actor_id: request.actor_id.clone(),
        endpoint: request.endpoint.clone(),
        ice_servers: vec![
            MediaIceServer {
                urls: vec!["stun:stun.server.local:3478".into()],
                username: None,
                credential: None,
                credential_type: None,
            },
            MediaIceServer {
                urls: vec!["turn:turn.server.local:3478?transport=udp".into()],
                username: Some(format!(
                    "{}:{}",
                    issued_at.timestamp() + 600,
                    "fixture_only_not_private"
                )),
                credential: Some("fixture-turn-credential".into()),
                credential_type: None,
            },
        ],
        ttl_ms: 600_000,
        refresh_lead_ms: 150_000,
        issued_at,
        turn_required: false,
        constraints: None,
        next_retry_at: None,
        extensions: Default::default(),
    };
    arkret_signatures::media::verify_ice_config_outcome(&outcome)?;
    Ok(outcome)
}
