//! Verification of ICE configurations signed by the account’s home Station.

use arkret_canonical::base64url::base64url_decode;
use arkret_models_collaboration::objects::media::{
    MediaIceConfigurationResponseBody, MediaIceServer, MediaIceSignatureAlgorithm,
};
use arkret_wire::{ActorId, CallId, Did, EndpointId, ScopeRef};
use ed25519_dalek::Signature;
use serde::{Deserialize, Serialize};

use crate::media::MediaServiceAnchors;
use crate::{Error, Result};

/// Strongly-typed ICE configuration parsed from a verified
/// [`MediaIceConfigurationResponseBody`] (`webrtc-signaling.md` §4 / §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceConfig {
    pub scope_ref: ScopeRef,
    pub endpoint: EndpointId,
    pub call_id: CallId,
    pub actor_id: ActorId,
    /// STUN / TURN servers offered for this call leg.
    pub ice_servers: Vec<MediaIceServer>,
    /// Signed issuance time, including time spent ringing before connection.
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: chrono::DateTime<chrono::Utc>,
    /// Credential lifetime in milliseconds.
    pub ttl_ms: u64,
    /// Refresh lead — clients SHOULD re-fetch once remaining ≤ this (always
    /// `< ttl_ms` per §4.1).
    pub refresh_lead_ms: u64,
    /// `true` when the caller MUST relay through TURN (no host/srflx).
    pub turn_required: bool,
    /// The home Station DID that signed the config (from `signature.kid`).
    pub issuer_did: Did,
}

impl IceConfig {
    /// TURN servers only.
    pub fn turn_servers(&self) -> impl Iterator<Item = &MediaIceServer> {
        self.ice_servers.iter().filter(|server| server.is_turn())
    }
}

fn validate_ice_server_credential_privacy(server: &MediaIceServer) -> Result<()> {
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "did:web:",
        "did:plc:",
        "did:key:",
        "did:webvh:",
        "did:webs:",
        "did:keri:",
    ];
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

fn ice_config_signing_input(outcome: &MediaIceConfigurationResponseBody) -> Result<Vec<u8>> {
    outcome.signature_input().map_err(|err| {
        Error::Protocol(format!(
            "ice_config_denied: transcript construction failed: {err}"
        ))
    })
}

fn verify_ice_config_signature(
    outcome: &MediaIceConfigurationResponseBody,
    anchors: &MediaServiceAnchors,
    kid: &str,
) -> Result<()> {
    if outcome.signature.signature_algorithm != MediaIceSignatureAlgorithm::Ed25519 {
        return Err(Error::Protocol(
            "ice_config_denied: unsupported signature algorithm".to_owned(),
        ));
    }
    let sig_b64 = &outcome.signature.signature;
    let key = anchors.verifying_key(kid).ok_or_else(|| {
        Error::Protocol(format!(
            "ice_config_denied: no verifying key registered for ICE config kid {kid}"
        ))
    })?;
    let sig_bytes = base64url_decode(sig_b64).map_err(|err| {
        Error::Protocol(format!(
            "ice_config_denied: signature.signature is not base64url: {err}"
        ))
    })?;
    let sig_array: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
        Error::Protocol(format!(
            "ice_config_denied: signature.signature must be 64 bytes, got {}",
            sig_bytes.len()
        ))
    })?;
    let signature = Signature::from_bytes(&sig_array);
    let signing_input = ice_config_signing_input(outcome)?;
    if key.verify_strict(&signing_input, &signature).is_ok() {
        return Ok(());
    }
    Err(Error::Protocol(
        "ice_config_denied: signature.signature verification failed".to_owned(),
    ))
}

/// Verify an ICE config response and project it into a strongly-typed
/// [`IceConfig`] (`webrtc-signaling.md` §4 client rules).
///
/// Checks (fail closed):
/// - the top-level `signature.kid` resolves to the anchored home Station DID;
/// - `refresh_lead_ms < ttl_ms` and `ttl_ms > 0`;
/// - `signature.signature` verifies as Ed25519(ed25519) over the canonical transcript;
/// - every TURN credential passes the pairwise-pseudonym privacy guard.
pub fn verify_ice_config_outcome(
    outcome: &MediaIceConfigurationResponseBody,
    anchors: &MediaServiceAnchors,
) -> Result<IceConfig> {
    let kid = outcome.signature.kid.clone();
    if kid.is_empty() {
        return Err(Error::Protocol(
            "ice_config_denied: signature missing kid".to_owned(),
        ));
    }
    let issuer_did = kid.split('#').next().unwrap_or(&kid).to_owned();
    if anchors.is_empty() || !anchors.contains(&issuer_did) {
        return Err(Error::Protocol(format!(
            "ice_config_denied: signature issuer {issuer_did} is outside the trusted home Station keys"
        )));
    }
    if outcome.ttl_ms == 0 || outcome.refresh_lead_ms >= outcome.ttl_ms {
        return Err(Error::Protocol(
            "ice_config_denied: refresh_lead_ms must be below a positive ttl_ms".to_owned(),
        ));
    }
    verify_ice_config_signature(outcome, anchors, &kid)?;

    outcome.expires_at().map_err(|err| {
        Error::Protocol(format!(
            "ice_config_denied: expiry computation failed: {err}"
        ))
    })?;

    if outcome.turn_required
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
        turn_required: outcome.turn_required,
        issuer_did: Did::new(issuer_did)?,
    })
}

#[cfg(test)]
mod tests {
    use arkret_models_collaboration::objects::media::{
        MediaIceConfigurationSignature, MediaIceSignatureAlgorithm,
    };
    use arkret_wire::XExtensionMap;
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn did(name: &str) -> Did {
        Did::new(format!("did:webvh:z6mkfixture{name}:{name}.example")).unwrap()
    }

    fn actor(name: &str) -> arkret_wire::DidCoreId {
        arkret_wire::DidCoreId::new(format!("ak:did_core:webvh:z6mkfixture{name}")).unwrap()
    }

    use arkret_wire::RealmId;
    fn realm() -> RealmId {
        RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs").unwrap()
    }

    const MEDIA_KID: &str = "did:webvh:z6mkfixturemedia:media.example#notary-key";

    fn issuer_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn anchors_with_issuer_key(key: &SigningKey) -> MediaServiceAnchors {
        MediaServiceAnchors::new([(actor("media"), did("media"))])
            .unwrap()
            .with_keys([(MEDIA_KID.to_owned(), key.verifying_key())])
            .unwrap()
    }

    fn sign_ice_outcome(
        mut outcome: MediaIceConfigurationResponseBody,
        kid: &str,
        key: &SigningKey,
    ) -> MediaIceConfigurationResponseBody {
        let signing_input = ice_config_signing_input(&outcome).unwrap();
        outcome.signature = MediaIceConfigurationSignature {
            kid: kid.to_owned(),
            signature_algorithm: MediaIceSignatureAlgorithm::Ed25519,
            signature: arkret_canonical::base64url_encode(key.sign(&signing_input).to_bytes()),
        };
        outcome
    }

    fn signed_ice_outcome(kid: &str, key: &SigningKey) -> MediaIceConfigurationResponseBody {
        sign_ice_outcome(ice_outcome(kid), kid, key)
    }

    fn ice_outcome(kid: &str) -> MediaIceConfigurationResponseBody {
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
                    urls: vec!["stun:stun.example.com".to_owned()],
                    username: None,
                    credential: None,
                    credential_type: None,
                },
                MediaIceServer {
                    urls: vec!["turn:turn.example.com".to_owned()],
                    username: Some("1718000000:rand".to_owned()),
                    credential: Some("secret".to_owned()),
                    credential_type: None,
                },
            ],
            ttl_ms: 300_000,
            refresh_lead_ms: 60_000,
            issued_at: "2026-05-27T12:29:56.000Z".parse().unwrap(),
            turn_required: false,
            constraints: None,
            next_retry_at: None,
            signature: MediaIceConfigurationSignature {
                kid: kid.to_owned(),
                signature_algorithm: MediaIceSignatureAlgorithm::Ed25519,
                signature: "A".repeat(86),
            },
            extensions: XExtensionMap::default(),
        }
    }

    #[test]
    fn ice_config_verifies_parses_and_classifies_servers() {
        let key = issuer_key();
        let anchors = anchors_with_issuer_key(&key);
        let outcome = signed_ice_outcome(MEDIA_KID, &key);
        let config = verify_ice_config_outcome(&outcome, &anchors).unwrap();
        assert_eq!(config.issuer_did, did("media"));
        assert_eq!(config.ttl_ms, 300_000);
        assert_eq!(config.turn_servers().count(), 1);
        assert!(!config.turn_required);
    }

    #[test]
    fn relay_only_rejects_signed_mixed_or_empty_servers() {
        let key = issuer_key();
        let anchors = anchors_with_issuer_key(&key);
        let mut outcome = ice_outcome(MEDIA_KID);
        outcome.turn_required = true;
        assert!(
            verify_ice_config_outcome(
                &sign_ice_outcome(outcome.clone(), MEDIA_KID, &key),
                &anchors
            )
            .is_err()
        );
        outcome.ice_servers.retain(MediaIceServer::is_turn);
        assert!(
            verify_ice_config_outcome(
                &sign_ice_outcome(outcome.clone(), MEDIA_KID, &key),
                &anchors
            )
            .is_ok()
        );
        outcome.ice_servers.clear();
        assert!(
            verify_ice_config_outcome(&sign_ice_outcome(outcome, MEDIA_KID, &key), &anchors)
                .is_err()
        );
    }

    #[test]
    fn ice_config_rejects_unanchored_issuer_and_bad_ttl() {
        let key = issuer_key();
        let anchors = anchors_with_issuer_key(&key);
        let stranger = signed_ice_outcome("did:webvh:z6mkfixture:evil.example#notary-key", &key);
        let err = verify_ice_config_outcome(&stranger, &anchors).unwrap_err();
        assert!(err.to_string().contains("ice_config_denied"));

        let mut bad_ttl = signed_ice_outcome(MEDIA_KID, &key);
        bad_ttl.refresh_lead_ms = bad_ttl.ttl_ms;
        assert!(verify_ice_config_outcome(&bad_ttl, &anchors).is_err());
    }

    #[test]
    fn ice_config_rejects_turn_credential_leaking_did() {
        let key = issuer_key();
        let anchors = anchors_with_issuer_key(&key);
        let mut leaky = ice_outcome(MEDIA_KID);
        leaky.ice_servers[1].username = Some("did:webvh:z6mkfixture:alice.example".to_owned());
        let leaky = sign_ice_outcome(leaky, MEDIA_KID, &key);
        assert!(verify_ice_config_outcome(&leaky, &anchors).is_err());
    }

    #[test]
    fn ice_config_rejects_missing_or_bad_signature() {
        let key = issuer_key();
        let anchors = anchors_with_issuer_key(&key);

        let mut missing_sig = ice_outcome(MEDIA_KID);
        missing_sig.signature.signature.clear();
        assert!(verify_ice_config_outcome(&missing_sig, &anchors).is_err());

        let mut tampered = signed_ice_outcome(MEDIA_KID, &key);
        tampered.ttl_ms += 1;
        assert!(verify_ice_config_outcome(&tampered, &anchors).is_err());

        let no_key = MediaServiceAnchors::new([(actor("media"), did("media"))]).unwrap();
        let signed = signed_ice_outcome(MEDIA_KID, &key);
        assert!(verify_ice_config_outcome(&signed, &no_key).is_err());
    }
}
