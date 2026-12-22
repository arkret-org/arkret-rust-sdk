//! Native service identity material for protocol tests. No database or process setup.

use anyhow::Result;
use arkret_canonical::Timestamp;
use arkret_identity::{
    DidResolver as _, DidWebvhDocumentHttpResponse, DidWebvhLogHttpResponse, DidWebvhResolver,
};
use arkret_models_identity::{
    AuthenticatedServiceResolution, DidMethodUri, IdentityLogListResponseBody,
};
use arkret_wire::{Did, DidCoreId, DidUrl, ProtocolSignature, ServiceKind};
use ed25519_dalek::SigningKey;
use rand_core::SeedableRng as _;

pub struct ServiceIdentityFixture {
    pub resolution: AuthenticatedServiceResolution,
    pub history: IdentityLogListResponseBody,
    pub signing_key: SigningKey,
    pub service_id: DidCoreId,
    pub verification_method: DidUrl,
}

impl ServiceIdentityFixture {
    /// Deterministic Station with retained native history for signed test records.
    pub fn station(seed: u8) -> Self {
        Self::webvh(
            &format!("https://station-{seed}.example/").parse().unwrap(),
            seed.into(),
            [seed; 32],
            "station-key",
            "2020-01-01T00:00:00Z".parse().unwrap(),
            "2020-01-01T00:01:00Z".parse().unwrap(),
        )
        .expect("valid Station inception")
    }

    /// Keep the RNG seed explicit so existing pinned native identities stay exact.
    pub fn webvh(
        endpoint: &url::Url,
        rng_seed: u64,
        signing_seed: [u8; 32],
        fragment: &str,
        inception_at: Timestamp,
        observed_at: Timestamp,
    ) -> Result<Self> {
        Self::webvh_for_kind(
            endpoint,
            rng_seed,
            signing_seed,
            fragment,
            inception_at,
            observed_at,
            ServiceKind::Station,
        )
    }

    /// Build an AppletService from its real signed inception, without relabeling a Station.
    pub fn webvh_applet_service(
        endpoint: &url::Url,
        rng_seed: u64,
        signing_seed: [u8; 32],
        fragment: &str,
        inception_at: Timestamp,
        observed_at: Timestamp,
    ) -> Result<Self> {
        Self::webvh_for_kind(
            endpoint,
            rng_seed,
            signing_seed,
            fragment,
            inception_at,
            observed_at,
            ServiceKind::AppletService,
        )
    }

    /// Build a PushGateway from its own signed inception and operational key.
    pub fn webvh_push_gateway(
        endpoint: &url::Url,
        rng_seed: u64,
        signing_seed: [u8; 32],
        fragment: &str,
        inception_at: Timestamp,
        observed_at: Timestamp,
    ) -> Result<Self> {
        Self::webvh_for_kind(
            endpoint,
            rng_seed,
            signing_seed,
            fragment,
            inception_at,
            observed_at,
            ServiceKind::PushGateway,
        )
    }

    fn webvh_for_kind(
        endpoint: &url::Url,
        rng_seed: u64,
        signing_seed: [u8; 32],
        fragment: &str,
        inception_at: Timestamp,
        observed_at: Timestamp,
        service_kind: ServiceKind,
    ) -> Result<Self> {
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(rng_seed);
        let input = arkret_signatures::webvh::ServiceInceptionInput {
            principal_endpoint: endpoint,
            local_id: "service",
            also_known_as: &[],
            version_created_at: inception_at,
            did_key_fragment: Some(fragment),
        };
        let prepared = match service_kind {
            ServiceKind::Station => {
                arkret_signatures::webvh::prepare_service_inception_with_did_key_seed(
                    &mut rng,
                    &input,
                    &signing_seed,
                )?
            }
            ServiceKind::AppletService => {
                arkret_signatures::webvh::prepare_applet_service_inception_with_did_key_seed(
                    &mut rng,
                    &input,
                    &signing_seed,
                )?
            }
            ServiceKind::PushGateway => {
                arkret_signatures::webvh::prepare_push_gateway_inception_with_did_key_seed(
                    &mut rng,
                    &input,
                    &signing_seed,
                )?
            }
            _ => anyhow::bail!(
                "fixture only constructs Station, AppletService or PushGateway identities"
            ),
        };
        let did = Did::new(prepared.did.clone())?;
        let service_id = arkret_wire::project_did_to_core_id(&did)?;
        let mut resolver = DidWebvhResolver::new();
        resolver.insert_verified(
            &did,
            DidWebvhDocumentHttpResponse {
                url: DidWebvhResolver::document_url(&did)?,
                content_type: "application/json".into(),
                body: serde_json::to_vec(&prepared.log_entry["state"])?,
            },
            DidWebvhLogHttpResponse {
                url: DidWebvhResolver::log_url(&did)?,
                content_type: "application/jsonl".into(),
                body: serde_json::to_vec(&prepared.log_entry)?,
            },
            None,
        )?;
        let resolution = arkret_identity::build_authenticated_webvh_service_resolution(
            service_id.clone(),
            service_kind.to_string(),
            resolver.resolve_did(&did)?.document,
            vec![prepared.log_entry.clone()],
            vec![],
            observed_at,
        )?;
        Ok(Self {
            resolution,
            history: IdentityLogListResponseBody {
                did,
                method: DidMethodUri::Webvh,
                native_history: Some(true),
                entries: vec![prepared.log_entry.clone()],
                next_cursor: None,
                has_more: false,
            },
            signing_key: SigningKey::from_bytes(&signing_seed),
            service_id,
            verification_method: DidUrl::new(prepared.did_key_id.clone())
                .map_err(anyhow::Error::msg)?,
        })
    }

    /// Sign the domain-prefixed Contact transcript produced by the SDK.
    pub fn sign_contact(
        &self,
        bytes: &[u8],
        at: Timestamp,
    ) -> arkret_wire::Result<arkret_wire::DetachedObjectSignature> {
        use ed25519_dalek::Signer as _;
        Ok(arkret_wire::DetachedObjectSignature {
            verification_method: self.verification_method.clone(),
            created_at: at,
            signature: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                self.signing_key.sign(bytes).to_bytes(),
            ))
            .map_err(|e| arkret_wire::WireError::Protocol(e.to_owned()))?,
        })
    }

    pub fn sign(&self, bytes: &[u8], at: Timestamp) -> arkret_wire::Result<ProtocolSignature> {
        let signature = arkret_signatures::sign_native_ed25519(&self.signing_key, bytes);
        Ok(ProtocolSignature {
            verification_method: self.verification_method.clone(),
            created_at: at,
            signature,
        })
    }
}
