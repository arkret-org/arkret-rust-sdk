//! Origin-Station endpoint liveness attestation (`crypto-media/device-lifecycle.md` §8.2).
//!
//! `EndpointLivenessAttestation` (`ak.endpoint_liveness_attestation.v1`) is the closed
//! 6+1 field origin-Station bare 64-byte Ed25519 signature over `(endpoint_bundle_id,
//! device_authorize_event_id, attested_at, expires_at, owner_transfer_acceptance_intent_digest?,
//! verification_method)`. Both `H` at issuance and `G` at first admission enforce
//! `0 < expires_at - attested_at <= 30000ms`, `expires_at <= min_chain_cert_expires_at`
//! when `capability_certificates` is non-empty, `attested_at <= G_now + 60000ms`, and
//! `G_now < expires_at`.

use arkret_canonical::Timestamp;
use arkret_models_crypto::{
    DeviceAuthorizationWindow, EndpointLivenessAttestation, RecoveredEndpointDeviceProjection,
};
use arkret_wire::{
    AccountId, Base64UrlString, Did, DidCoreId, DidUrl, EndpointAuthBundleEntry,
    EndpointAuthBundleId, EventId, Hash,
};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};

use crate::PublicKeyMaterial;

/// Sign one closed 6+1 field [`EndpointLivenessAttestation`].
#[allow(clippy::too_many_arguments)]
pub fn sign_endpoint_liveness_attestation(
    endpoint_bundle_id: EndpointAuthBundleId,
    device_authorize_event_id: EventId,
    attested_at: Timestamp,
    expires_at: Timestamp,
    min_chain_cert_expires_at: Option<Timestamp>,
    owner_transfer_acceptance_intent_digest: Option<Hash>,
    verification_method: DidUrl,
    signing_key: &SigningKey,
) -> arkret_wire::Result<EndpointLivenessAttestation> {
    let mut attestation = EndpointLivenessAttestation {
        endpoint_bundle_id,
        device_authorize_event_id,
        attested_at,
        expires_at,
        owner_transfer_acceptance_intent_digest,
        verification_method,
        signature: Base64UrlString::new("A".repeat(86))
            .map_err(|e| arkret_wire::WireError::Protocol(e.to_owned()))?,
    };
    attestation.validate_liveness_window(min_chain_cert_expires_at)?;
    let bytes = attestation.signing_bytes()?;
    let sig = signing_key.sign(&bytes);
    attestation.signature =
        Base64UrlString::new(arkret_canonical::base64url_encode(sig.to_bytes()))
            .map_err(|e| arkret_wire::WireError::Protocol(e.to_owned()))?;
    Ok(attestation)
}

/// Verify one [`EndpointLivenessAttestation`] against the origin Station's Ed25519 key.
///
/// Enforces:
/// - `verification_method` DID projects onto `expected_station_id`
/// - `0 < expires_at - attested_at <= 30000ms`
/// - `expires_at <= min_chain_cert_expires_at` when non-empty delegation chain
/// - `attested_at <= now + 60000ms` (60s skew tolerance applies only to `attested_at`)
/// - `now < expires_at`
/// - bare 64-byte Ed25519 signature over `ak.endpoint_liveness_attestation.v1\n` + JCS(unsigned)
pub fn verify_endpoint_liveness_attestation(
    attestation: &EndpointLivenessAttestation,
    expected_station_id: &DidCoreId,
    min_chain_cert_expires_at: Option<Timestamp>,
    station_key: &VerifyingKey,
    now: Timestamp,
) -> arkret_wire::Result<()> {
    let controller = proof_controller(&attestation.verification_method)?;
    if &controller != expected_station_id {
        return Err(arkret_wire::WireError::Protocol(
            "endpoint liveness attestation signer is not the origin Station".to_owned(),
        ));
    }
    attestation.validate_admission_clock(min_chain_cert_expires_at, now)?;
    let raw_sig = arkret_canonical::base64url_decode(attestation.signature.as_str())
        .map_err(|_| arkret_wire::WireError::Protocol("malformed liveness signature".into()))?;
    if arkret_canonical::base64url_encode(&raw_sig) != attestation.signature.as_str() {
        return Err(arkret_wire::WireError::Protocol(
            "noncanonical endpoint liveness attestation signature".into(),
        ));
    }
    let sig_bytes: [u8; 64] = raw_sig
        .try_into()
        .map_err(|_| arkret_wire::WireError::Protocol("invalid liveness signature size".into()))?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    crate::native_ed25519_key(station_key.as_bytes())
        .map_err(|e| arkret_wire::WireError::Protocol(e.to_string()))?
        .verify_strict(&attestation.signing_bytes()?, &sig)
        .map_err(|_| {
            arkret_wire::WireError::Protocol(
                "invalid endpoint liveness attestation signature".into(),
            )
        })
}

/// Verify an [`EndpointLivenessAttestation`] together with its resolved [`EndpointAuthBundleEntry`]
/// and recover all 7 endpoint projection fields.
pub fn verify_and_recover_endpoint_liveness_projection(
    attestation: &EndpointLivenessAttestation,
    entry: &EndpointAuthBundleEntry,
    expected_account_id: &AccountId,
    station_key: &VerifyingKey,
    now: Timestamp,
) -> arkret_wire::Result<RecoveredEndpointDeviceProjection> {
    let recovered = attestation.recover_device_projection(entry)?;
    if &recovered.account_id != expected_account_id {
        return Err(arkret_wire::WireError::Protocol(
            "endpoint auth bundle belongs to a different account".to_owned(),
        ));
    }
    verify_endpoint_liveness_attestation(
        attestation,
        &expected_account_id.station_id,
        recovered.min_chain_cert_expires_at,
        station_key,
        now,
    )?;
    Ok(recovered)
}

/// Device evidence verified while its current-query liveness window was valid.
#[derive(Clone, Debug)]
pub struct CachedVerifiedDeviceProjection {
    recovered: RecoveredEndpointDeviceProjection,
}

impl CachedVerifiedDeviceProjection {
    pub fn recovered(&self) -> &RecoveredEndpointDeviceProjection {
        &self.recovered
    }

    pub fn authorization_window(&self) -> &DeviceAuthorizationWindow {
        &self.recovered.projection.authorization_window
    }

    pub fn validate_publication_time(&self, signed_at: Timestamp) -> arkret_wire::Result<()> {
        let window = &self.recovered.projection.authorization_window;
        if signed_at < window.not_before
            || window.expires_at.is_some_and(|expiry| signed_at >= expiry)
        {
            return Err(arkret_wire::WireError::Protocol(
                "ordinary publication is outside the authenticated device authorization window"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

pub fn authenticate_endpoint_liveness_for_caching(
    attestation: &EndpointLivenessAttestation,
    entry: &EndpointAuthBundleEntry,
    expected_account_id: &AccountId,
    station_key: &VerifyingKey,
    observed_at: Timestamp,
) -> arkret_wire::Result<CachedVerifiedDeviceProjection> {
    if attestation
        .owner_transfer_acceptance_intent_digest
        .is_some()
    {
        return Err(arkret_wire::WireError::Protocol(
            "finite owner transfer evidence is not an ordinary publication cache".into(),
        ));
    }
    if observed_at < attestation.attested_at {
        return Err(arkret_wire::WireError::Protocol(
            "device evidence predates its attestation".to_owned(),
        ));
    }
    let recovered = verify_and_recover_endpoint_liveness_projection(
        attestation,
        entry,
        expected_account_id,
        station_key,
        observed_at,
    )?;
    Ok(CachedVerifiedDeviceProjection { recovered })
}

pub fn verify_endpoint_liveness_with_key_material(
    attestation: &EndpointLivenessAttestation,
    expected_station_id: &DidCoreId,
    min_chain_cert_expires_at: Option<Timestamp>,
    station_key: &PublicKeyMaterial,
    at: Timestamp,
) -> arkret_wire::Result<()> {
    let bytes = station_key
        .ed25519_bytes()
        .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))?;
    let key = crate::native_ed25519_key(&bytes)
        .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))?;
    verify_endpoint_liveness_attestation(
        attestation,
        expected_station_id,
        min_chain_cert_expires_at,
        &key,
        at,
    )
}

fn proof_controller(verification_method: &DidUrl) -> arkret_wire::Result<DidCoreId> {
    let (bare, fragment) = verification_method
        .as_str()
        .rsplit_once('#')
        .ok_or_else(|| {
            arkret_wire::WireError::Protocol(
                "endpoint liveness attestation verification method has no fragment".to_owned(),
            )
        })?;
    if fragment.is_empty() {
        return Err(arkret_wire::WireError::Protocol(
            "endpoint liveness attestation verification method has an empty fragment".to_owned(),
        ));
    }
    let did = Did::new(bare.to_owned())?;
    Ok(arkret_wire::project_did_to_core_id(&did)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn station_id() -> DidCoreId {
        DidCoreId::new("ak:did_core:webvh:z6mkfixtureps").unwrap()
    }

    fn bundle_id() -> EndpointAuthBundleId {
        EndpointAuthBundleId::new(format!("ak:endpoint_bundle:sha256:{}", "a".repeat(64))).unwrap()
    }

    fn authorize_event_id() -> EventId {
        EventId::new("ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e").unwrap()
    }

    fn verification_method() -> DidUrl {
        DidUrl::new("did:webvh:z6mkfixtureps:ps.example#signing-1").unwrap()
    }

    #[test]
    fn signed_liveness_attestation_enforces_30s_cap_60s_skew_and_parent_cert_ceiling() {
        let signing_key = SigningKey::from_bytes(&[11_u8; 32]);
        let attested_at = Timestamp::from_utc_calendar(2026, 8, 15, 0, 0, 0).unwrap();
        let expires_at = attested_at + jiff::SignedDuration::from_secs(30);
        let signed = sign_endpoint_liveness_attestation(
            bundle_id(),
            authorize_event_id(),
            attested_at,
            expires_at,
            None,
            None,
            verification_method(),
            &signing_key,
        )
        .unwrap();
        verify_endpoint_liveness_attestation(
            &signed,
            &station_id(),
            None,
            &signing_key.verifying_key(),
            attested_at,
        )
        .unwrap();

        // 60s skew tolerance applies to attested_at (when attested_at <= G_now + 60s and G_now <
        // expires_at), e.g. attested_at is 20s in the future relative to G_now while expires_at =
        // attested_at + 30s.
        let skew_now = attested_at - jiff::SignedDuration::from_secs(20);
        verify_endpoint_liveness_attestation(
            &signed,
            &station_id(),
            None,
            &signing_key.verifying_key(),
            skew_now,
        )
        .unwrap();

        // Skew NEVER extends expires_at: at G_now == expires_at it MUST reject!
        assert!(
            verify_endpoint_liveness_attestation(
                &signed,
                &station_id(),
                None,
                &signing_key.verifying_key(),
                expires_at,
            )
            .is_err()
        );

        // Lifespan > 30s MUST reject at both issuance and admission!
        assert!(
            sign_endpoint_liveness_attestation(
                bundle_id(),
                authorize_event_id(),
                attested_at,
                attested_at + jiff::SignedDuration::from_millis(30_001),
                None,
                None,
                verification_method(),
                &signing_key,
            )
            .is_err()
        );

        // Valid <=30s signature whose expires_at exceeds parent/leaf min_chain_cert_expires_at MUST
        // reject on G!
        let earlier_cert_cap = attested_at + jiff::SignedDuration::from_secs(20);
        assert!(
            verify_endpoint_liveness_attestation(
                &signed,
                &station_id(),
                Some(earlier_cert_cap),
                &signing_key.verifying_key(),
                attested_at,
            )
            .is_err()
        );

        // Tampering with device_authorize_event_id or foreign controller MUST reject.
        let mut tampered = signed.clone();
        tampered.device_authorize_event_id =
            EventId::new("ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_f").unwrap();
        assert!(
            verify_endpoint_liveness_attestation(
                &tampered,
                &station_id(),
                None,
                &signing_key.verifying_key(),
                attested_at,
            )
            .is_err()
        );
        assert!(
            verify_endpoint_liveness_attestation(
                &signed,
                &DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
                None,
                &signing_key.verifying_key(),
                attested_at,
            )
            .is_err()
        );
    }

    #[test]
    fn owner_transfer_intent_digest_is_covered_by_bare_signature() {
        let key = SigningKey::from_bytes(&[31; 32]);
        let attested_at = Timestamp::from_utc_calendar(2026, 8, 15, 0, 0, 0).unwrap();
        let expires_at = attested_at + jiff::SignedDuration::from_secs(30);
        let digest = Hash::new(format!("sha256:{}", "ab".repeat(32))).unwrap();
        let signed = sign_endpoint_liveness_attestation(
            bundle_id(),
            authorize_event_id(),
            attested_at,
            expires_at,
            None,
            Some(digest),
            verification_method(),
            &key,
        )
        .unwrap();
        verify_endpoint_liveness_attestation(
            &signed,
            &station_id(),
            None,
            &key.verifying_key(),
            attested_at,
        )
        .unwrap();
        let mut mutated = signed;
        mutated.owner_transfer_acceptance_intent_digest =
            Some(Hash::new(format!("sha256:{}", "cd".repeat(32))).unwrap());
        assert!(
            verify_endpoint_liveness_attestation(
                &mutated,
                &station_id(),
                None,
                &key.verifying_key(),
                attested_at,
            )
            .is_err()
        );
    }
}
