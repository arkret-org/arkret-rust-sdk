//! WebVH trust roots for endpoint certificate verification.
use arkret_canonical::Timestamp;
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::endpoint_auth::{AuthorityStatement, EndpointAuthorityVerifier};
use arkret_wire::{
    AccountGenerationCert, AccountId, DeviceId, EndpointAuthBundleEntry, EndpointAuthPins,
    EndpointAuthorityMethod, EndpointAuthorityProof, EndpointRecoveryPolicyCore, RecoveryMethod,
    ResolutionMethodHistoryEvidence, Result, WireError,
};

use crate::{VerifiedDidWebvhLog, endpoint_update_key_at, verify_endpoint_control_history};

fn invalid(message: &str) -> WireError {
    WireError::Protocol(message.to_owned())
}

pub struct WebvhEndpointVerifier<'a> {
    entry: &'a EndpointAuthBundleEntry,
    log: VerifiedDidWebvhLog,
    at: Timestamp,
    pins: &'a EndpointAuthPins,
}

impl<'a> WebvhEndpointVerifier<'a> {
    pub fn new(
        entry: &'a EndpointAuthBundleEntry,
        account: &AccountId,
        at: Timestamp,
        pins: &'a EndpointAuthPins,
    ) -> crate::Result<Self> {
        if &entry.bundle.account_id != account {
            return Err(crate::IdentityError::Protocol(
                "endpoint account mismatch".into(),
            ));
        }
        let log = verify_endpoint_control_history(account, &entry.bundle.did_webvh_control_proof)?;
        pins.clone()
            .advance(entry)
            .map_err(|e| crate::IdentityError::Protocol(e.to_string()))?;
        Ok(Self {
            entry,
            log,
            at,
            pins,
        })
    }

    /// Require an independently authenticated historical revocation cut.
    /// This verifier may not be used to grant current authority.
    pub fn new_historical(
        entry: &'a EndpointAuthBundleEntry,
        account: &AccountId,
        at: Timestamp,
        pins: &'a EndpointAuthPins,
    ) -> crate::Result<Self> {
        if &entry.bundle.account_id != account {
            return Err(crate::IdentityError::Protocol(
                "endpoint account mismatch".into(),
            ));
        }
        let log = verify_endpoint_control_history(account, &entry.bundle.did_webvh_control_proof)?;
        pins.verify_historical_prefix(entry)
            .map_err(|e| crate::IdentityError::Protocol(e.to_string()))?;
        Ok(Self {
            entry,
            log,
            at,
            pins,
        })
    }
}

impl EndpointAuthorityVerifier for WebvhEndpointVerifier<'_> {
    fn verify_control_history(
        &self,
        account: &AccountId,
        history: &ResolutionMethodHistoryEvidence,
    ) -> Result<()> {
        if &self.entry.bundle.account_id != account
            || history != &self.entry.bundle.did_webvh_control_proof
        {
            return Err(invalid("endpoint control history changed"));
        }
        Ok(())
    }
    fn verify_generation_fence(&self, cert: &AccountGenerationCert) -> Result<()> {
        if !arkret_wire::ProtocolTimeToleranceScenario::GenerationCert
            .accepts_at(cert.issued_at, self.at)
            || !self
                .entry
                .bundle
                .generation_entries
                .iter()
                .any(|g| &g.certificate == cert)
        {
            return Err(invalid("invalid generation authorization cut"));
        }
        Ok(())
    }
    fn verify_policy_fence(
        &self,
        account: &AccountId,
        policy: &EndpointRecoveryPolicyCore,
    ) -> Result<()> {
        if account != &self.entry.bundle.account_id || policy.not_before > self.at {
            return Err(invalid("invalid policy cut"));
        }
        Ok(())
    }
    fn verify_device_at(
        &self,
        account: &AccountId,
        generation: u64,
        device: &DeviceId,
        at: Timestamp,
    ) -> Result<()> {
        if account != &self.entry.bundle.account_id
            || at > self.at
            || self.pins.is_revoked_at(device, at)
            || !self.entry.bundle.generation_entries.iter().any(|entry| {
                entry.certificate.device_generation == generation
                    && arkret_wire::ProtocolTimeToleranceScenario::GenerationCert
                        .accepts_at(entry.certificate.issued_at, at)
            })
        {
            return Err(invalid("device unavailable at endpoint cut"));
        }
        Ok(())
    }

    fn authorized_keys(
        &self,
        account: &AccountId,
        statement: AuthorityStatement<'_>,
        previous: Option<&EndpointRecoveryPolicyCore>,
        proof: &EndpointAuthorityProof,
    ) -> Result<Vec<PublicKeyMaterial>> {
        if account != &self.entry.bundle.account_id {
            return Err(invalid("unexpected authorization account"));
        }
        let genesis = matches!(&statement, AuthorityStatement::Generation(cert)
            if cert.device_generation == 1 && cert.previous_generation_cert_digest.is_none() && previous.is_none());
        let (at, prior_generation) = match statement {
            AuthorityStatement::Generation(cert) => {
                (cert.issued_at, cert.device_generation.checked_sub(1))
            }
            AuthorityStatement::Policy(cert) => {
                let generation = self
                    .entry
                    .bundle
                    .generation_entries
                    .iter()
                    .find(|entry| entry.certificate.device_generation == cert.device_generation)
                    .ok_or_else(|| invalid("unknown policy generation"))?;
                if cert.policy.not_before < generation.certificate.issued_at
                    || cert.policy.not_before > self.at
                {
                    return Err(invalid("policy authorization outside its generation cut"));
                }
                (cert.policy.not_before, Some(cert.device_generation))
            }
        };
        if previous.is_some_and(|p| {
            at.duration_since(p.not_before).as_millis() < i128::from(p.cooldown_ms)
        }) {
            return Err(invalid("authorization inside recovery cooldown"));
        }
        let kid = proof
            .signer_kids
            .first()
            .ok_or_else(|| invalid("missing authority verification method"))?;
        match proof.method {
            EndpointAuthorityMethod::DidRoot => {
                // The bundle and SCID have been verified and the genesis anchor
                // PoP is checked by verify_endpoint_auth_bundle before this call.
                let root_cut = if genesis {
                    self.log
                        .entries
                        .first()
                        .filter(|first| {
                            arkret_wire::ProtocolTimeToleranceScenario::UserDidGenesis
                                .accepts_at(first.version_created_at, at)
                        })
                        .map_or(at, |first| first.version_created_at.max(at))
                } else {
                    at
                };
                Ok(vec![
                    endpoint_update_key_at(&self.log, kid, root_cut)
                        .map_err(|e| WireError::Protocol(e.to_string()))?,
                ])
            }
            EndpointAuthorityMethod::RecoveryUnlock => {
                let key = previous
                    .into_iter()
                    .flat_map(|p| &p.methods)
                    .find_map(|method| {
                        let RecoveryMethod::RecoveryUnlock { keys } = method else {
                            return None;
                        };
                        keys.iter().find(|k| {
                            &k.verification_method == kid
                                && k.not_before <= at
                                && at < k.expires_at
                                && k.revoked_at.is_none_or(|t| t > at)
                        })
                    })
                    .ok_or_else(|| invalid("missing or inactive recovery key"))?;
                Ok(vec![PublicKeyMaterial::Ed25519Multibase {
                    value: key.public_key_multibase.clone(),
                }])
            }
            EndpointAuthorityMethod::TrustedRecoveryService => {
                let audience = proof
                    .recovery_service_audience
                    .as_deref()
                    .ok_or_else(|| invalid("missing recovery service audience"))?;
                let mut matches = previous
                    .into_iter()
                    .flat_map(|p| &p.methods)
                    .filter_map(|method| {
                        let RecoveryMethod::TrustedRecoveryService { services } = method else {
                            return None;
                        };
                        Some(services)
                    })
                    .flatten()
                    .filter(|entry| {
                        &entry.authorization_verification_method == kid
                            && entry.audience == audience
                    });
                let entry = matches
                    .next()
                    .ok_or_else(|| invalid("untrusted recovery service selector"))?;
                if matches.next().is_some() {
                    return Err(invalid("ambiguous recovery service selector"));
                }
                let resolution = self
                    .entry
                    .bundle
                    .service_resolutions
                    .iter()
                    .find(|r| r.service_id == entry.service_id)
                    .ok_or_else(|| invalid("recovery service history missing"))?;
                let document = crate::authenticated_service_document_at(
                    &resolution.clone().into(),
                    &entry.service_id,
                    at,
                )
                .map_err(|e| WireError::Protocol(e.to_string()))?;
                crate::validate_verification_method_relationship(
                    &document,
                    kid,
                    &document.id,
                    crate::DidVerificationRelationship::AssertionMethod,
                )
                .map_err(|e| WireError::Protocol(e.to_string()))?;
                let key = crate::public_key_material_from_document(&document, kid)
                    .map_err(|e| WireError::Protocol(e.to_string()))?;
                Ok(vec![key])
            }
            EndpointAuthorityMethod::DeviceQuorum => {
                let anchor = &self
                    .entry
                    .bundle
                    .generation_entries
                    .iter()
                    .find(|g| Some(g.certificate.device_generation) == prior_generation)
                    .ok_or_else(|| invalid("missing prior generation"))?
                    .certificate;
                let mut unique = std::collections::BTreeSet::new();
                proof
                    .device_witnesses
                    .iter()
                    .zip(&proof.signer_kids)
                    .map(|(path, method)| {
                        let key = path.last().map_or(&anchor.anchor_signing_key, |c| {
                            c.endpoint_subject.signing_key()
                        });
                        let bytes = arkret_canonical::base64url_decode(key.as_str())
                            .map_err(|_| invalid("invalid voter key"))?;
                        let raw: [u8; 32] = bytes
                            .try_into()
                            .map_err(|_| invalid("invalid voter key length"))?;
                        let value = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&raw);
                        if method.as_str() != format!("did:key:{value}#{value}")
                            || !unique.insert(raw)
                        {
                            return Err(invalid("invalid or duplicate voter"));
                        }
                        Ok(PublicKeyMaterial::Ed25519Multibase { value })
                    })
                    .collect()
            }
        }
    }
}
