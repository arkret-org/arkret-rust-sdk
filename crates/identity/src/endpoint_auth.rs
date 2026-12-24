//! WebVH trust roots for endpoint certificate verification.
use arkret_canonical::Timestamp;
use arkret_models_crypto::RecoveryPolicy;
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::endpoint_auth::{AuthorityStatement, EndpointAuthorityVerifier};
use arkret_wire::{
    AccountGenerationCert, AccountId, DeviceId, EndpointAuthBundleEntry, EndpointAuthPins,
    EndpointAuthorityMethod, EndpointAuthorityProof, EndpointRecoveryPolicyCore, RecoveryMethod,
    ResolutionMethodHistoryEvidence, Result, WireError,
};

use crate::{VerifiedDidWebvhLog, endpoint_update_key_at, verify_endpoint_control_history};

fn founding_policy_starts_at_issue(issued: Timestamp, start: Timestamp, cut: Timestamp) -> bool {
    use arkret_wire::ProtocolTimeToleranceScenario as Clock;
    issued == start
        && Clock::GenerationCert.accepts_at(issued, cut)
        && Clock::PolicyRepublication.accepts_at(start, cut)
}

fn verified_policy_starts_at_issue(
    original: &RecoveryPolicy,
    account: &AccountId,
    policy: &EndpointRecoveryPolicyCore,
    cut: Timestamp,
) -> bool {
    &original.account_id == account
        && original.policy_revision == policy.policy_revision
        && original.issued_at == policy.not_before
        && original.not_before.unwrap_or(original.issued_at) == original.issued_at
        && original.methods == policy.methods
        && original.cooldown_ms.unwrap_or(0) == policy.cooldown_ms
        && original.expires_at == policy.expires_at
        && policy
            .expires_at
            .is_none_or(|end| cut < end && policy.not_before < end)
        && arkret_wire::ProtocolTimeToleranceScenario::PolicyRepublication
            .accepts_at(policy.not_before, cut)
        && arkret_canonical::canonical_sha256(original).ok().as_deref()
            == Some(policy.policy_digest.as_str())
}

fn invalid(message: &str) -> WireError {
    WireError::Protocol(message.to_owned())
}

pub struct WebvhEndpointVerifier<'a> {
    entry: &'a EndpointAuthBundleEntry,
    log: VerifiedDidWebvhLog,
    at: Timestamp,
    pins: &'a EndpointAuthPins,
    verified_policies: &'a [RecoveryPolicy],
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
            verified_policies: &[],
        })
    }

    /// Verify the original signature after authenticating this generation chain.
    /// Policy signers are independent of witnesses approving the policy update.
    pub fn verify_recovery_policy_signer(
        &self,
        view: &arkret_models_crypto::RecoveryPolicyStatusView,
        principal: &arkret_wire::Did,
    ) -> Result<()> {
        view.validate_shape()?;
        let fail = || invalid("unbound recovery policy signer");
        let summary = view.active_policy.as_ref().ok_or_else(fail)?;
        let policy = summary.policy.as_ref().ok_or_else(fail)?;
        let path = view
            .policy_signer_capability_path
            .as_deref()
            .ok_or_else(fail)?;
        let bundle = &self.entry.bundle;
        if view.current_endpoint_auth_bundle.as_ref() != Some(bundle)
            || self.log.head_state["id"].as_str() != Some(principal.as_str())
            || policy.signature_proof.signature_algorithm
                != arkret_models_crypto::RecoverySignatureAlgorithm::Ed25519
        {
            return Err(fail());
        }
        let method = &policy.signature_proof.verification_method;
        let fragment = method
            .as_str()
            .strip_prefix(principal.as_str())
            .and_then(|s| s.strip_prefix('#'))
            .ok_or_else(fail)?;
        let generation = policy.publishing_generation(bundle)?;
        let anchor = &generation.certificate;
        let key = if !path.is_empty() || fragment == anchor.anchor_device_id.as_str() {
            arkret_signatures::endpoint_auth::verify_endpoint_capability_path(
                anchor,
                path,
                policy.issued_at,
                self,
            )?
        } else {
            // A DID document can contain non-control methods. Require the
            // selected method to also be an active WebVH update key at issue.
            let entries = self.log.entries.iter().take_while(|e| {
                arkret_wire::ProtocolTimeToleranceScenario::DidRotation
                    .accepts_at(e.version_created_at, policy.issued_at)
            });
            let entry = entries.last().ok_or_else(fail)?;
            let document: crate::W3cDidDocument =
                serde_json::from_value(entry.state.clone()).map_err(|_| fail())?;
            if &document.id != principal {
                return Err(fail());
            }
            let key =
                crate::public_key_material_from_document(&document, method).map_err(|_| fail())?;
            let raw = key.ed25519_bytes().map_err(|_| fail())?;
            let value = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&raw);
            let kid =
                arkret_wire::DidUrl::new(format!("did:key:{value}#{value}")).map_err(|_| fail())?;
            endpoint_update_key_at(&self.log, &kid, policy.issued_at).map_err(|_| fail())?;
            key
        };
        let bytes = arkret_models_crypto::recovery_policy_signature_transcript_bytes(policy)?;
        if !arkret_signatures::verify_detached_ed25519_signature(
            &key,
            &bytes,
            policy.signature_proof.signature.as_str(),
        ) {
            return Err(invalid("invalid recovery policy original signature"));
        }
        Ok(())
    }

    /// Supply original policies authenticated by this account's PCR admission.
    /// A public bundle alone contains no update issuance timestamp. Match the
    /// entire signed original to the certificate before allowing an early cut.
    pub fn with_verified_recovery_policies(mut self, originals: &'a [RecoveryPolicy]) -> Self {
        self.verified_policies = originals;
        self
    }

    fn immediate_update(&self, policy: &EndpointRecoveryPolicyCore) -> bool {
        self.verified_policies.iter().any(|original| {
            verified_policy_starts_at_issue(
                original,
                &self.entry.bundle.account_id,
                policy,
                self.at,
            )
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
            verified_policies: &[],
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
        if account != &self.entry.bundle.account_id {
            return Err(invalid("unexpected policy account"));
        }
        if policy.not_before > self.at {
            // Only the founding certificate carries its own issuance proof.
            let immediate = self
                .entry
                .bundle
                .generation_entries
                .first()
                .is_some_and(|entry| {
                    let cert = &entry.certificate;
                    cert.device_generation == 1
                        && cert.previous_generation_cert_digest.is_none()
                        && &cert.account_id == account
                        && &cert.initial_recovery_policy == policy
                        && founding_policy_starts_at_issue(
                            cert.issued_at,
                            policy.not_before,
                            self.at,
                        )
                });
            if !immediate && !self.immediate_update(policy) {
                return Err(invalid("invalid policy cut"));
            }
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
            || self.pins.is_revoked_at(device, at)
            || !self.entry.bundle.generation_entries.iter().any(|entry| {
                entry.certificate.device_generation == generation
                    && (at <= self.at
                        || entry.policy_updates.iter().any(|update| {
                            update.policy.not_before == at && self.immediate_update(&update.policy)
                        }))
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
                    || (cert.policy.not_before > self.at && !self.immediate_update(&cert.policy))
                {
                    return Err(invalid("policy authorization outside its generation cut"));
                }
                (cert.policy.not_before, Some(cert.device_generation))
            }
        };
        if previous.is_some_and(|p| {
            let cooldown = i128::from(p.cooldown_ms);
            at.duration_since(p.not_before).as_millis() < cooldown
                || (cooldown > 0
                    && at > self.at
                    && self.at.duration_since(p.not_before).as_millis() < cooldown)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_foundation_distinguishes_clock_skew_from_scheduling() {
        let cut = Timestamp::UNIX_EPOCH;
        let edge = Timestamp::from_millisecond(30_000).unwrap();
        let beyond = Timestamp::from_millisecond(30_001).unwrap();
        assert!(founding_policy_starts_at_issue(edge, edge, cut));
        assert!(!founding_policy_starts_at_issue(beyond, beyond, cut));
        assert!(!founding_policy_starts_at_issue(cut, edge, cut));
    }

    #[test]
    fn immediate_update_requires_the_exact_original_and_its_signed_start() {
        let mut original: RecoveryPolicy = serde_json::from_value(serde_json::json!({
            "schema": "ak.schema.recovery_policy.v1",
            "policy_id": "ak:policy:0198ff00-0000-7000-8000-000000000002",
            "account_id": {
                "principal_id":"ak:did_core:webvh:z6mkfixture:alice.example",
                "station_id":"ak:did_core:web:station.example"
            },
            "policy_revision": 2,
            "supersedes_id": "ak:policy:0198ff00-0000-7000-8000-000000000001",
            "trust_domain": "ak:trust_domain:example.net",
            "methods": [],
            "issued_at": "2026-08-01T00:01:00.000Z",
            "not_before": "2026-08-01T00:01:00.000Z",
            "signature_proof": {
                "verification_method":"did:webvh:z6mkfixture:alice.example#founding-device",
                "signature_algorithm":"Ed25519",
                "signature":"Zml4dHVyZS1zaWduYXR1cmU"
            }
        }))
        .unwrap();
        let digest = |value: &RecoveryPolicy| {
            arkret_wire::Hash::new(arkret_canonical::canonical_sha256(value).unwrap()).unwrap()
        };
        let mut policy = EndpointRecoveryPolicyCore {
            policy_revision: original.policy_revision,
            policy_digest: digest(&original),
            custody_mode: arkret_wire::EndpointCustodyMode::SelfCustodial,
            methods: vec![],
            cooldown_ms: 0,
            not_before: original.issued_at,
            expires_at: None,
        };
        let cut = original.issued_at - jiff::SignedDuration::from_secs(30);
        let tick = jiff::SignedDuration::from_millis(1);
        let account = original.account_id.clone();
        assert!(verified_policy_starts_at_issue(
            &original, &account, &policy, cut
        ));
        assert!(!verified_policy_starts_at_issue(
            &original,
            &account,
            &policy,
            cut - tick
        ));
        original.not_before = None;
        assert!(!verified_policy_starts_at_issue(
            &original, &account, &policy, cut
        ));
        policy.policy_digest = digest(&original);
        assert!(verified_policy_starts_at_issue(
            &original, &account, &policy, cut
        ));
        original.not_before = Some(policy.not_before);
        original.issued_at -= tick;
        policy.policy_digest = digest(&original);
        assert!(!verified_policy_starts_at_issue(
            &original, &account, &policy, cut
        ));
    }
}
