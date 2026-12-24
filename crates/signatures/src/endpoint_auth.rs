//! Authentication of signed endpoint paths at an independently verified cut.
//! A static proof is insufficient for live admission or for issuing secrets.
pub mod candidate;
pub mod reconfirmation;
use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountGenerationCert, AccountId, Base64UrlString, DeviceId, DomainSeparationId,
    EndpointAuthBundleEntry, EndpointAuthorityMethod, EndpointAuthorityProof,
    EndpointCapabilityCert, EndpointRecoveryPolicyCore, EndpointSubject, RecoveryMethod,
    RecoveryPolicyCert, ResolutionMethodHistoryEvidence, Result, WireError,
};
use serde::Serialize;

use crate::PublicKeyMaterial;
use crate::proof::verify_ed25519_raw_transcript_signature;

fn invalid(reason: impl Into<String>) -> WireError {
    WireError::ProtocolCode {
        code: arkret_wire::ErrorCode::SignatureInvalid,
        message: reason.into(),
    }
}

fn require_signature(
    input: &[u8],
    signature: &Base64UrlString,
    key: &PublicKeyMaterial,
) -> Result<()> {
    verify_ed25519_raw_transcript_signature(input, signature.as_str(), key)
        .map_err(|error| invalid(error.to_string()))
}
fn key_material(value: &Base64UrlString) -> Result<PublicKeyMaterial> {
    Ok(PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(value.as_str())?,
    })
}

fn transcript<T: Serialize>(
    domain: &str,
    object: &T,
    drop_members: &[&str],
    strip_signatures: bool,
) -> Result<Vec<u8>> {
    let mut projection = arkret_canonical::unsigned_value(object, drop_members)?;
    if strip_signatures {
        projection
            .get_mut("authority_proof")
            .and_then(|v| v.as_object_mut())
            .and_then(|proof| proof.remove("signatures"))
            .ok_or_else(|| invalid("missing signed authorization roster"))?;
    }
    let mut input = domain.as_bytes().to_vec();
    input.push(b'\n');
    input.extend(arkret_canonical::canonical_json_bytes(&projection)?);
    Ok(input)
}

pub fn generation_anchor_pop_input(cert: &AccountGenerationCert) -> Result<Vec<u8>> {
    transcript(
        DomainSeparationId::ENDPOINT_AUTH_GENERATION_ANCHOR_POP_V1,
        cert,
        &["anchor_device_pop_signature", "authority_proof"],
        false,
    )
}

pub fn generation_certificate_input(cert: &AccountGenerationCert) -> Result<Vec<u8>> {
    transcript(
        DomainSeparationId::ENDPOINT_AUTH_ACCOUNT_GENERATION_CERT_V1,
        cert,
        &[],
        true,
    )
}

pub fn recovery_policy_certificate_input(cert: &RecoveryPolicyCert) -> Result<Vec<u8>> {
    transcript(
        DomainSeparationId::ENDPOINT_AUTH_RECOVERY_POLICY_CERT_V1,
        cert,
        &[],
        true,
    )
}

pub fn republication_device_approval_input(cert: &RecoveryPolicyCert) -> Result<Vec<u8>> {
    let mut projection = arkret_canonical::unsigned_value(cert, &[])?;
    for (carrier, member) in [
        ("authority_proof", "signatures"),
        ("republication_device_approval", "signature"),
    ] {
        projection
            .get_mut(carrier)
            .and_then(serde_json::Value::as_object_mut)
            .and_then(|object| object.remove(member))
            .ok_or_else(|| invalid("missing republication transcript member"))?;
    }
    let mut input =
        DomainSeparationId::ENDPOINT_AUTH_RECOVERY_POLICY_REPUBLICATION_DEVICE_APPROVAL_V1
            .as_bytes()
            .to_vec();
    input.push(b'\n');
    input.extend(arkret_canonical::canonical_json_bytes(&projection)?);
    Ok(input)
}

pub fn capability_candidate_pop_input(cert: &EndpointCapabilityCert) -> Result<Vec<u8>> {
    transcript(
        DomainSeparationId::ENDPOINT_AUTH_CAPABILITY_CANDIDATE_POP_V1,
        cert,
        &[
            "candidate_pop_signature",
            "issuer_signature",
            "delegation_depth",
            "issuer_device_id",
            "not_before",
            "expires_at",
        ],
        false,
    )
}

pub fn endpoint_capability_certificate_input(cert: &EndpointCapabilityCert) -> Result<Vec<u8>> {
    transcript(
        DomainSeparationId::ENDPOINT_AUTH_ENDPOINT_CAPABILITY_CERT_V1,
        cert,
        &["issuer_signature"],
        false,
    )
}

/// Trust inputs must come from the verifier's original authority cut. Implementations
/// authenticate control history from the expected SCID and resolve the complete
/// ordered quorum against prior policy, including independent approvals and revocations.
/// Missing evidence must return an error. Historical reads use their original cut.
pub trait EndpointAuthorityVerifier {
    /// Return only an authenticated approval that binds this exact signed certificate.
    fn approval_issued_at(&self, _cert: &EndpointCapabilityCert) -> Option<Timestamp> {
        None
    }

    fn verify_control_history(
        &self,
        account: &AccountId,
        history: &ResolutionMethodHistoryEvidence,
    ) -> Result<()>;
    fn authorized_keys(
        &self,
        account: &AccountId,
        statement: AuthorityStatement<'_>,
        previous: Option<&EndpointRecoveryPolicyCore>,
        proof: &EndpointAuthorityProof,
    ) -> Result<Vec<PublicKeyMaterial>>;
    fn verify_generation_fence(&self, generation: &AccountGenerationCert) -> Result<()>;
    fn verify_policy_fence(
        &self,
        account: &AccountId,
        policy: &EndpointRecoveryPolicyCore,
    ) -> Result<()>;
    fn verify_device_at(
        &self,
        account: &AccountId,
        generation: u64,
        device: &DeviceId,
        at: Timestamp,
    ) -> Result<()>;
}

pub enum AuthorityStatement<'a> {
    Generation(&'a AccountGenerationCert),
    Policy(&'a RecoveryPolicyCert),
}

fn verify_authority(
    verifier: &impl EndpointAuthorityVerifier,
    account: &AccountId,
    statement: AuthorityStatement<'_>,
    previous: Option<&EndpointRecoveryPolicyCore>,
    proof: &EndpointAuthorityProof,
    input: &[u8],
) -> Result<()> {
    proof.validate_shape()?;
    let keys = verifier.authorized_keys(account, statement, previous, proof)?;
    if keys.len() != proof.signatures.len() {
        return Err(invalid("authority signature count mismatch"));
    }
    for (signature, key) in proof.signatures.iter().zip(&keys) {
        require_signature(input, signature, key)?;
    }
    Ok(())
}

/// Verify a capability path under an already authenticated generation at a
/// historical cut. Callers must bind the terminal subject to the signed method.
pub fn verify_endpoint_capability_path(
    anchor: &AccountGenerationCert,
    path: &[EndpointCapabilityCert],
    at: Timestamp,
    verifier: &impl EndpointAuthorityVerifier,
) -> Result<PublicKeyMaterial> {
    anchor.validate_path(path)?;
    if !arkret_wire::ProtocolTimeToleranceScenario::GenerationCert.accepts_at(anchor.issued_at, at)
    {
        return Err(invalid("authority generation is in the future"));
    }
    verifier.verify_device_at(
        &anchor.account_id,
        anchor.device_generation,
        &anchor.anchor_device_id,
        at,
    )?;
    let mut key = key_material(&anchor.anchor_signing_key)?;
    for cert in path {
        if !cert.effective_at(at, verifier.approval_issued_at(cert)) {
            return Err(invalid("endpoint certificate outside its validity window"));
        }
        let candidate = key_material(cert.endpoint_subject.signing_key())?;
        require_signature(
            &capability_candidate_pop_input(cert)?,
            &cert.candidate_pop_signature,
            &candidate,
        )?;
        require_signature(
            &endpoint_capability_certificate_input(cert)?,
            &cert.issuer_signature,
            &key,
        )?;
        if let EndpointSubject::HumanDevice { device_id, .. } = &cert.endpoint_subject {
            verifier.verify_device_at(
                &anchor.account_id,
                anchor.device_generation,
                device_id,
                at,
            )?;
        }
        key = candidate;
    }
    Ok(key)
}

fn verify_previous_authority(
    verifier: &impl EndpointAuthorityVerifier,
    anchor: &AccountGenerationCert,
    policy: &EndpointRecoveryPolicyCore,
    proof: &EndpointAuthorityProof,
    at: Timestamp,
) -> Result<()> {
    if !arkret_wire::ProtocolTimeToleranceScenario::ScheduledAuthorization
        .accepts_at(policy.not_before, at)
        || policy.expires_at.is_some_and(|expiry| expiry <= at)
    {
        return Err(invalid("prior policy inactive at authorization cut"));
    }
    let selected = policy.methods.iter().find(|method| {
        matches!(
            (method, proof.method),
            (RecoveryMethod::DidRoot, EndpointAuthorityMethod::DidRoot)
                | (
                    RecoveryMethod::RecoveryUnlock { .. },
                    EndpointAuthorityMethod::RecoveryUnlock
                )
                | (
                    RecoveryMethod::DeviceQuorum { .. },
                    EndpointAuthorityMethod::DeviceQuorum
                )
                | (
                    RecoveryMethod::TrustedRecoveryService { .. },
                    EndpointAuthorityMethod::TrustedRecoveryService
                )
        )
    });
    if selected.is_none() {
        return Err(invalid(
            "authority method not enabled by previous recovery policy",
        ));
    }
    if let Some(RecoveryMethod::DeviceQuorum {
        member_ids,
        min_device_count,
    }) = selected
    {
        let mut voters = std::collections::BTreeSet::new();
        for path in &proof.device_witnesses {
            let id = match path.last().map(|cert| &cert.endpoint_subject) {
                None => &anchor.anchor_device_id,
                Some(EndpointSubject::HumanDevice { device_id, .. }) => device_id,
                _ => return Err(invalid("recovery voter must be human")),
            };
            if !member_ids.contains(id) || !voters.insert(id) {
                return Err(invalid("duplicate or ineligible device witness"));
            }
            verify_endpoint_capability_path(anchor, path, at, verifier)?;
        }
        if voters.len() < *min_device_count as usize {
            return Err(invalid("insufficient distinct device witnesses"));
        }
    }
    Ok(())
}

/// Authenticate only the empty-delegation recovery prefix. It proves no live
/// signing authority for a potentially revoked generation anchor.
pub fn verify_recovery_generation_history(
    entry: &EndpointAuthBundleEntry,
    account: &AccountId,
    verifier: &impl EndpointAuthorityVerifier,
) -> Result<()> {
    if !entry.bundle.capability_certificates.is_empty() {
        return Err(invalid("recovery history includes endpoint delegations"));
    }
    verify_generation_chain(entry, account, verifier).map(|_| ())
}

fn verify_generation_chain<'a>(
    entry: &'a EndpointAuthBundleEntry,
    account: &AccountId,
    verifier: &impl EndpointAuthorityVerifier,
) -> Result<&'a AccountGenerationCert> {
    entry.validate_content_address()?;
    let bundle = &entry.bundle;
    if &bundle.account_id != account {
        return Err(invalid("wrong endpoint account"));
    }
    verifier.verify_control_history(account, &bundle.did_webvh_control_proof)?;
    let mut previous = None;
    let mut previous_anchor = None;
    // Policy history crosses generations. Quorum paths and the independent
    // approval still use the current generation's certificate at republication.
    let mut last_nonempty = None;
    for generation in &bundle.generation_entries {
        let cert = &generation.certificate;
        verifier.verify_generation_fence(cert)?;
        let anchor = key_material(&cert.anchor_signing_key)?;
        require_signature(
            &generation_anchor_pop_input(cert)?,
            &cert.anchor_device_pop_signature,
            &anchor,
        )?;
        if let (Some(old), Some(policy)) = (previous_anchor, previous) {
            verify_previous_authority(
                verifier,
                old,
                policy,
                &cert.authority_proof,
                cert.issued_at,
            )?;
        }
        verify_authority(
            verifier,
            account,
            AuthorityStatement::Generation(cert),
            previous,
            &cert.authority_proof,
            &generation_certificate_input(cert)?,
        )?;
        let mut current = &cert.initial_recovery_policy;
        verifier.verify_policy_fence(account, current)?;
        if !current.methods.is_empty() {
            last_nonempty = Some(current);
        }
        for update in &generation.policy_updates {
            let republication = current.methods.is_empty() && !update.policy.methods.is_empty();
            let source = if republication {
                let prior =
                    last_nonempty.ok_or_else(|| invalid("no prior nonempty recovery policy"))?;
                let approval = update
                    .republication_device_approval
                    .as_ref()
                    .ok_or_else(|| invalid("missing independent republication approval"))?;
                let id = match approval
                    .capability_path
                    .last()
                    .map(|leaf| &leaf.endpoint_subject)
                {
                    None => &cert.anchor_device_id,
                    Some(EndpointSubject::HumanDevice { device_id, .. }) => device_id,
                    _ => return Err(invalid("republication approver is not human")),
                };
                if id != &approval.approver_device_id {
                    return Err(invalid("wrong republication approver device"));
                }
                let key = verify_endpoint_capability_path(
                    cert,
                    &approval.capability_path,
                    update.policy.not_before,
                    verifier,
                )?;
                require_signature(
                    &republication_device_approval_input(update)?,
                    &approval.signature,
                    &key,
                )?;
                prior
            } else {
                if update.republication_device_approval.is_some() {
                    return Err(invalid("unexpected independent republication approval"));
                }
                current
            };
            verify_previous_authority(
                verifier,
                cert,
                source,
                &update.authority_proof,
                update.policy.not_before,
            )?;
            verify_authority(
                verifier,
                account,
                AuthorityStatement::Policy(update),
                Some(source),
                &update.authority_proof,
                &recovery_policy_certificate_input(update)?,
            )?;
            if !update.policy.methods.is_empty() {
                last_nonempty = Some(&update.policy);
            }
            current = &update.policy;
            verifier.verify_policy_fence(account, current)?;
        }
        previous = Some(current);
        previous_anchor = Some(cert);
    }
    let cert = previous_anchor.ok_or_else(|| invalid("empty authority path"))?;
    Ok(cert)
}

/// Verify original Ed25519 signatures and proof-of-possession for one precise
/// endpoint. The caller must also validate requested purpose, bind the returned
/// key to the actual signed message and independently prove current liveness.
pub fn verify_endpoint_auth_bundle(
    entry: &EndpointAuthBundleEntry,
    account: &AccountId,
    expected: &EndpointSubject,
    at: Timestamp,
    verifier: &impl EndpointAuthorityVerifier,
) -> Result<PublicKeyMaterial> {
    let cert = verify_generation_chain(entry, account, verifier)?;
    let bundle = &entry.bundle;
    let subject = match bundle.capability_certificates.last() {
        Some(leaf) => leaf.endpoint_subject.clone(),
        None => EndpointSubject::HumanDevice {
            device_id: cert.anchor_device_id.clone(),
            signing_key: cert.anchor_signing_key.clone(),
            hpke_key: cert.anchor_hpke_key.clone(),
            algorithms: cert.anchor_algorithms.clone(),
        },
    };
    if &subject != expected {
        return Err(invalid("endpoint subject or key mismatch"));
    }
    verify_endpoint_capability_path(cert, &bundle.capability_certificates, at, verifier)
}

/// Sign a single domain-specific projection through a caller-owned Ed25519 key.
#[cfg(feature = "signer")]
pub fn sign_endpoint_input(input: &[u8], seed: &[u8; 32]) -> Result<Base64UrlString> {
    use ed25519_dalek::{Signer as _, SigningKey};
    let signature = SigningKey::from_bytes(seed).sign(input);
    Base64UrlString::new(arkret_canonical::base64url_encode(signature.to_bytes())).map_err(invalid)
}

/// The issuer verifies the exact candidate PoP before countersigning.
#[cfg(feature = "signer")]
pub fn countersign_endpoint_capability(
    cert: &mut EndpointCapabilityCert,
    issuer_seed: &[u8; 32],
) -> Result<()> {
    if !arkret_wire::ProtocolTimeToleranceScenario::CertificateSigning
        .accepts_at(cert.not_before, Timestamp::now())
    {
        return Err(invalid("endpoint certificate starts too far in the future"));
    }
    let candidate = key_material(cert.endpoint_subject.signing_key())?;
    require_signature(
        &capability_candidate_pop_input(cert)?,
        &cert.candidate_pop_signature,
        &candidate,
    )?;
    let signature =
        sign_endpoint_input(&endpoint_capability_certificate_input(cert)?, issuer_seed)?;
    cert.issuer_signature = signature;
    cert.validate_shape()
}

/// Sign the anchor's proof of possession before the independent authorization.
#[cfg(feature = "signer")]
pub fn sign_generation_anchor_pop(cert: &mut AccountGenerationCert, seed: &[u8; 32]) -> Result<()> {
    let input = generation_anchor_pop_input(cert)?;
    let signature = sign_endpoint_input(&input, seed)?;
    require_signature(&input, &signature, &key_material(&cert.anchor_signing_key)?)?;
    cert.anchor_device_pop_signature = signature;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_user_authority_transcripts_match_registered_signatures() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/crypto-signature-fixture.json")
                .unwrap();
        for domain in [
            DomainSeparationId::ENDPOINT_AUTH_GENERATION_ANCHOR_POP_V1,
            DomainSeparationId::ENDPOINT_AUTH_ACCOUNT_GENERATION_CERT_V1,
            DomainSeparationId::ENDPOINT_AUTH_RECOVERY_POLICY_CERT_V1,
            DomainSeparationId::ENDPOINT_AUTH_RECOVERY_POLICY_REPUBLICATION_DEVICE_APPROVAL_V1,
            DomainSeparationId::ENDPOINT_AUTH_CAPABILITY_CANDIDATE_POP_V1,
            DomainSeparationId::ENDPOINT_AUTH_ENDPOINT_CAPABILITY_CERT_V1,
        ] {
            let row = &fixture["transcript_kats"][domain];
            let carrier = row["carrier"].clone();
            let mut bytes = match domain {
                DomainSeparationId::ENDPOINT_AUTH_GENERATION_ANCHOR_POP_V1 => {
                    generation_anchor_pop_input(&serde_json::from_value(carrier).unwrap())
                }
                DomainSeparationId::ENDPOINT_AUTH_ACCOUNT_GENERATION_CERT_V1 => {
                    generation_certificate_input(&serde_json::from_value(carrier).unwrap())
                }
                DomainSeparationId::ENDPOINT_AUTH_RECOVERY_POLICY_CERT_V1 => {
                    recovery_policy_certificate_input(&serde_json::from_value(carrier).unwrap())
                }
                DomainSeparationId::ENDPOINT_AUTH_RECOVERY_POLICY_REPUBLICATION_DEVICE_APPROVAL_V1 => {
                    republication_device_approval_input(&serde_json::from_value(carrier).unwrap())
                }
                DomainSeparationId::ENDPOINT_AUTH_CAPABILITY_CANDIDATE_POP_V1 => {
                    capability_candidate_pop_input(&serde_json::from_value(carrier).unwrap())
                }
                _ => {
                    endpoint_capability_certificate_input(&serde_json::from_value(carrier).unwrap())
                }
            }
            .unwrap();
            assert_eq!(
                arkret_canonical::sha256_digest(&bytes),
                format!("sha256:{}", row["input_sha256"].as_str().unwrap())
            );
            let raw = |name: &str| {
                let data = row[name].as_str().unwrap();
                (0..data.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&data[i..i + 2], 16).unwrap())
                    .collect::<Vec<_>>()
            };
            let key = PublicKeyMaterial::Ed25519Raw {
                bytes: raw("public_key_hex"),
            };
            let signature =
                Base64UrlString::new(arkret_canonical::base64url_encode(raw("signature_hex")))
                    .unwrap();
            require_signature(&bytes, &signature, &key).unwrap();
            bytes[0] ^= 1;
            assert!(require_signature(&bytes, &signature, &key).is_err());
        }
    }
}
