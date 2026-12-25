//! Deterministic human endpoint signature fixtures. Keys are test inputs.
use arkret_canonical::Timestamp;
use arkret_signatures::endpoint_auth::{
    generation_certificate_input, sign_endpoint_input, sign_generation_anchor_pop,
};
use arkret_wire::{
    AccountGenerationCert, AccountId, Base64UrlString, DeviceId, DidUrl, EndpointAuthorityMethod,
    EndpointAuthorityProof, EndpointCustodyMode, EndpointRecoveryPolicyCore, Hash, RecoveryMethod,
    Result, WireError,
};

pub fn generation_cert(
    account: AccountId,
    device: DeviceId,
    root_method: DidUrl,
    root_seed: [u8; 32],
    anchor_seed: [u8; 32],
    now: Timestamp,
) -> Result<AccountGenerationCert> {
    let public = crate::hpke::x25519_public_key(&anchor_seed)
        .map_err(|e| WireError::Protocol(e.to_string()))?;
    generation_cert_with_hpke(
        account,
        device,
        root_method,
        root_seed,
        anchor_seed,
        now,
        public,
    )
}

pub fn generation_cert_with_hpke(
    account: AccountId,
    device: DeviceId,
    root_method: DidUrl,
    root_seed: [u8; 32],
    anchor_seed: [u8; 32],
    now: Timestamp,
    hpke: [u8; 32],
) -> Result<AccountGenerationCert> {
    let bytes = |raw: &[u8]| {
        Base64UrlString::new(arkret_canonical::base64url_encode(raw))
            .map_err(|e| WireError::Protocol(e.to_owned()))
    };
    let anchor = ed25519_dalek::SigningKey::from_bytes(&anchor_seed).verifying_key();
    let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(anchor.as_bytes());
    let mut policy = arkret_models_crypto::RecoveryPolicy {
        schema: arkret_wire::SchemaId::RECOVERY_POLICY_V1.to_owned(),
        account_id: account.clone(),
        policy_id: arkret_wire::PolicyId::new("ak:policy:01964137-0000-7000-8000-000000000077")?,
        policy_revision: 1,
        supersedes_id: None,
        trust_domain: arkret_wire::TrustDomainId::new("ak:trust_domain:fixture.example")?,
        cooldown_ms: None,
        issued_at: now,
        not_before: None,
        expires_at: None,
        methods: vec![RecoveryMethod::DidRoot],
        signature_proof: arkret_models_crypto::RecoveryPolicySignatureProof {
            verification_method: DidUrl::new(format!("did:key:{multibase}#{multibase}"))
                .map_err(|e| WireError::Protocol(e.to_owned()))?,
            signature_algorithm: arkret_models_crypto::RecoverySignatureAlgorithm::Ed25519,
            signature: bytes(&[0; 64])?,
        },
        extra: Default::default(),
    };
    policy.signature_proof.signature = sign_endpoint_input(
        &arkret_models_crypto::recovery_policy_signature_transcript_bytes(&policy)?,
        &anchor_seed,
    )?;
    let mut cert = AccountGenerationCert {
        account_id: account,
        device_generation: 1,
        anchor_device_id: device,
        anchor_signing_key: bytes(anchor.as_bytes())?,
        anchor_hpke_key: bytes(&hpke)?,
        anchor_algorithms: vec!["Ed25519".into(), "HPKE-X25519-HKDF-SHA256-AES128GCM".into()],
        initial_recovery_policy: EndpointRecoveryPolicyCore {
            policy_revision: 1,
            policy_digest: Hash::new(arkret_canonical::canonical_sha256(&policy)?)?,
            custody_mode: EndpointCustodyMode::SelfCustodial,
            methods: vec![RecoveryMethod::DidRoot],
            cooldown_ms: 0,
            not_before: now,
            expires_at: None,
        },
        previous_generation_cert_digest: None,
        previous_policy_digest: None,
        issued_at: now,
        anchor_device_pop_signature: bytes(&[0; 64])?,
        authority_proof: EndpointAuthorityProof {
            recovery_service_audience: None,
            method: EndpointAuthorityMethod::DidRoot,
            signer_kids: vec![root_method],
            device_witnesses: vec![],
            signatures: vec![],
        },
    };
    sign_generation_anchor_pop(&mut cert, &anchor_seed)?;
    cert.authority_proof.signatures = vec![sign_endpoint_input(
        &generation_certificate_input(&cert)?,
        &root_seed,
    )?];
    Ok(cert)
}

/// Emit signed material for encoding MLS leaves in isolated tests that use
/// preassigned identifiers. The supplied actor is not derived from this test
/// root. Verifying account authority must fail unless the full original account
/// is used. For positive user authorization tests use HumanPcrOriginalsFixture.
pub fn codec_only_anchor(
    account: AccountId,
    device: DeviceId,
    seed: [u8; 32],
) -> Result<arkret_wire::EndpointAuthBundleEntry> {
    let station = account.station_id.clone();
    codec_anchor(Some(account), station, device, seed)
}

/// Authenticate the narrow, preassigned-ID codec fixture under its exact
/// test root. It has no delegated paths, succession, or account authority.
/// Never use this in a live enrollment or roster verifier.
pub fn is_signed_codec_anchor(entry: &arkret_wire::EndpointAuthBundleEntry) -> Result<bool> {
    let bundle = &entry.bundle;
    let [generation] = bundle.generation_entries.as_slice() else {
        return Ok(false);
    };
    if !bundle.service_resolutions.is_empty()
        || !bundle.capability_certificates.is_empty()
        || !generation.policy_updates.is_empty()
    {
        return Ok(false);
    }
    let anchor = &generation.certificate;
    let fixture = codec_only_anchor(
        bundle.account_id.clone(),
        anchor.anchor_device_id.clone(),
        [41; 32],
    )?;
    let expected = &fixture.bundle.generation_entries[0].certificate;
    if bundle.did_webvh_control_proof != fixture.bundle.did_webvh_control_proof
        || anchor.authority_proof.signer_kids != expected.authority_proof.signer_kids
        || anchor.issued_at != expected.issued_at
    {
        return Ok(false);
    }
    entry.validate_content_address()?;
    let root_signature = sign_endpoint_input(&generation_certificate_input(anchor)?, &[13; 32])?;
    if anchor.authority_proof.signatures.as_slice() != [root_signature] {
        return Err(WireError::Protocol(
            "invalid codec anchor authority signature".into(),
        ));
    }
    arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
        &arkret_signatures::endpoint_auth::generation_anchor_pop_input(anchor)?,
        anchor.anchor_device_pop_signature.as_str(),
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: arkret_canonical::base64url_decode(anchor.anchor_signing_key.as_str())?,
        },
    )
    .map_err(|error| WireError::Protocol(error.to_string()))?;
    Ok(true)
}

/// Build the actual owner of a test Agent leaf from a single WebVH inception.
pub fn codec_agent_owner(
    station: arkret_wire::DidCoreId,
    device: DeviceId,
    seed: [u8; 32],
) -> Result<arkret_wire::EndpointAuthBundleEntry> {
    codec_anchor(None, station, device, seed)
}

fn codec_anchor(
    account: Option<AccountId>,
    station: arkret_wire::DidCoreId,
    device: DeviceId,
    seed: [u8; 32],
) -> Result<arkret_wire::EndpointAuthBundleEntry> {
    use arkret_wire::{
        DidBindingEvidenceKind, DidBindingEvidenceReceipt, DidBindingMethodProof,
        DidBindingMethodProofKind, ResolutionMethodEvidenceBoundary,
        ResolutionMethodHistoryEvidence,
    };
    fn protocol(error: impl std::fmt::Display) -> WireError {
        WireError::Protocol(error.to_string())
    }
    let root_seed = [13; 32];
    let time = "2026-09-01T00:00:00Z".parse().map_err(protocol)?;
    let next = ed25519_dalek::SigningKey::from_bytes(&[14; 32]);
    let next_key =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(next.verifying_key().as_bytes());
    let endpoint = "https://codec.example.test/".parse().map_err(protocol)?;
    let log = arkret_signatures::webvh::prepare_principal_inception(
        &arkret_signatures::webvh::PrincipalInceptionInput {
            provider_endpoint: &endpoint,
            principal_endpoint: &endpoint,
            local_id: "codec-fixture",
            also_known_as: &[],
            version_created_at: time,
            root_seed: &root_seed,
            next_root_public_key_multibase: &next_key,
            witness_policy: None,
        },
    )
    .map_err(protocol)?;
    let doc: arkret_wire::W3cDidDocument =
        serde_json::from_value(log.log_entry["state"].clone()).map_err(protocol)?;
    let account = match account {
        Some(account) => account,
        None => AccountId::new(arkret_wire::project_did_to_core_id(&doc.id)?, station),
    };
    let head = arkret_canonical::canonical_sha256(&log.log_entry)?;
    let witness_records = Vec::<serde_json::Value>::new();
    let did_webvh_control_proof = ResolutionMethodHistoryEvidence::WebvhLog {
        boundary: ResolutionMethodEvidenceBoundary {
            from_method_history_head: head.clone(),
            to_method_history_head: head.clone(),
            from_version_id: log.version_id.clone(),
            to_version_id: log.version_id,
        },
        evidence: DidBindingEvidenceReceipt {
            kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
            method: "webvh".to_owned(),
            document_digest: arkret_wire::did_document::normalized_did_document_digest(&doc)?,
            method_proofs: vec![DidBindingMethodProof {
                kind: DidBindingMethodProofKind::WebvhLog,
                history_head: head,
                witnesses: Vec::new(),
                witness_proofs_digest: Hash::new(arkret_canonical::canonical_sha256(
                    &witness_records,
                )?)?,
            }],
        },
        log_entries: vec![log.log_entry],
        witness_records,
    };
    let certificate = generation_cert(
        account.clone(),
        device,
        DidUrl::new(log.root_verification_method).map_err(protocol)?,
        root_seed,
        seed,
        time,
    )?;
    let bundle = arkret_wire::EndpointAuthBundle {
        service_resolutions: vec![],
        account_id: account,
        did_webvh_control_proof,
        generation_entries: vec![arkret_wire::EndpointGenerationEntry {
            certificate,
            policy_updates: vec![],
        }],
        capability_certificates: Vec::new(),
    };
    Ok(arkret_wire::EndpointAuthBundleEntry {
        endpoint_bundle_ref: bundle.content_ref()?,
        bundle,
    })
}

/// Sign a complete registration policy and bind the frozen policy to the root certificate.
pub fn bind_founding_policy(
    cert: &mut AccountGenerationCert,
    did: &arkret_wire::Did,
    trust_domain: arkret_wire::TrustDomainId,
    anchor_seed: [u8; 32],
    root_seed: [u8; 32],
) -> Result<arkret_models_crypto::RecoveryPolicy> {
    let mut policy = arkret_models_crypto::RecoveryPolicy {
        schema: arkret_wire::SchemaId::RECOVERY_POLICY_V1.to_owned(),
        account_id: cert.account_id.clone(),
        policy_id: arkret_wire::PolicyId::new("ak:policy:01964137-0000-7000-8000-000000000077")?,
        policy_revision: 1,
        supersedes_id: None,
        trust_domain,
        cooldown_ms: None,
        issued_at: cert.issued_at,
        not_before: None,
        expires_at: None,
        methods: vec![RecoveryMethod::DidRoot],
        signature_proof: arkret_models_crypto::RecoveryPolicySignatureProof {
            verification_method: DidUrl::new(format!("{did}#{}", cert.anchor_device_id))
                .map_err(|e| WireError::Protocol(e.to_owned()))?,
            signature_algorithm: arkret_models_crypto::RecoverySignatureAlgorithm::Ed25519,
            signature: cert.anchor_device_pop_signature.clone(),
        },
        extra: Default::default(),
    };
    policy.signature_proof.signature = sign_endpoint_input(
        &arkret_models_crypto::recovery_policy_signature_transcript_bytes(&policy)?,
        &anchor_seed,
    )?;

    cert.initial_recovery_policy = policy.endpoint_projection()?;
    sign_generation_anchor_pop(cert, &anchor_seed)?;
    cert.authority_proof.signatures = vec![sign_endpoint_input(
        &generation_certificate_input(cert)?,
        &root_seed,
    )?];
    Ok(policy)
}
