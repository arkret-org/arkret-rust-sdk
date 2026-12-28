//! Offline verification of the retained ordinary account-device evidence root
//! and of the `producer_device_evidence` carried by a cross-Station
//! `authority_forward`.

use arkret_canonical::{DigestSuite, Timestamp};
use arkret_models_crypto::RecoveredEndpointDeviceProjection;
use arkret_models_identity::{AccountDeviceSignerEvidence, ForwardAccountDeviceSignerEvidence};
use arkret_signatures::{EventProofBuilder, PublicKeyMaterial};
use arkret_wire::{
    AccountDeviceProducer, AccountId, DeviceId, Did, DidCoreId, EndpointAuthBundleEntry, ErrorCode,
    Event, WireError,
};

use crate::{DidVerificationRelationship, IdentityError, Result};

/// Verify the complete Service method history and exact signed liveness attestation
/// at the attestation's source time (`attested_at`). When an [`EndpointAuthBundleEntry`]
/// is available, callers should use
/// [`verify_historical_account_device_signer_evidence_with_bundle`] to also enforce
/// `min_chain_cert_expires_at` and recover the 7 endpoint projection fields.
pub fn verify_historical_account_device_signer_evidence(
    evidence: &AccountDeviceSignerEvidence,
    account_id: &AccountId,
    device_id: &DeviceId,
) -> Result<()> {
    evidence
        .validate_binding(account_id, device_id)
        .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    let attestation = &evidence.endpoint_liveness_attestation;
    let source_time = attestation.attested_at;
    let document = crate::service_resolution_evidence::authenticated_service_document_at(
        &evidence.service_resolution,
        &account_id.station_id,
        source_time,
    )?;
    let did = &document.id;
    crate::validate_verification_method_relationship(
        &document,
        &attestation.verification_method,
        did,
        DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    let key = crate::jws::resolve_ed25519_pubkey_from_document(
        &document,
        attestation.verification_method.as_str(),
    )
    .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    arkret_signatures::device_projection::verify_endpoint_liveness_attestation(
        attestation,
        &account_id.station_id,
        None,
        &key,
        source_time,
    )
    .map_err(|error| IdentityError::Protocol(error.to_string()))
}

pub fn verify_historical_account_device_signer_evidence_with_bundle(
    evidence: &AccountDeviceSignerEvidence,
    entry: &EndpointAuthBundleEntry,
    account_id: &AccountId,
    device_id: &DeviceId,
) -> Result<RecoveredEndpointDeviceProjection> {
    let recovered = evidence
        .validate_bundle_binding(entry, account_id, device_id)
        .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    verify_historical_account_device_signer_evidence(evidence, account_id, device_id)?;
    Ok(recovered)
}

/// Current-query verifier: historical closure plus fresh liveness clock checks
/// (`attested_at <= now + 30000ms` and `now < expires_at`).
pub fn verify_current_account_device_signer_evidence(
    evidence: &AccountDeviceSignerEvidence,
    account_id: &AccountId,
    device_id: &DeviceId,
    now: Timestamp,
) -> Result<()> {
    verify_historical_account_device_signer_evidence(evidence, account_id, device_id)?;
    evidence
        .endpoint_liveness_attestation
        .validate_admission_clock(None, now)
        .map_err(|error| IdentityError::Protocol(error.to_string()))
}

pub fn verify_current_account_device_signer_evidence_with_bundle(
    evidence: &AccountDeviceSignerEvidence,
    entry: &EndpointAuthBundleEntry,
    account_id: &AccountId,
    device_id: &DeviceId,
    now: Timestamp,
) -> Result<RecoveredEndpointDeviceProjection> {
    let recovered = verify_historical_account_device_signer_evidence_with_bundle(
        evidence, entry, account_id, device_id,
    )?;
    evidence
        .endpoint_liveness_attestation
        .validate_admission_clock(recovered.min_chain_cert_expires_at, now)
        .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    Ok(recovered)
}

/// Verify the original C wrapper, resolved `EndpointAuthBundleEntry`, and B signature at one exact
/// instant.
pub fn verify_owner_transfer_successor_evidence(
    evidence: &AccountDeviceSignerEvidence,
    entry: &EndpointAuthBundleEntry,
    intent: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptanceIntent,
    acceptance: &arkret_wire::DetachedObjectSignature,
    at: Timestamp,
) -> Result<()> {
    evidence
        .validate_owner_transfer_binding(intent, acceptance)
        .map_err(|error| rejected(ErrorCode::SignatureInvalid, error.to_string()))?;
    let device = intent
        .successor_device(acceptance)
        .map_err(|error| rejected(ErrorCode::SignatureInvalid, error.to_string()))?;
    let account = intent
        .successor_account()
        .map_err(|error| rejected(ErrorCode::SignatureInvalid, error.to_string()))?;
    let recovered = verify_historical_account_device_signer_evidence_with_bundle(
        evidence, entry, account, &device,
    )?;
    let attestation = &evidence.endpoint_liveness_attestation;
    let projection = &recovered.projection;
    if !arkret_wire::ProtocolTimeToleranceScenario::OwnerTransfer.accepts_window(
        attestation.attested_at,
        attestation.expires_at,
        at,
    ) || recovered
        .min_chain_cert_expires_at
        .is_some_and(|cap| attestation.expires_at > cap)
        || at < projection.authorization_window.not_before
        || projection
            .authorization_window
            .expires_at
            .is_some_and(|expiry| at >= expiry)
        || acceptance.created_at < projection.authorization_window.not_before
        || projection
            .authorization_window
            .expires_at
            .is_some_and(|expiry| acceptance.created_at >= expiry)
    {
        return Err(rejected(
            ErrorCode::EndpointRevokedOrFenced,
            "owner-transfer source does not cover the exact acceptance instant and original signature",
        ));
    }
    let value = projection
        .device_signing_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| {
            rejected(
                ErrorCode::SignatureInvalid,
                "successor Device key is not did:key",
            )
        })?;
    arkret_signatures::realm_owner_transfer::verify_realm_owner_transfer_acceptance(
        intent,
        acceptance,
        &PublicKeyMaterial::Ed25519Multibase {
            value: value.to_owned(),
        },
    )
    .map_err(|error| rejected(ErrorCode::SignatureInvalid, error.to_string()))
}

fn rejected(code: ErrorCode, message: impl Into<String>) -> IdentityError {
    IdentityError::Wire(WireError::ProtocolCode {
        code,
        message: message.into(),
    })
}

fn signature_invalid(message: impl Into<String>) -> IdentityError {
    rejected(ErrorCode::SignatureInvalid, message)
}

fn device_unauthorized(message: impl Into<String>) -> IdentityError {
    IdentityError::Wire(WireError::ProtocolReason {
        code: ErrorCode::EndpointRevokedOrFenced,
        reason: arkret_wire::ReasonCode::DeviceUnauthorized,
        message: message.into(),
    })
}

fn method_controller(method: &str) -> Option<Did> {
    let (did, fragment) = method.split_once('#')?;
    if fragment.is_empty() {
        return None;
    }
    Did::new(did.to_owned()).ok()
}

/// Admit the real Account Device producer of an Event forwarded by another Station,
/// recovering all 7 omitted endpoint projection fields from `bundles`.
pub fn verify_forwarded_account_device_producer(
    (evidence, resolutions, bundles): (
        &ForwardAccountDeviceSignerEvidence,
        &Option<arkret_models_identity::AuthenticatedServiceResolution>,
        &[EndpointAuthBundleEntry],
    ),
    event: &Event,
    source_service_id: &DidCoreId,
    destination_service_id: &DidCoreId,
    forward_body_digest: &arkret_wire::Hash,
    digest_suite: DigestSuite,
    now: Timestamp,
) -> Result<(AccountDeviceProducer, RecoveredEndpointDeviceProjection)> {
    let resolution = resolutions
        .as_ref()
        .ok_or_else(|| signature_invalid("unknown service resolution"))?;
    let producer = event.account_device_producer()?.ok_or_else(|| {
        rejected(
            ErrorCode::SchemaViolation,
            "producer_device_evidence is forbidden unless the producer is a real Account Device",
        )
    })?;
    let attestation = &evidence.endpoint_liveness_attestation;
    if attestation
        .owner_transfer_acceptance_intent_digest
        .is_some()
    {
        return Err(rejected(
            ErrorCode::SchemaViolation,
            "forward_account_device_signer_evidence forbids owner_transfer_acceptance_intent_digest",
        ));
    }
    let source = &evidence.event_authorization;
    let method = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| signature_invalid("Account Device Event lacks producer proof"))?;
    if source.event_id != event.event_id
        || source.verification_method != method.verification_method
        || &source.destination_service_id != destination_service_id
        || &source.forward_body_digest != forward_body_digest
        || source.validate_for_attestation(attestation).is_err()
    {
        return Err(signature_invalid(
            "forward evidence does not bind the exact original Account Device source and destination",
        ));
    }
    let station_id = &producer.account_id.station_id;
    if source_service_id != station_id {
        return Err(signature_invalid(
            "authenticated Source-Service-ID is not the producer Account Station",
        ));
    }
    if &resolution.service_id != station_id {
        return Err(signature_invalid(
            "producer device evidence Service resolution names another Station",
        ));
    }
    let attester = method_controller(attestation.verification_method.as_str())
        .ok_or_else(|| signature_invalid("attestation method has no DID controller"))?;
    if attester != resolution.normalized_did_document.id
        || arkret_wire::project_did_to_core_id(&attester).ok().as_ref() != Some(station_id)
    {
        return Err(signature_invalid(
            "attestation method is not controlled by the producer Account Station",
        ));
    }
    let entry = bundles
        .iter()
        .find(|row| row.endpoint_bundle_ref == attestation.endpoint_bundle_ref)
        .ok_or_else(|| {
            rejected(
                ErrorCode::StreamResyncRequired,
                "missing EndpointAuthBundleEntry for signed endpoint_bundle_ref",
            )
        })?;
    let recovered = attestation
        .recover_device_projection(entry)
        .map_err(|error| signature_invalid(error.to_string()))?;
    if recovered.account_id != producer.account_id || recovered.device_id != producer.device_id {
        return Err(signature_invalid(
            "recovered endpoint bundle projection addresses another Account or Device",
        ));
    }
    let document = crate::service_resolution_evidence::authenticated_service_document_at(
        resolution,
        station_id,
        attestation.attested_at,
    )
    .map_err(|error| signature_invalid(error.to_string()))?;
    crate::validate_verification_method_relationship(
        &document,
        &attestation.verification_method,
        &document.id,
        DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| signature_invalid(error.to_string()))?;
    let station_key = crate::jws::resolve_ed25519_pubkey_from_document(
        &document,
        attestation.verification_method.as_str(),
    )
    .map_err(|error| signature_invalid(error.to_string()))?;

    // Check signature & window first (0 < expires_at - attested_at <= 30s, expires_at <=
    // min_chain_cert_expires_at), then admission clock (`attested_at <= G_now + 30s` and `G_now <
    // expires_at`).
    arkret_signatures::device_projection::verify_endpoint_liveness_attestation(
        attestation,
        station_id,
        recovered.min_chain_cert_expires_at,
        &station_key,
        attestation.attested_at,
    )
    .map_err(|error| signature_invalid(error.to_string()))?;

    if !arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation.accepts_window(
        attestation.attested_at,
        attestation.expires_at,
        now,
    ) {
        return Err(device_unauthorized(
            "producer device liveness attestation is outside the admission clock window",
        ));
    }

    let window = &recovered.projection.authorization_window;
    let covers =
        |at: Timestamp| at >= window.not_before && window.expires_at.is_none_or(|end| at < end);
    if !covers(event.created_at) || !covers(method.created_at) || !covers(now) {
        return Err(device_unauthorized(
            "device authorization window does not cover the Event created_at and the current time",
        ));
    }

    event.verify_producer_proof_self_consistency(digest_suite)?;
    let proof = event.producer_proof.as_ref().ok_or_else(|| {
        rejected(
            ErrorCode::SchemaViolation,
            "Event must carry producer_proof",
        )
    })?;
    let multibase = recovered
        .projection
        .device_signing_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| signature_invalid("recovered device signing key is not did:key"))?;
    let envelope = EventProofBuilder::new()
        .envelope_bytes(event)
        .map_err(|error| rejected(ErrorCode::SchemaViolation, error.to_string()))?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &envelope,
        &event.actor_id,
        &PublicKeyMaterial::Ed25519Multibase {
            value: multibase.to_owned(),
        },
        digest_suite,
    )
    .map_err(|error| signature_invalid(format!("producer proof does not verify: {error}")))?;
    Ok((producer, recovered))
}

/// Source fact obtained only after the original Station liveness proof, UAA bundle, and Event Ed
/// verify.
#[derive(Clone, Debug)]
pub struct VerifiedAccountDeviceHistoricalSignerFact {
    fact: arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
}
impl VerifiedAccountDeviceHistoricalSignerFact {
    pub fn fact(
        &self,
    ) -> &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
        &self.fact
    }
    pub fn into_fact(
        self,
    ) -> arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
        self.fact
    }
}

pub fn verify_forwarded_account_device_signer_fact(
    (evidence, resolutions, bundles): (
        &ForwardAccountDeviceSignerEvidence,
        &Option<arkret_models_identity::AuthenticatedServiceResolution>,
        &[EndpointAuthBundleEntry],
    ),
    event: &Event,
    source_service_id: &DidCoreId,
    destination_service_id: &DidCoreId,
    forward_body_digest: &arkret_wire::Hash,
    digest_suite: DigestSuite,
    now: Timestamp,
) -> Result<VerifiedAccountDeviceHistoricalSignerFact> {
    let (_producer, recovered) = verify_forwarded_account_device_producer(
        (evidence, resolutions, bundles),
        event,
        source_service_id,
        destination_service_id,
        forward_body_digest,
        digest_suite,
        now,
    )?;
    let source = &evidence.event_authorization;
    let fact = arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
        event_id: event.event_id.clone(),
        actor: event.actual_signer().clone(),
        device_id: recovered.device_id,
        verification_method: source.verification_method.clone(),
        key: arkret_models_identity::ResolvedSignerKey {
            public_key_base64url: recovered.signing_key_base64url,
            authorization_ref: source.authorization_ref.clone(),
            revision_anchor: source.revision.clone(),
            governance_generation: source.governance_generation,
        },
        accepted_at: source.accepted_at,
        endpoint_bundle_ref: evidence
            .endpoint_liveness_attestation
            .endpoint_bundle_ref
            .clone(),
    };
    fact.validate_event_binding(event, digest_suite)?;
    Ok(VerifiedAccountDeviceHistoricalSignerFact { fact })
}

/// Independently verify that `fact.endpoint_bundle_ref` matches `entry` and
/// that the user-anchored endpoint bundle chain binds `account_id`,
/// `device_id`, `verification_method`, and the signing key at `at`.
pub fn verify_historical_account_device_user_chain(
    fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    entry: &EndpointAuthBundleEntry,
    at: Timestamp,
) -> Result<()> {
    let pins = arkret_wire::EndpointAuthPins::default();
    verify_historical_account_device_user_chain_with_pins(fact, entry, at, &pins)
}

/// Verify the static user authorization chain at historical cut `at` against any
/// already-observed authenticated endpoint history `pins` (common-prefix check).
pub fn verify_historical_account_device_user_chain_with_pins(
    fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    entry: &EndpointAuthBundleEntry,
    at: Timestamp,
    pins: &arkret_wire::EndpointAuthPins,
) -> Result<()> {
    let (_, account_id, subject) = prepare_historical_account_device_bundle_subject(fact, entry)?;
    verify_historical_account_device_subject_at(fact, entry, account_id, &subject, at, pins)
}

/// Verify both historical cuts required for an Account Device original:
/// 1) original PCR device authorization cut `fact.accepted_at`, and
/// 2) business covering Commit cut `covering_committed_at`.
pub fn verify_historical_account_device_user_chain_dual_cut(
    fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    entry: &EndpointAuthBundleEntry,
    covering_committed_at: Timestamp,
    pins: &arkret_wire::EndpointAuthPins,
) -> Result<()> {
    if !arkret_wire::ProtocolTimeToleranceScenario::ContentFact
        .accepts_at(fact.accepted_at, covering_committed_at)
    {
        return Err(signature_invalid(
            "Account Device signer fact authorization time exceeds covering Commit clock tolerance",
        ));
    }
    let (_, account_id, subject) = prepare_historical_account_device_bundle_subject(fact, entry)?;
    verify_historical_account_device_subject_at(
        fact,
        entry,
        account_id,
        &subject,
        fact.accepted_at,
        pins,
    )?;
    if covering_committed_at != fact.accepted_at {
        verify_historical_account_device_subject_at(
            fact,
            entry,
            account_id,
            &subject,
            covering_committed_at,
            pins,
        )?;
    }
    Ok(())
}

fn prepare_historical_account_device_bundle_subject<'a>(
    fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    entry: &'a EndpointAuthBundleEntry,
) -> Result<(
    &'a arkret_wire::AccountGenerationCert,
    &'a AccountId,
    arkret_wire::EndpointSubject,
)> {
    entry
        .validate_content_address()
        .map_err(|error| signature_invalid(error.to_string()))?;
    if entry.endpoint_bundle_ref != fact.endpoint_bundle_ref {
        return Err(signature_invalid(
            "endpoint_bundle_ref does not match the delivered EndpointAuthBundleEntry",
        ));
    }
    fact.key
        .validate()
        .map_err(|error| signature_invalid(error.to_string()))?;
    let account_id = fact.actor.as_account_id().ok_or_else(|| {
        signature_invalid("Account Device signer fact requires a complete Account actor")
    })?;
    if &entry.bundle.account_id != account_id {
        return Err(signature_invalid(
            "endpoint auth bundle AccountId differs from signer fact actor",
        ));
    }
    let (controller, fragment) = fact
        .verification_method
        .as_str()
        .split_once('#')
        .filter(|(_, fragment)| !fragment.is_empty())
        .ok_or_else(|| {
            signature_invalid("verification_method must be a DID URL with a fragment")
        })?;
    let controller_did =
        Did::new(controller.to_owned()).map_err(|error| signature_invalid(error.to_string()))?;
    if arkret_wire::project_did_to_core_id(&controller_did)
        .ok()
        .as_ref()
        != Some(&account_id.principal_id)
        || fragment != fact.device_id.as_str()
    {
        return Err(signature_invalid(
            "verification_method does not bind the Account principal and Device ID",
        ));
    }
    let anchor = &entry
        .bundle
        .generation_entries
        .last()
        .ok_or_else(|| signature_invalid("endpoint auth bundle has no generation"))?
        .certificate;
    let (subject, device_id, signing_key_base64url) = match entry
        .bundle
        .capability_certificates
        .last()
    {
        Some(leaf) => match &leaf.endpoint_subject {
            arkret_wire::EndpointSubject::HumanDevice {
                device_id,
                signing_key,
                ..
            } => (
                leaf.endpoint_subject.clone(),
                device_id.clone(),
                signing_key.clone(),
            ),
            _ => {
                return Err(signature_invalid(
                    "historical Account Device signer fact requires a HumanDevice capability subject",
                ));
            }
        },
        None => (
            arkret_wire::EndpointSubject::HumanDevice {
                device_id: anchor.anchor_device_id.clone(),
                signing_key: anchor.anchor_signing_key.clone(),
                hpke_key: anchor.anchor_hpke_key.clone(),
                algorithms: anchor.anchor_algorithms.clone(),
            },
            anchor.anchor_device_id.clone(),
            anchor.anchor_signing_key.clone(),
        ),
    };
    if device_id != fact.device_id {
        return Err(signature_invalid(
            "endpoint auth bundle addresses another Device",
        ));
    }
    if signing_key_base64url != fact.key.public_key_base64url {
        return Err(signature_invalid(
            "endpoint auth bundle signing key differs from signer fact key",
        ));
    }
    Ok((anchor, &entry.bundle.account_id, subject))
}

fn verify_historical_account_device_subject_at(
    fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    entry: &EndpointAuthBundleEntry,
    account_id: &AccountId,
    subject: &arkret_wire::EndpointSubject,
    at: Timestamp,
    pins: &arkret_wire::EndpointAuthPins,
) -> Result<()> {
    let verifier = crate::WebvhEndpointVerifier::new_historical(entry, account_id, at, pins)
        .map_err(|error| signature_invalid(error.to_string()))?;
    let recovered_key = arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle(
        entry, account_id, subject, at, &verifier,
    )
    .map_err(|error| signature_invalid(error.to_string()))?;
    let fact_raw = arkret_canonical::base64url_decode(fact.key.public_key_base64url.as_str())
        .map_err(|error| signature_invalid(error.to_string()))?;
    match recovered_key {
        PublicKeyMaterial::Ed25519Raw { bytes } if bytes == fact_raw => Ok(()),
        _ => Err(signature_invalid(
            "verified endpoint auth bundle key differs from signer fact key",
        )),
    }
}

/// Verify original governance authority, the user-anchored `EndpointAuthBundleEntry`
/// referenced by `fact.endpoint_bundle_ref` at both `fact.accepted_at` and
/// `full.commit.committed_at`, and the historical Account Device Event signature.
pub fn verify_historical_account_device_committed_event_with_user_chain(
    full: &arkret_wire::CommittedEventFullView,
    fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    entry: &EndpointAuthBundleEntry,
    authority: &crate::realm_authority_chain::VerifiedRealmAuthority,
    keys: &dyn crate::realm_authority_chain::RealmAuthorityKeyDirectory,
    digest_suite: DigestSuite,
) -> Result<VerifiedAccountDeviceHistoricalSignerFact> {
    let pins = arkret_wire::EndpointAuthPins::default();
    verify_historical_account_device_committed_event_with_user_chain_and_pins(
        full,
        fact,
        entry,
        &pins,
        authority,
        keys,
        digest_suite,
    )
}

/// Pin-aware variant of [`verify_historical_account_device_committed_event_with_user_chain`].
pub fn verify_historical_account_device_committed_event_with_user_chain_and_pins(
    full: &arkret_wire::CommittedEventFullView,
    fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    entry: &EndpointAuthBundleEntry,
    pins: &arkret_wire::EndpointAuthPins,
    authority: &crate::realm_authority_chain::VerifiedRealmAuthority,
    keys: &dyn crate::realm_authority_chain::RealmAuthorityKeyDirectory,
    digest_suite: DigestSuite,
) -> Result<VerifiedAccountDeviceHistoricalSignerFact> {
    fact.validate_commit_binding(full, digest_suite)?;
    verify_historical_account_device_user_chain_dual_cut(
        fact,
        entry,
        full.commit.committed_at,
        pins,
    )?;
    authority
        .verify_committed_item(full, keys)
        .map_err(|error| signature_invalid(error.to_string()))?;
    verify_historical_account_device_event_signature(&full.event, fact, digest_suite)?;
    Ok(VerifiedAccountDeviceHistoricalSignerFact { fact: fact.clone() })
}

/// Verify original governance authority separately from the historical Account Device Event
/// signature.
pub fn verify_historical_account_device_committed_event(
    full: &arkret_wire::CommittedEventFullView,
    fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    authority: &crate::realm_authority_chain::VerifiedRealmAuthority,
    keys: &dyn crate::realm_authority_chain::RealmAuthorityKeyDirectory,
    digest_suite: DigestSuite,
) -> Result<VerifiedAccountDeviceHistoricalSignerFact> {
    fact.validate_commit_binding(full, digest_suite)?;
    authority
        .verify_committed_item(full, keys)
        .map_err(|error| signature_invalid(error.to_string()))?;
    verify_historical_account_device_event_signature(&full.event, fact, digest_suite)?;
    Ok(VerifiedAccountDeviceHistoricalSignerFact { fact: fact.clone() })
}

/// Requires a caller-authenticated original Commit before establishing its authority.
pub fn verify_historical_account_device_event_signature(
    event: &Event,
    fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    digest_suite: DigestSuite,
) -> Result<()> {
    fact.validate_event_binding(event, digest_suite)?;
    let raw = arkret_canonical::base64url_decode(fact.key.public_key_base64url.as_str())
        .map_err(|error| signature_invalid(error.to_string()))?;
    let envelope = EventProofBuilder::new()
        .envelope_bytes(event)
        .map_err(|error| signature_invalid(error.to_string()))?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        event
            .producer_proof
            .as_ref()
            .ok_or_else(|| signature_invalid("Account Device Event lacks producer proof"))?,
        &envelope,
        &event.actor_id,
        &PublicKeyMaterial::Ed25519Raw { bytes: raw },
        digest_suite,
    )
    .map_err(|error| signature_invalid(error.to_string()))?;
    Ok(())
}

/// Verify every imported Account Device original under the already-verified historical governance
/// chain. The caller separately authenticates the new handoff's two signatures and frozen import
/// cut.
pub fn verify_handoff_account_device_signer_inventory(
    request: &arkret_models_kernel::authority_commit::AuthorityRealmAuthorityHandoffRequestBody,
    entries: &[arkret_models_kernel::authority_commit::HistoricalProducerSignerFactEntry],
    imported: &[arkret_wire::CommittedEventFullView],
    authority: &crate::realm_authority_chain::VerifiedRealmAuthority,
    keys: &dyn crate::realm_authority_chain::RealmAuthorityKeyDirectory,
) -> Result<Vec<VerifiedAccountDeviceHistoricalSignerFact>> {
    request.validate_shape()?;
    request.validate_imported_signer_facts(entries, imported)?;
    let mut verified = Vec::new();
    for entry in entries {
        let full = imported
            .iter()
            .find(|full| {
                full.commit.commit_id == entry.target.commit_id
                    && full.commit.stream_ref == entry.target.stream_ref
                    && full.commit.stream_position == entry.target.stream_position
                    && full.event.event_id == entry.target.event_id
            })
            .ok_or_else(|| {
                signature_invalid("handoff inventory target is not an imported original")
            })?;
        let suite = arkret_canonical::canonical::digest_suite(
            full.event.event_id.digest_suite_code().as_str(),
        )
        .map_err(|error| signature_invalid(error.to_string()))?;
        let Some(human) = entry.producer_signer_fact.as_account_device() else {
            verify_historical_producer_committed_event(
                full,
                &entry.producer_signer_fact,
                authority,
                keys,
                suite,
            )?;
            continue;
        };
        verified.push(verify_historical_account_device_committed_event(
            full, human, authority, keys, suite,
        )?);
    }
    Ok(verified)
}

/// Verify the original Invite and static user authorization chain at the accepted historical
/// cut. The current receiver policy is evaluated separately.
pub fn verify_invite_delivery_account_device_signer(
    request: &arkret_models_kernel::governance::invite_addressing::InviteDeliveryRequestBody,
    authority: &crate::realm_authority_chain::VerifiedRealmAuthority,
    keys: &dyn crate::realm_authority_chain::RealmAuthorityKeyDirectory,
) -> Result<VerifiedAccountDeviceHistoricalSignerFact> {
    request.validate_minimal()?;
    if request.invite_event.kind != arkret_wire::EventKind::InviteCreate {
        return Err(signature_invalid(
            "delivery is not the original Invite create Event",
        ));
    }
    let fact = &request.producer_signer_fact;
    let suite = arkret_canonical::canonical::digest_suite(
        request.invite_event.event_id.digest_suite_code().as_str(),
    )
    .map_err(|error| signature_invalid(error.to_string()))?;
    verify_historical_account_device_committed_event_with_user_chain(
        &arkret_wire::CommittedEventFullView {
            event: request.invite_event.clone(),
            commit: request.invite_commit.clone(),
        },
        fact,
        request
            .inviter_endpoint_bundle()
            .map_err(|error| signature_invalid(error.to_string()))?,
        authority,
        keys,
        suite,
    )
}

/// Verify a Commit-bound historical Account Device or Service original without consulting current
/// keys.
pub fn verify_historical_producer_event_signature(
    event: &Event,
    fact: &arkret_models_kernel::authority_commit::HistoricalProducerSignerFact,
    suite: DigestSuite,
) -> Result<()> {
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as F;
    match fact {
        F::AccountDevice(fact) => {
            verify_historical_account_device_event_signature(event, fact, suite)
        }
        F::RealmDevice(_) | F::AgentRuntime(_) => {
            fact.validate_event_binding(event, suite)?;
            let (method, key) = match fact {
                F::RealmDevice(f) => (&f.verification_method, f.public_key_base64url.as_str()),
                F::AgentRuntime(f) => (&f.verification_method, f.public_key_base64url.as_str()),
                _ => unreachable!(),
            };
            let raw = arkret_canonical::base64url_decode(key)
                .map_err(|e| signature_invalid(e.to_string()))?;
            arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
                event
                    .producer_proof
                    .as_ref()
                    .ok_or_else(|| signature_invalid("Realm proof absent"))?,
                &EventProofBuilder::new()
                    .envelope_bytes(event)
                    .map_err(|e| signature_invalid(e.to_string()))?,
                &event.actor_id,
                &PublicKeyMaterial::Ed25519Raw { bytes: raw },
                suite,
            )
            .map_err(|e| signature_invalid(format!("Realm proof {method}: {e}")))
        }
        F::OrganizationGenesis(fact) => {
            crate::organization_pcr_genesis::verify_organization_genesis_event_signature(
                event, fact, suite,
            )
        }
        F::Service(fact) => {
            fact.validate_event_binding(event, suite)?;
            let raw = arkret_canonical::base64url_decode(fact.key.public_key_base64url.as_str())
                .map_err(|e| signature_invalid(e.to_string()))?;
            let bytes = EventProofBuilder::new()
                .envelope_bytes(event)
                .map_err(|e| signature_invalid(e.to_string()))?;
            arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
                event
                    .producer_proof
                    .as_ref()
                    .ok_or_else(|| signature_invalid("Service proof absent"))?,
                &bytes,
                &event.actor_id,
                &PublicKeyMaterial::Ed25519Raw { bytes: raw },
                suite,
            )
            .map_err(|e| signature_invalid(e.to_string()))
        }
        F::CallService(fact) => {
            fact.validate_event_binding(event, suite)?;
            let raw = arkret_canonical::base64url_decode(fact.key.public_key_base64url.as_str())
                .map_err(|e| signature_invalid(e.to_string()))?;
            let bytes = EventProofBuilder::new()
                .envelope_bytes(event)
                .map_err(|e| signature_invalid(e.to_string()))?;
            arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
                event
                    .producer_proof
                    .as_ref()
                    .ok_or_else(|| signature_invalid("Service proof absent"))?,
                &bytes,
                &event.actor_id,
                &PublicKeyMaterial::Ed25519Raw { bytes: raw },
                suite,
            )
            .map_err(|e| signature_invalid(e.to_string()))
        }
    }
}
pub fn verify_historical_producer_committed_event(
    full: &arkret_wire::CommittedEventFullView,
    fact: &arkret_models_kernel::authority_commit::HistoricalProducerSignerFact,
    authority: &crate::realm_authority_chain::VerifiedRealmAuthority,
    keys: &dyn crate::realm_authority_chain::RealmAuthorityKeyDirectory,
    suite: DigestSuite,
) -> Result<()> {
    fact.validate_commit_binding(full, suite)?;
    authority
        .verify_committed_item(full, keys)
        .map_err(|e| signature_invalid(e.to_string()))?;
    if let arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::OrganizationGenesis(fact) = fact {
        return crate::organization_pcr_genesis::verify_organization_genesis_signer_fact(full, fact).map(|_| ());
    }
    verify_historical_producer_event_signature(&full.event, fact, suite)
}

#[cfg(test)]
mod dual_cut_tests {
    use arkret_models_identity::ResolvedSignerKey;
    use arkret_wire::{
        ActorId, Base64UrlString, CommittedEventRef, CurrentRevision, EndpointAuthBundleEntry,
        EndpointAuthPins, EventId, StreamCommitId, StreamRef,
    };

    use super::*;

    #[test]
    fn dual_cut_accepts_earlier_authorization_and_historical_prefix_under_newer_pins() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/agent-authority-evidence-fixture.json",
        )
        .unwrap();
        let entry: EndpointAuthBundleEntry =
            serde_json::from_value(fixture["controller_original"]["endpoint"].clone()).unwrap();
        let authorize_event: Event =
            serde_json::from_value(fixture["controller_original"]["authorize_event"].clone())
                .unwrap();
        let cert = &entry.bundle.generation_entries[0].certificate;
        let authorized_at: Timestamp = "2026-09-24T00:00:00.000Z".parse().unwrap();
        let genesis_at: Timestamp = "2026-09-24T00:01:07.443Z".parse().unwrap();
        let commit_id = StreamCommitId::from_digest([9; 32]);
        let fact = arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
            event_id: EventId::from_digest(DigestSuite::Sha256, [3; 32]),
            actor: ActorId::account(entry.bundle.account_id.clone()),
            device_id: cert.anchor_device_id.clone(),
            verification_method: authorize_event
                .producer_proof
                .as_ref()
                .unwrap()
                .verification_method
                .clone(),
            key: ResolvedSignerKey {
                public_key_base64url: cert.anchor_signing_key.clone(),
                governance_generation: 0,
                revision_anchor: CurrentRevision {
                    commit_id: commit_id.clone(),
                    stream_position: 1,
                },
                authorization_ref: CommittedEventRef {
                    event_id: authorize_event.event_id,
                    commit_id,
                    stream_ref: StreamRef::from_scope(&authorize_event.scope_ref, None).unwrap(),
                    stream_position: 1,
                },
            },
            accepted_at: authorized_at,
            endpoint_bundle_ref: entry.endpoint_bundle_ref.clone(),
        };

        let pins = EndpointAuthPins::default();
        verify_historical_account_device_user_chain_dual_cut(&fact, &entry, genesis_at, &pins)
            .unwrap();

        // Authorization time beyond cross-station ContentFact skew (> 30s) is rejected.
        let mut future_fact = fact.clone();
        future_fact.accepted_at = "2026-09-24T00:01:40.000Z".parse().unwrap();
        assert!(
            verify_historical_account_device_user_chain_dual_cut(
                &future_fact,
                &entry,
                genesis_at,
                &pins
            )
            .is_err()
        );

        // If a newer generation chain extending generation 1 is already pinned,
        // verifying the historical generation-1 bundle succeeds via common-prefix check.
        let mut newer_entry = entry.clone();
        let mut next_gen = entry.bundle.generation_entries[0].clone();
        next_gen.certificate.device_generation = 2;
        next_gen.certificate.previous_generation_cert_digest = Some(
            arkret_wire::Hash::new(
                arkret_canonical::canonical_sha256(&entry.bundle.generation_entries[0].certificate)
                    .unwrap(),
            )
            .unwrap(),
        );
        next_gen.certificate.previous_policy_digest = Some(
            arkret_wire::Hash::new(
                arkret_canonical::canonical_sha256(
                    &entry.bundle.generation_entries[0]
                        .certificate
                        .initial_recovery_policy,
                )
                .unwrap(),
            )
            .unwrap(),
        );
        newer_entry.bundle.generation_entries.push(next_gen);
        newer_entry.endpoint_bundle_ref = newer_entry.bundle.content_ref().unwrap();
        let mut advanced_pins = EndpointAuthPins::default();
        advanced_pins
            .observe_authenticated_history(&newer_entry)
            .unwrap();
        assert_eq!(advanced_pins.current_generation(), 2);
        verify_historical_account_device_user_chain_dual_cut(
            &fact,
            &entry,
            genesis_at,
            &advanced_pins,
        )
        .unwrap();

        // Equivocation at generation 1 against pinned history fails closed.
        let mut equivocated_pin = entry.clone();
        equivocated_pin.bundle.generation_entries[0]
            .certificate
            .anchor_hpke_key =
            Base64UrlString::new(arkret_canonical::base64url_encode([5; 32])).unwrap();
        equivocated_pin.endpoint_bundle_ref = equivocated_pin.bundle.content_ref().unwrap();
        let mut conflicting_pins = EndpointAuthPins::default();
        conflicting_pins
            .observe_authenticated_history(&equivocated_pin)
            .unwrap();
        assert!(
            verify_historical_account_device_user_chain_dual_cut(
                &fact,
                &entry,
                genesis_at,
                &conflicting_pins
            )
            .is_err()
        );
    }
}
