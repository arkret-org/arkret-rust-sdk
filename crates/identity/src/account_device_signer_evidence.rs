//! Offline verification of the retained ordinary account-device evidence root
//! and of the `producer_device_evidence` carried by a cross-Station
//! `authority_forward`.

use arkret_canonical::DigestSuite;
use arkret_models_identity::{AccountDeviceSignerEvidence, ForwardAccountDeviceSignerEvidence};
use arkret_signatures::{Ed25519DetachedJwsVerifier, EventProofBuilder, PublicKeyMaterial};
use arkret_wire::{
    AccountDeviceProducer, AccountId, DeviceId, Did, DidCoreId, ErrorCode, Event, WireError,
};
use chrono::{DateTime, Utc};

use crate::{DidVerificationRelationship, IdentityError, Result};

/// Verify the complete Service method history and exact signed projection at
/// the attestation's source time. The short cache deadline does not make a
/// historical signer fact expire; a current keys/query caller must separately
/// require `now < attestation.expires_at` and current lifecycle status.
pub fn verify_historical_account_device_signer_evidence(
    evidence: &AccountDeviceSignerEvidence,
    account_id: &AccountId,
    device_id: &DeviceId,
) -> Result<()> {
    evidence
        .validate_binding(account_id, device_id)
        .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    let attestation = &evidence.device_projection_attestation;
    let source_time = attestation.attestation.attested_at;
    let document = crate::service_resolution_evidence::authenticated_service_document_at(
        &evidence.service_resolution,
        &account_id.station_id,
        source_time,
    )?;
    let did = &document.id;
    crate::validate_verification_method_relationship(
        &document,
        &attestation.proof.verification_method,
        did,
        DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    let key = crate::jws::resolve_ed25519_pubkey_from_document(
        &document,
        attestation.proof.verification_method.as_str(),
    )
    .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    arkret_signatures::device_projection::verify_device_projection_attestation(
        attestation,
        &key,
        source_time,
    )
    .map_err(|error| IdentityError::Protocol(error.to_string()))
}

/// Current-query verifier: historical closure plus a fresh cache deadline.
pub fn verify_current_account_device_signer_evidence(
    evidence: &AccountDeviceSignerEvidence,
    account_id: &AccountId,
    device_id: &DeviceId,
    now: DateTime<Utc>,
) -> Result<()> {
    verify_historical_account_device_signer_evidence(evidence, account_id, device_id)?;
    if now
        >= evidence
            .device_projection_attestation
            .attestation
            .expires_at
    {
        return Err(IdentityError::Protocol(
            "account-device signer evidence current-query cache deadline elapsed".into(),
        ));
    }
    Ok(())
}

/// Verify the original C wrapper and B signature at one exact instant.
///
/// First acceptance calls this for both the signed Commit time and the final
/// actual clock. Historical audit calls it at the original Commit time, never
/// at today's cache deadline. Realm membership and known terminal state are
/// independent native accepting-cut obligations, not facts invented here.
pub fn verify_owner_transfer_successor_evidence(
    evidence: &AccountDeviceSignerEvidence,
    intent: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptanceIntent,
    acceptance: &arkret_wire::DetachedObjectSignature,
    at: DateTime<Utc>,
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
    verify_historical_account_device_signer_evidence(evidence, account, &device)?;
    let core = &evidence.device_projection_attestation.attestation;
    if core.device_status != arkret_models_crypto::DeviceStatus::Active {
        return Err(rejected(
            ErrorCode::DeviceRevoked,
            "successor Device is not active",
        ));
    }
    if core.attested_at > at
        || at >= core.expires_at
        || core.expires_at - core.attested_at > chrono::Duration::seconds(30)
        || at < core.authorization_window.not_before
        || core
            .authorization_window
            .expires_at
            .is_some_and(|expiry| at >= expiry)
        || acceptance.created_at < core.authorization_window.not_before
        || core
            .authorization_window
            .expires_at
            .is_some_and(|expiry| acceptance.created_at >= expiry)
    {
        return Err(rejected(
            ErrorCode::DeviceUnauthorized,
            "owner-transfer source does not cover the exact acceptance instant and original signature",
        ));
    }
    let value = core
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
    rejected(ErrorCode::DeviceUnauthorized, message)
}

fn method_controller(method: &str) -> Option<Did> {
    let (did, fragment) = method.split_once('#')?;
    if fragment.is_empty() {
        return None;
    }
    Did::new(did.to_owned()).ok()
}

/// Admit the real Account Device producer of an Event forwarded by another Station.
///
/// This is the governance Station's whole cross-Station signer resolution for
/// a real Account Device: the `producer_device_evidence` carried by
/// `authority_forward` is the only admissible source. Every failure is a
/// [`WireError::ProtocolCode`] carrying an already-active error code, and the
/// caller MUST reject with zero writes. This verifies the shared signed carrier;
/// the origin proves native Human or managed authorization and original pairs,
/// and the governor independently proves accepted provenance and current business
/// authority. Device shape, Applet labels and this fact never establish those roles.
/// The steps run in this order:
///
/// 1. the authenticated `Source-Service-ID` equals the attested `account_id.station_id`
///    (`signature_invalid`);
/// 2. the carried Service resolution authenticates the attestation assertion method and Station
///    identity at `attested_at`, and the attestation signature verifies (`signature_invalid`);
/// 3. `now` is before the attestation `expires_at` (`device_unauthorized`);
/// 4. the original `authorization_window` covers both the Event `created_at` and `now`
///    (`device_unauthorized`), and the device is active (`device_revoked` otherwise);
/// 5. the attested Account and device equal the producer and its proof fragment, and
///    `device_signing_key_did` verifies the producer proof (`signature_invalid`).
///
/// Step 5 starts with the key-free producer-proof self-consistency
/// ([`Event::verify_producer_proof_self_consistency`]). An Event whose actual
/// signer is not a real Account Device has no evidence to verify
/// (`schema_violation`). `now` is supplied by the caller; this
/// function never reads a clock. An exact duplicate of an already committed
/// Event returns its original outcome before this check runs, so an expired
/// evidence object never turns a committed Event into a failure.
pub fn verify_forwarded_account_device_producer(
    (evidence, resolutions): (
        &ForwardAccountDeviceSignerEvidence,
        &[arkret_models_identity::AuthenticatedServiceResolution],
    ),
    event: &Event,
    source_service_id: &DidCoreId,
    destination_service_id: &DidCoreId,
    forward_body_digest: &arkret_wire::Hash,
    digest_suite: DigestSuite,
    now: DateTime<Utc>,
) -> Result<AccountDeviceProducer> {
    let resolution = resolutions
        .get(evidence.service_resolution_index as usize)
        .ok_or_else(|| signature_invalid("unknown service resolution"))?;
    let producer = event.account_device_producer()?.ok_or_else(|| {
        rejected(
            ErrorCode::SchemaViolation,
            "producer_device_evidence is forbidden unless the producer is a real Account Device",
        )
    })?;
    let attestation = &evidence.device_projection_attestation;
    let core = &attestation.attestation;
    let source = &core.event_authorization;
    let method = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| signature_invalid("Account Device Event lacks producer proof"))?;
    if source.event_id != event.event_id
        || source.verification_method != method.verification_method
        || &source.destination_service_id != destination_service_id
        || &source.forward_body_digest != forward_body_digest
        || !source.forward_body_digest.as_str().starts_with("sha256:")
        || source.authorization_ref.event_id != core.device_authorize_event_id
        || !matches!(
            &source.authorization_ref.stream_ref,
            arkret_wire::StreamRef::Realm { .. }
        )
        || source.authorization_ref.stream_position > source.revision.stream_position
        || (source.authorization_ref.commit_id == source.revision.commit_id
            && source.authorization_ref.stream_position != source.revision.stream_position)
    {
        return Err(signature_invalid(
            "forward evidence does not bind the exact original Account Device source and destination",
        ));
    }
    let station_id = &core.account_id.station_id;

    if source_service_id != station_id {
        return Err(signature_invalid(
            "authenticated Source-Service-ID is not the attested Account Station",
        ));
    }

    if &resolution.service_id != station_id {
        return Err(signature_invalid(
            "producer device evidence Service resolution names another Station",
        ));
    }
    let attester = method_controller(attestation.proof.verification_method.as_str())
        .ok_or_else(|| signature_invalid("attestation proof method has no DID controller"))?;
    if attester != resolution.normalized_did_document.id
        || arkret_wire::project_did_to_core_id(&attester).ok().as_ref() != Some(station_id)
    {
        return Err(signature_invalid(
            "attestation proof method is not controlled by the attested Account Station",
        ));
    }
    if attestation.proof.created_at != core.attested_at {
        return Err(signature_invalid(
            "attestation proof timestamp differs from attested_at",
        ));
    }
    let document = crate::service_resolution_evidence::authenticated_service_document_at(
        resolution,
        station_id,
        core.attested_at,
    )
    .map_err(|error| signature_invalid(error.to_string()))?;
    crate::validate_verification_method_relationship(
        &document,
        &attestation.proof.verification_method,
        &document.id,
        DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| signature_invalid(error.to_string()))?;
    let station_key = crate::jws::resolve_ed25519_pubkey_from_document(
        &document,
        attestation.proof.verification_method.as_str(),
    )
    .map_err(|error| signature_invalid(error.to_string()))?;
    Ed25519DetachedJwsVerifier::new()
        .verify_detached_jws(
            &attestation.proof.jws,
            &attestation.proof_signing_bytes()?,
            &PublicKeyMaterial::Ed25519Raw {
                bytes: station_key.to_bytes().to_vec(),
            },
        )
        .map_err(|_| signature_invalid("device projection attestation signature is invalid"))?;

    if now >= core.expires_at {
        return Err(device_unauthorized(
            "producer device evidence is past its attestation expires_at",
        ));
    }

    let window = &core.authorization_window;
    let covers =
        |at: DateTime<Utc>| at >= window.not_before && window.expires_at.is_none_or(|end| at < end);
    if !covers(event.created_at) || !covers(method.created_at) || !covers(now) {
        return Err(device_unauthorized(
            "device authorization window does not cover the Event created_at and the current time",
        ));
    }
    if !core.device_status.is_active() {
        return Err(rejected(
            ErrorCode::DeviceRevoked,
            "producer device evidence does not attest an active device",
        ));
    }

    if core.account_id != producer.account_id || core.device_id != producer.device_id {
        return Err(signature_invalid(
            "producer device evidence attests another Account or device",
        ));
    }
    event.verify_producer_proof_self_consistency(digest_suite)?;
    let proof = event.producer_proof.as_ref().ok_or_else(|| {
        rejected(
            ErrorCode::SchemaViolation,
            "Event must carry producer_proof",
        )
    })?;
    let multibase = core
        .device_signing_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| signature_invalid("attested device signing key is not did:key"))?;
    let envelope = EventProofBuilder::new()
        .envelope_bytes(event)
        .map_err(|error| rejected(ErrorCode::SchemaViolation, error.to_string()))?;
    arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
        proof,
        &envelope,
        &event.actor_id,
        &PublicKeyMaterial::Ed25519Multibase {
            value: multibase.to_owned(),
        },
        digest_suite,
    )
    .map_err(|error| signature_invalid(format!("producer proof does not verify: {error}")))?;
    Ok(producer)
}

/// Source fact obtained only after the original Station proof and actual Event Ed verify.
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
    (evidence, resolutions): (
        &ForwardAccountDeviceSignerEvidence,
        &[arkret_models_identity::AuthenticatedServiceResolution],
    ),
    event: &Event,
    source_service_id: &DidCoreId,
    destination_service_id: &DidCoreId,
    forward_body_digest: &arkret_wire::Hash,
    digest_suite: DigestSuite,
    now: DateTime<Utc>,
) -> Result<VerifiedAccountDeviceHistoricalSignerFact> {
    verify_forwarded_account_device_producer(
        (evidence, resolutions),
        event,
        source_service_id,
        destination_service_id,
        forward_body_digest,
        digest_suite,
        now,
    )?;
    let core = &evidence.device_projection_attestation.attestation;
    let source = &core.event_authorization;
    let encoded = core
        .device_signing_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| signature_invalid("forward device key is not did:key"))?;
    let key = PublicKeyMaterial::Ed25519Multibase {
        value: encoded.to_owned(),
    };
    let raw = key
        .ed25519_bytes()
        .map_err(|error| signature_invalid(error.to_string()))?;
    let fact = arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
        endpoint_auth_bundle_id: core
            .endpoint_auth_bundle_id
            .clone()
            .ok_or_else(|| signature_invalid("forwarded device lacks endpoint authorization"))?,
        event_id: event.event_id.clone(),
        actor: event.actual_signer().clone(),
        device_id: core.device_id.clone(),
        verification_method: source.verification_method.clone(),
        key: arkret_models_identity::ResolvedSignerKey {
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(raw),
            )
            .map_err(|error| signature_invalid(error.to_owned()))?,
            authorization_ref: source.authorization_ref.clone(),
            revision: source.revision.clone(),
            governance_generation: source.governance_generation,
        },
        accepted_at: source.accepted_at,
    };
    fact.validate_event_binding(event, digest_suite)?;
    Ok(VerifiedAccountDeviceHistoricalSignerFact { fact })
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
    arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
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
    request.validate_new_handoff()?;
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

/// Verify the exact privately delivered Invite original; current receiver policy remains separate.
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
    let fact = request.producer_signer_fact.as_ref().ok_or_else(|| {
        signature_invalid("Invite Full original lacks its immutable Account Device signer source")
    })?;
    let suite = arkret_canonical::canonical::digest_suite(
        request.invite_event.event_id.digest_suite_code().as_str(),
    )
    .map_err(|error| signature_invalid(error.to_string()))?;
    verify_historical_account_device_committed_event(
        &arkret_wire::CommittedEventFullView {
            event: request.invite_event.clone(),
            commit: request.invite_commit.clone(),
        },
        fact,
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
        F::MembershipCompensation(f) => {
            use arkret_models_kernel::authority_commit::CompensationExecutorSignerFact;
            f.validate_event_binding(event, suite)?;
            match &f.executor_signer_fact {
                CompensationExecutorSignerFact::AccountDevice(device) => {
                    verify_historical_account_device_event_signature(event, device, suite)
                }
                CompensationExecutorSignerFact::Station(station) => {
                    let raw =
                        arkret_canonical::base64url_decode(station.public_key_base64url.as_str())
                            .map_err(|e| signature_invalid(e.to_string()))?;
                    arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
                        event.producer_proof.as_ref().ok_or_else(|| {
                            signature_invalid("compensation lacks executor proof")
                        })?,
                        &EventProofBuilder::new()
                            .envelope_bytes(event)
                            .map_err(|e| signature_invalid(e.to_string()))?,
                        &event.actor_id,
                        &PublicKeyMaterial::Ed25519Raw { bytes: raw },
                        suite,
                    )
                    .map_err(|e| signature_invalid(e.to_string()))
                }
            }
        }
        F::RealmDevice(_)
        | F::RealmControl(_)
        | F::RealmRecoveryService(_)
        | F::AgentRuntime(_) => {
            fact.validate_event_binding(event, suite)?;
            let (method, key) = match fact {
                F::RealmDevice(f) => (&f.verification_method, f.public_key_base64url.as_str()),
                F::RealmControl(f) => (&f.verification_method, f.public_key_base64url.as_str()),
                F::RealmRecoveryService(f) => {
                    (&f.verification_method, f.public_key_base64url.as_str())
                }
                F::AgentRuntime(f) => (&f.verification_method, f.public_key_base64url.as_str()),
                _ => unreachable!(),
            };
            let raw = arkret_canonical::base64url_decode(key)
                .map_err(|e| signature_invalid(e.to_string()))?;
            arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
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
            arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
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
            arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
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
