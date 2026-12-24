//! Offline verification of complete portable Agent producer evidence.

use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_models_identity::agent_signer_evidence::ControllerAccountEligibility;
use arkret_models_identity::{
    AgentAuthorityState, AgentProducerEvidence, AgentSignerDependency,
    AuthenticatedServiceResolution, AuthenticatedSignerKind,
};
use arkret_signatures::{
    EventProofBuilder, PublicKeyMaterial, verify_ed25519_raw_transcript_signature,
};
use arkret_wire::{
    AccountId, Did, DidCoreId, DidUrl, ErrorCode, Event, SignerEvidenceRef, WireError,
};

use crate::realm_authority_chain::{RealmAuthorityKeyMap, verify_accepted_agent_authority_bundle};
use crate::{DidVerificationRelationship, IdentityError, Result};

/// Construction requires the complete offline proof checks. This result says
/// nothing about current participation, membership, capability or target policy.
#[derive(Clone, Debug)]
pub struct VerifiedAgentProducer {
    event_id: arkret_wire::EventId,
    proof: arkret_wire::ProducerEventProof,
    account: AccountId,
    reference: SignerEvidenceRef,
    key: PublicKeyMaterial,
    evidence: AgentProducerEvidence,
    endpoint_authority: Option<arkret_wire::EndpointAuthBundleEntry>,
}

impl VerifiedAgentProducer {
    /// Bind the controller-signed runtime authorization to its original user
    /// certificate. The caller still enforces its durable account pins at commit.
    pub fn bind_endpoint_authority(
        mut self,
        entry: arkret_wire::EndpointAuthBundleEntry,
        at: Timestamp,
    ) -> Result<Self> {
        use arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload;
        let state = self
            .evidence
            .agent_authority_state_evidence
            .state
            .as_ref()
            .ok_or_else(|| {
                rejected(
                    ErrorCode::StreamResyncRequired,
                    "missing Agent authority state",
                )
            })?;
        let payload = AgentKeyAuthorizePayload::try_from(&state.key_authorization_event)
            .map_err(|e| rejected(ErrorCode::SchemaViolation, &e.to_string()))?;
        let controller = AccountId::new(
            state.authorization.controller_principal_id.clone(),
            self.account.station_id.clone(),
        );
        let cert = payload
            .endpoint_capability_certificate
            .as_ref()
            .ok_or_else(|| {
                rejected(
                    ErrorCode::StreamResyncRequired,
                    "missing controller-signed runtime certificate",
                )
            })?;
        let arkret_wire::EndpointSubject::OwnedAgentRuntime {
            agent_id,
            key_id,
            verification_method,
            signing_key,
            agent_key_scope_digest,
        } = &cert.endpoint_subject
        else {
            return Err(rejected(
                ErrorCode::SignatureInvalid,
                "wrong Agent capability type",
            ));
        };
        if self.evidence.endpoint_bundle_id != entry.endpoint_bundle_id
            || entry.bundle.capability_certificates.last() != Some(cert)
            || agent_id != &self.account.principal_id
            || key_id.as_str() != payload.key_id.as_str()
            || verification_method != &payload.verification_method
            || signing_key != &payload.public_key.key
            || agent_key_scope_digest.as_str()
                != arkret_canonical::canonical_sha256(&payload.agent_key_scope)
                    .map_err(|e| rejected(ErrorCode::SchemaViolation, &e.to_string()))?
            || payload.issued_at != cert.not_before
            || payload.expires_at != Some(cert.expires_at)
        {
            return Err(rejected(
                ErrorCode::SignatureInvalid,
                "Agent capability differs from signed authorization",
            ));
        }
        let pins = arkret_wire::EndpointAuthPins::default();
        let verifier = crate::WebvhEndpointVerifier::new(&entry, &controller, at, &pins)?;
        arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle(
            &entry,
            &controller,
            &cert.endpoint_subject,
            at,
            &verifier,
        )?;
        self.verify_controller_control_events(&entry, false)?;
        self.endpoint_authority = Some(entry);
        Ok(self)
    }

    /// Authenticate the controller's own endpoint bundle and every historical
    /// Account-Device control Event (`pcr_genesis_event`, `key_authorization_event`,
    /// and `accepted_status_event`) referenced by `producer_bindings`.
    pub fn verify_controller_originals(
        &self,
        entry: &arkret_wire::EndpointAuthBundleEntry,
        at: Timestamp,
    ) -> Result<()> {
        let state = self
            .evidence
            .agent_authority_state_evidence
            .state
            .as_ref()
            .ok_or_else(|| {
                rejected(
                    ErrorCode::StreamResyncRequired,
                    "missing Agent authority state",
                )
            })?;
        let controller = AccountId::new(
            state.authorization.controller_principal_id.clone(),
            self.account.station_id.clone(),
        );
        let anchor = &entry
            .bundle
            .generation_entries
            .last()
            .ok_or_else(|| rejected(ErrorCode::SignatureInvalid, "empty generation chain"))?
            .certificate;
        let expected_subject = match entry.bundle.capability_certificates.last() {
            Some(leaf) => leaf.endpoint_subject.clone(),
            None => arkret_wire::EndpointSubject::HumanDevice {
                device_id: anchor.anchor_device_id.clone(),
                signing_key: anchor.anchor_signing_key.clone(),
                hpke_key: anchor.anchor_hpke_key.clone(),
                algorithms: anchor.anchor_algorithms.clone(),
            },
        };
        let pins = arkret_wire::EndpointAuthPins::default();
        let verifier = crate::WebvhEndpointVerifier::new(entry, &controller, at, &pins)?;
        arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle(
            entry,
            &controller,
            &expected_subject,
            at,
            &verifier,
        )?;
        self.verify_controller_control_events(entry, true)
    }

    fn verify_controller_control_events(
        &self,
        entry: &arkret_wire::EndpointAuthBundleEntry,
        require_exact_bundle_id: bool,
    ) -> Result<()> {
        let state = self
            .evidence
            .agent_authority_state_evidence
            .state
            .as_ref()
            .ok_or_else(|| {
                rejected(
                    ErrorCode::StreamResyncRequired,
                    "missing Agent authority state",
                )
            })?;
        let anchor = &entry
            .bundle
            .generation_entries
            .last()
            .ok_or_else(|| rejected(ErrorCode::SignatureInvalid, "empty generation chain"))?
            .certificate;
        let status_event = state
            .agent_lifecycle_witness
            .accepted_status_event
            .as_ref()
            .unwrap_or(&state.pcr_genesis_event);
        let control_events = [
            &state.pcr_genesis_event,
            &state.key_authorization_event,
            status_event,
        ];
        for binding in &state.producer_bindings {
            let Some(AgentSignerDependency::AccountDevice {
                account_device_signer_evidence,
                ..
            }) = state
                .signer_dependencies
                .iter()
                .find(|d| d.reference() == &binding.signer_resolution_evidence_ref)
            else {
                continue;
            };
            let Some(control_event) = control_events
                .iter()
                .find(|e| e.event_id == binding.event_ref)
            else {
                continue;
            };
            let accepted = state
                .commits
                .iter()
                .find(|c| c.commit_id == binding.accepted_commit_id)
                .ok_or_else(|| rejected(ErrorCode::SignatureInvalid, "missing control commit"))?;
            let producer = control_event
                .account_device_producer()?
                .ok_or_else(|| rejected(ErrorCode::SignatureInvalid, "missing control device"))?;
            let (signing_key, window_start, window_end) =
                if producer.device_id == anchor.anchor_device_id {
                    (&anchor.anchor_signing_key, anchor.issued_at, None)
                } else if let Some(parent) = entry.bundle.capability_certificates.iter().find(|c| {
                    matches!(&c.endpoint_subject, arkret_wire::EndpointSubject::HumanDevice { device_id, .. } if device_id == &producer.device_id)
                }) {
                    (
                        parent.endpoint_subject.signing_key(),
                        parent.not_before,
                        Some(parent.expires_at),
                    )
                } else {
                    return Err(rejected(
                        ErrorCode::SignatureInvalid,
                        "controller device is not in the resolved EndpointAuthBundle",
                    ));
                };
            let liveness = &account_device_signer_evidence.endpoint_liveness_attestation;
            if require_exact_bundle_id && liveness.endpoint_bundle_id != entry.endpoint_bundle_id {
                return Err(rejected(
                    ErrorCode::SignatureInvalid,
                    "controller liveness endpoint_bundle_id differs from resolved EndpointAuthBundle",
                ));
            }
            let covers = |t: Timestamp| t >= window_start && window_end.is_none_or(|end| t < end);
            if !covers(control_event.created_at)
                || !covers(accepted.committed_at)
                || window_end.is_some_and(|cap| liveness.expires_at > cap)
            {
                return Err(rejected(
                    ErrorCode::SignatureInvalid,
                    "controller device certificate window does not cover control Event acceptance",
                ));
            }
            let raw = arkret_canonical::base64url_decode(signing_key.as_str())?;
            verify_event(control_event, &PublicKeyMaterial::Ed25519Raw { bytes: raw })?;
        }
        Ok(())
    }

    pub fn endpoint_authority(&self) -> Option<&arkret_wire::EndpointAuthBundleEntry> {
        self.endpoint_authority.as_ref()
    }

    /// The content ID excludes producer_proof. Retention must bind both to the
    /// accepted original, even if two messages have the same Agent and method.
    pub fn matches_original(&self, event: &Event) -> bool {
        self.event_id == event.event_id
            && event.producer_proof.as_ref() == Some(&self.proof)
            && event.actual_signer().as_account_id() == Some(&self.account)
            && event
                .verify_event_id_matches_content_with_digest_suite(
                    self.event_id.digest_suite_code().digest_suite(),
                )
                .is_ok()
    }

    pub fn account(&self) -> &AccountId {
        &self.account
    }
    pub fn reference(&self) -> &SignerEvidenceRef {
        &self.reference
    }
    pub fn key(&self) -> &PublicKeyMaterial {
        &self.key
    }
    pub fn evidence(&self) -> &AgentProducerEvidence {
        &self.evidence
    }
}

/// A compact body may use only a locally verified exact state. No resolver or
/// network callback is available on this path.
pub fn verify_forwarded_agent_producer(
    event: &Event,
    evidence: &AgentProducerEvidence,
    source_station: &DidCoreId,
    now: Timestamp,
    verified_state: Option<&AgentAuthorityState>,
) -> Result<VerifiedAgentProducer> {
    verify_producer(
        event,
        evidence,
        source_station,
        now,
        verified_state,
        formal_key,
    )
}

// This is private: production callers cannot supply a different trust policy.
// Tests use the same cryptographic and binding checks with pinned KAT keys.
type KeyCheck = fn(&PublicKeyMaterial, &DidUrl) -> Result<()>;

fn formal_key(key: &PublicKeyMaterial, method: &DidUrl) -> Result<()> {
    use crate::test_material::{
        PublicKeyFingerprintInput, TEST_SIGNING_MATERIAL_DENIED,
        enforce_formal_test_material_policy,
    };
    let raw = key.ed25519_bytes().map_err(signature)?;
    let (subject, _) = method
        .as_str()
        .split_once('#')
        .ok_or_else(|| rejected(ErrorCode::SchemaViolation, "missing method fragment"))?;
    let did = Did::new(subject.to_owned())?;
    enforce_formal_test_material_policy(
        Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(&raw)),
        Some(&did),
        Some(method),
        None,
    )
    .map_err(|_| rejected(ErrorCode::SignatureInvalid, TEST_SIGNING_MATERIAL_DENIED))
}

fn verify_producer(
    event: &Event,
    evidence: &AgentProducerEvidence,
    source_station: &DidCoreId,
    now: Timestamp,
    verified_state: Option<&AgentAuthorityState>,
    check_key: KeyCheck,
) -> Result<VerifiedAgentProducer> {
    let account = event.actual_signer().as_account_id().ok_or_else(|| {
        rejected(
            ErrorCode::SchemaViolation,
            "Agent producer must be an Account",
        )
    })?;
    if &account.station_id != source_station || event.account_device_producer()?.is_some() {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "Agent producer Source-Service-ID or class differs",
        ));
    }
    let mut full = evidence.clone();
    let key = verify_closure(
        &mut full,
        account,
        now,
        &mut BTreeSet::new(),
        check_key,
        verified_state,
    )?;
    verify_event(event, &key)?;
    if event
        .producer_proof
        .as_ref()
        .map(|p| &p.verification_method)
        != Some(&full.authenticated_signer_evidence.verification_method)
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "Agent producer method differs from resolved key",
        ));
    }
    let state = full
        .agent_authority_state_evidence
        .state
        .as_ref()
        .expect("restored above");
    if !arkret_wire::ProtocolTimeToleranceScenario::AgentAccepted
        .accepts_at(state.authorization.accepted_at, event.created_at)
        || !arkret_wire::ProtocolTimeToleranceScenario::AgentAuthorization
            .accepts_at(state.authorization.issued_at, event.created_at)
        || state
            .authorization
            .expires_at
            .is_some_and(|expiry| event.created_at >= expiry)
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "Agent key was not effective at Event creation",
        ));
    }
    Ok(VerifiedAgentProducer {
        event_id: event.event_id.clone(),
        proof: event
            .producer_proof
            .clone()
            .ok_or_else(|| rejected(ErrorCode::SignatureInvalid, "missing Agent proof"))?,
        account: account.clone(),
        reference: full.authenticated_signer_evidence.signer_evidence_ref()?,
        key,
        evidence: full,
        endpoint_authority: None,
    })
}

fn verify_closure(
    carrier: &mut AgentProducerEvidence,
    account: &AccountId,
    at: Timestamp,
    visiting: &mut BTreeSet<SignerEvidenceRef>,
    check_key: KeyCheck,
    verified_state: Option<&AgentAuthorityState>,
) -> Result<PublicKeyMaterial> {
    carrier
        .agent_authority_state_evidence
        .restore(verified_state)?;
    let reference = carrier
        .authenticated_signer_evidence
        .signer_evidence_ref()?;
    if !visiting.insert(reference.clone()) {
        return Err(rejected(
            ErrorCode::SchemaViolation,
            "cyclic Agent signer evidence",
        ));
    }
    let state = carrier
        .agent_authority_state_evidence
        .state
        .as_ref()
        .expect("restored above");
    state.validate_binding(account)?;
    validate_accepted_payloads(state, account)?;
    let leaf = &carrier.agent_authority_state_evidence.attestation;
    if !arkret_wire::ProtocolTimeToleranceScenario::AgentAuthority.accepts_window(
        leaf.issued_at,
        leaf.expires_at,
        at,
    ) {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "Agent state attestation is outside its validity window",
        ));
    }
    let authority_key = service_key(
        &carrier.authority_resolution,
        &account.station_id,
        &leaf.verification_method,
        leaf.issued_at,
    )?;
    check_key(&authority_key, &leaf.verification_method)?;
    verify_ed25519_raw_transcript_signature(
        &leaf.signing_bytes()?,
        leaf.proof.signature.as_str(),
        &authority_key,
    )
    .map_err(signature)?;

    let gate = &carrier.controller_account_gate_attestation;
    let gate_key = service_key(
        &carrier.authority_resolution,
        &account.station_id,
        &gate.verification_method,
        gate.issued_at,
    )?;
    check_key(&gate_key, &gate.verification_method)?;
    arkret_signatures::agent_evidence::verify_controller_account_gate_attestation(
        gate,
        &state.authorization.controller_principal_id,
        &account.station_id,
        &gate_key,
        at,
    )
    .map_err(signature)?;
    if gate.eligibility != ControllerAccountEligibility::Active {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "controller account gate denies Agent signing",
        ));
    }

    let mut keys = RealmAuthorityKeyMap::new();
    let mut used_histories = BTreeSet::new();
    let signatures = state
        .commits
        .iter()
        .map(|c| &c.signature)
        .collect::<Vec<_>>();
    for signed in signatures {
        let station = method_subject(&signed.verification_method)?;
        let (index, resolution) = state
            .authority_bundle
            .signer_histories
            .iter()
            .enumerate()
            .find(|(_, r)| r.service_id == station)
            .ok_or_else(|| {
                rejected(
                    ErrorCode::StreamResyncRequired,
                    "missing authority signer history",
                )
            })?;
        used_histories.insert(index);
        let key = service_key(
            resolution,
            &station,
            &signed.verification_method,
            signed.created_at,
        )?;
        check_key(&key, &signed.verification_method)?;
        if keys
            .insert_at(&signed.verification_method, signed.created_at, key.clone())
            .is_some_and(|old| old != key)
        {
            return Err(rejected(
                ErrorCode::SignatureInvalid,
                "conflicting historical authority key",
            ));
        }
    }
    if used_histories.len() != state.authority_bundle.signer_histories.len() {
        return Err(rejected(
            ErrorCode::SchemaViolation,
            "surplus authority signer history",
        ));
    }
    let genesis_commit = state
        .commits
        .first()
        .ok_or_else(|| rejected(ErrorCode::SignatureInvalid, "Agent Commit closure is empty"))?;
    let authority = verify_accepted_agent_authority_bundle(
        &state.authority_bundle,
        &state.pcr_genesis_event,
        genesis_commit,
        &keys,
    )
    .map_err(signature)?;
    for commit in &state.commits {
        authority.verify_commit(commit, &keys).map_err(signature)?;
    }
    if state
        .commits
        .last()
        .and_then(|c| authority.authority_service_at(c.governance_generation))
        != Some(&account.station_id)
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "source cut is governed by another Agent Station",
        ));
    }

    let status_event = state
        .agent_lifecycle_witness
        .accepted_status_event
        .as_ref()
        .unwrap_or(&state.pcr_genesis_event);
    let events = [
        &state.pcr_genesis_event,
        &state.key_authorization_event,
        status_event,
    ]
    .into_iter()
    .collect::<Vec<_>>();
    for binding in &state.producer_bindings {
        let event = events
            .iter()
            .find(|e| e.event_id == binding.event_ref)
            .expect("validated binding");
        let accepted = state
            .commits
            .iter()
            .find(|c| c.commit_id == binding.accepted_commit_id)
            .expect("validated binding");
        let dependency = state
            .signer_dependencies
            .iter()
            .find(|d| d.reference() == &binding.signer_resolution_evidence_ref)
            .expect("validated binding");
        verify_dependency(
            event,
            dependency,
            accepted.committed_at,
            visiting,
            check_key,
        )?;
    }

    let signer = &carrier.authenticated_signer_evidence;
    signer.validate()?;
    let binding = &state.authorization;
    let arkret_wire::CurrentState::Value { value, .. } =
        &state.agent_lifecycle_witness.current_state;
    if signer.signer_kind != AuthenticatedSignerKind::Agent
        || signer.subject_id != account.principal_id
        || signer.verification_method != binding.verification_method
        || signer.authority_commit_id != state.source_commit_id
        || signer.resolved_at < state.commits.last().expect("validated chain").committed_at
        || !arkret_wire::ProtocolTimeToleranceScenario::AgentResolved
            .accepts_at(signer.resolved_at, at)
        || signer.resolved_at > leaf.issued_at
        || value.as_str() != Some("active")
        || !arkret_wire::ProtocolTimeToleranceScenario::AgentAccepted
            .accepts_at(binding.accepted_at, at)
        || !arkret_wire::ProtocolTimeToleranceScenario::AgentAuthorization
            .accepts_at(binding.issued_at, at)
        || binding.expires_at.is_some_and(|end| at >= end)
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "Agent signer is not active at the attested source cut",
        ));
    }
    let key = PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(binding.public_key.key.as_str())?,
    };
    check_key(&key, &signer.verification_method)?;
    bind_jwk(&signer.public_key_jwk, &key)?;
    visiting.remove(&reference);
    Ok(key)
}

fn verify_dependency(
    event: &Event,
    dependency: &AgentSignerDependency,
    accepted_at: Timestamp,
    visiting: &mut BTreeSet<SignerEvidenceRef>,
    check_key: KeyCheck,
) -> Result<()> {
    let proof = event.producer_proof.as_ref().ok_or_else(|| {
        rejected(
            ErrorCode::SchemaViolation,
            "missing historical producer proof",
        )
    })?;
    let key = match dependency {
        AgentSignerDependency::AccountDevice {
            account_device_signer_evidence,
            ..
        } => {
            let producer = event.account_device_producer()?.ok_or_else(|| {
                rejected(
                    ErrorCode::SignatureInvalid,
                    "historical signer is not a human device",
                )
            })?;
            crate::account_device_signer_evidence::verify_historical_account_device_signer_evidence(
                account_device_signer_evidence,
                &producer.account_id,
                &producer.device_id,
            )?;
            let liveness = &account_device_signer_evidence.endpoint_liveness_attestation;
            if liveness.owner_transfer_acceptance_intent_digest.is_some()
                || !arkret_wire::ProtocolTimeToleranceScenario::AgentLiveness.accepts_window(
                    liveness.attested_at,
                    liveness.expires_at,
                    accepted_at,
                )
            {
                return Err(rejected(
                    ErrorCode::SignatureInvalid,
                    "historical device liveness attestation does not cover original acceptance",
                ));
            }
            let station_key = service_key(
                &account_device_signer_evidence.service_resolution,
                &producer.account_id.station_id,
                &liveness.verification_method,
                liveness.attested_at,
            )?;
            check_key(&station_key, &liveness.verification_method)?;
            let suite = arkret_canonical::canonical::digest_suite(
                event.event_id.digest_suite_code().as_str(),
            )?;
            event.verify_event_id_matches_content_with_digest_suite(suite)?;
            event.verify_producer_proof_self_consistency(suite)?;
            return Ok(());
        }
        AgentSignerDependency::Service {
            authenticated_signer_evidence,
            service_resolution,
            ..
        } => {
            let signer = authenticated_signer_evidence;
            if event.actual_signer().as_account_id().is_some()
                || signer.signer_kind != AuthenticatedSignerKind::Service
                || Some(&signer.subject_id) != event.actual_signer().signing_principal_id()
                || signer.verification_method != proof.verification_method
            {
                return Err(rejected(
                    ErrorCode::SignatureInvalid,
                    "historical Service signer class or identity differs",
                ));
            }
            let key = service_key(
                service_resolution,
                &signer.subject_id,
                &signer.verification_method,
                proof.created_at,
            )?;
            bind_jwk(&signer.public_key_jwk, &key)?;
            key
        }
        AgentSignerDependency::Agent { agent_evidence, .. } => {
            let account = event.actual_signer().as_account_id().ok_or_else(|| {
                rejected(
                    ErrorCode::SignatureInvalid,
                    "historical Agent signer is not an Account",
                )
            })?;
            let mut full = (**agent_evidence).clone();
            let key = verify_closure(&mut full, account, accepted_at, visiting, check_key, None)?;
            let authorization = &full
                .agent_authority_state_evidence
                .state
                .as_ref()
                .expect("restored closure")
                .authorization;
            if !arkret_wire::ProtocolTimeToleranceScenario::AgentAccepted
                .accepts_at(authorization.accepted_at, event.created_at)
                || !arkret_wire::ProtocolTimeToleranceScenario::AgentAuthorization
                    .accepts_at(authorization.issued_at, event.created_at)
                || authorization
                    .expires_at
                    .is_some_and(|end| event.created_at >= end)
                || event.account_device_producer()?.is_some()
            {
                return Err(rejected(
                    ErrorCode::SignatureInvalid,
                    "historical Agent key was not effective at Event creation",
                ));
            }
            if proof.verification_method != full.authenticated_signer_evidence.verification_method {
                return Err(rejected(
                    ErrorCode::SignatureInvalid,
                    "historical Agent method differs",
                ));
            }
            key
        }
    };
    check_key(&key, &proof.verification_method)?;
    verify_event(event, &key)
}

fn verify_event(event: &Event, key: &PublicKeyMaterial) -> Result<()> {
    let suite =
        arkret_canonical::canonical::digest_suite(event.event_id.digest_suite_code().as_str())?;
    event.verify_event_id_matches_content_with_digest_suite(suite)?;
    event.verify_producer_proof_self_consistency(suite)?;
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| rejected(ErrorCode::SchemaViolation, "missing producer proof"))?;
    let envelope = EventProofBuilder::new()
        .envelope_bytes(event)
        .map_err(signature)?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &envelope,
        &event.actor_id,
        key,
        suite,
    )
    .map_err(signature)
}

fn service_key(
    resolution: &AuthenticatedServiceResolution,
    station: &DidCoreId,
    method: &DidUrl,
    at: Timestamp,
) -> Result<PublicKeyMaterial> {
    if method_subject(method)? != *station {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "service method belongs to another authority",
        ));
    }
    let document = crate::authenticated_service_document_at(resolution, station, at)?;
    crate::validate_verification_method_relationship(
        &document,
        method,
        &document.id,
        DidVerificationRelationship::AssertionMethod,
    )
    .map_err(signature)?;
    crate::public_key_material_from_document(&document, method).map_err(signature)
}

fn method_subject(method: &DidUrl) -> Result<DidCoreId> {
    let (did, _) = method
        .as_str()
        .split_once('#')
        .ok_or_else(|| rejected(ErrorCode::SchemaViolation, "method has no fragment"))?;
    Ok(arkret_wire::project_did_to_core_id(&Did::new(
        did.to_owned(),
    )?)?)
}

fn bind_jwk(jwk: &arkret_wire::NonEmptyJsonObject, key: &PublicKeyMaterial) -> Result<()> {
    let material = serde_json::to_value(jwk)?;
    let PublicKeyMaterial::Ed25519Raw { bytes } = key else {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "resolved key is not raw Ed25519",
        ));
    };
    if material.get("kty").and_then(serde_json::Value::as_str) != Some("OKP")
        || material.get("crv").and_then(serde_json::Value::as_str) != Some("Ed25519")
        || material.get("x").and_then(serde_json::Value::as_str)
            != Some(arkret_canonical::base64url_encode(bytes).as_str())
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "signer JWK differs from authenticated original key",
        ));
    }
    Ok(())
}

fn rejected(code: ErrorCode, message: &str) -> IdentityError {
    IdentityError::Wire(WireError::ProtocolCode {
        code,
        message: message.into(),
    })
}
fn signature(error: impl std::fmt::Display) -> IdentityError {
    rejected(ErrorCode::SignatureInvalid, &error.to_string())
}

fn validate_accepted_payloads(state: &AgentAuthorityState, account: &AccountId) -> Result<()> {
    use arkret_models_collaboration::events_payloads::agent::{
        AgentKeyAuthorizePayload, AgentKeyRevokePayload,
    };
    use arkret_models_kernel::events_payloads::realm::{RealmCreatePayload, RealmPurpose};
    let genesis: RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&state.pcr_genesis_event.payload)?)?;
    arkret_signatures::agent::verify_agent_genesis_birth(&state.pcr_genesis_event)
        .map_err(signature)?;
    if genesis.object.purpose != RealmPurpose::AgentControl
        || genesis.object.security_class != arkret_wire::SecurityClass::HighAssurance
        || genesis.object.initial_history_access != arkret_wire::HistoryAccess::SinceJoin
        || genesis.object.founding_device_descriptor.is_some()
        || genesis.object.governance_station_id != account.station_id
        || genesis
            .object
            .initial_resolution
            .as_ref()
            .and_then(|r| arkret_wire::project_did_to_core_id(&r.did).ok())
            .as_ref()
            != Some(&account.principal_id)
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "PCR genesis identity differs from Agent",
        ));
    }
    AgentKeyAuthorizePayload::try_from(&state.key_authorization_event)
        .map_err(|e| rejected(ErrorCode::SchemaViolation, &e.to_string()))?;
    let controller = AccountId::new(
        state.authorization.controller_principal_id.clone(),
        account.station_id.clone(),
    );
    for original in [&state.pcr_genesis_event, &state.key_authorization_event] {
        if original.actor_id.as_account_id() != Some(account)
            || original
                .executed_by
                .as_ref()
                .and_then(arkret_wire::ActorId::as_account_id)
                != Some(&controller)
        {
            return Err(rejected(
                ErrorCode::SignatureInvalid,
                "Agent PCR control producer is not the exact executing controller",
            ));
        }
        validate_controller_authority(original, &state.pcr_genesis_event)?;
    }
    let arkret_wire::CurrentState::Value { value, .. } = &state.key_state_witness.current_state;
    let entries = value
        .get("authorizations")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            rejected(
                ErrorCode::SchemaViolation,
                "key result has no authorization set",
            )
        })?;
    if value.as_object().is_none_or(|o| o.len() != 1) {
        return Err(rejected(
            ErrorCode::SchemaViolation,
            "key result is not a closed authorization set",
        ));
    }
    let mut previous = None;
    for entry in entries {
        let tag = entry
            .get("tag_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| rejected(ErrorCode::SchemaViolation, "authorization dot has no tag"))?;
        let dot: arkret_models_kernel::exact_current_state::CanonicalEventDot =
            serde_json::from_value(serde_json::Value::String(tag.to_owned()))?;
        if entry.as_object().is_none_or(|o| o.len() != 2)
            || previous.as_ref().is_some_and(|prior| prior >= &dot)
        {
            return Err(rejected(
                ErrorCode::SchemaViolation,
                "authorization dots are malformed or duplicated",
            ));
        }
        previous = Some(dot);
        let payload = entry.get("value").cloned().ok_or_else(|| {
            rejected(ErrorCode::SchemaViolation, "authorization dot has no value")
        })?;
        let (agent_id, key_id) = if payload.get("verification_method").is_some() {
            let payload: AgentKeyAuthorizePayload = serde_json::from_value(payload)?;
            (payload.agent_id, payload.key_id)
        } else {
            let payload: AgentKeyRevokePayload = serde_json::from_value(payload)?;
            (payload.agent_id, payload.key_id)
        };
        if agent_id != state.agent_id
            || key_id.as_str() != state.authorization.agent_key_id.as_str()
        {
            return Err(rejected(
                ErrorCode::SignatureInvalid,
                "authorization result contains another key locator",
            ));
        }
    }
    let status = state
        .agent_lifecycle_witness
        .accepted_status_event
        .as_ref()
        .unwrap_or(&state.pcr_genesis_event);
    if status.kind != arkret_wire::EventKind::RealmCreate {
        validate_controller_authority(status, &state.pcr_genesis_event)?;
        let value = serde_json::to_value(&status.payload)?;
        let (transition, previous, changed) = match status.kind {
            arkret_wire::EventKind::AgentPause => {
                let p: arkret_models_collaboration::events_payloads::agent::AgentPausePayload =
                    serde_json::from_value(value)?;
                (p.transition, p.expected_status, p.status_changed_at)
            }
            arkret_wire::EventKind::AgentResume => {
                let p: arkret_models_collaboration::events_payloads::agent::AgentResumePayload =
                    serde_json::from_value(value)?;
                (p.transition, p.expected_status, p.status_changed_at)
            }
            arkret_wire::EventKind::AgentDeactivate => {
                let p: arkret_models_collaboration::events_payloads::agent::AgentDeactivatePayload =
                    serde_json::from_value(value)?;
                (p.transition, p.expected_status, p.status_changed_at)
            }
            _ => {
                return Err(rejected(
                    ErrorCode::SchemaViolation,
                    "invalid lifecycle provenance kind",
                ));
            }
        };
        let valid = match status.kind {
            arkret_wire::EventKind::AgentPause => transition == "pause" && previous == "active",
            arkret_wire::EventKind::AgentResume => transition == "resume" && previous == "paused",
            _ => transition == "deactivate" && matches!(previous.as_str(), "active" | "paused"),
        };
        if !valid
            || changed != status.created_at
            || status.actor_id.as_account_id() != Some(account)
            || status.actual_signer().as_account_id()
                != Some(&AccountId::new(
                    state.authorization.controller_principal_id.clone(),
                    account.station_id.clone(),
                ))
        {
            return Err(rejected(
                ErrorCode::SignatureInvalid,
                "lifecycle provenance differs from controller transition",
            ));
        }
    }
    Ok(())
}

fn validate_controller_authority(event: &Event, genesis: &Event) -> Result<()> {
    let expected = if event.kind == arkret_wire::EventKind::RealmCreate {
        arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF
    } else {
        genesis.event_id.as_str()
    };
    if event.authorization_ref.as_deref() != Some(expected)
        || event.applet_id.is_some()
        || event.actor_id != genesis.actor_id
        || event.executed_by != genesis.executed_by
        || event.require_realm_id()? != arkret_wire::RealmId::from_event_id(&genesis.event_id)
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "Agent control Event differs from accepted PCR genesis",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
