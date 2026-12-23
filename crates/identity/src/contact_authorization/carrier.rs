use super::*;

pub(super) fn contact_carrier_operation(
    carrier: &PeerContactSubmitRequestBody,
) -> Result<ContactOperationEvidence> {
    Ok(match carrier {
        PeerContactSubmitRequestBody::Request {
            signed_event,
            request_receipt,
            ..
        } => ContactOperationEvidence::Request {
            signed_event: signed_event.clone(),
            request_receipt: request_receipt.clone(),
        },
        PeerContactSubmitRequestBody::Response {
            signed_event,
            response_receipt,
            ..
        } => ContactOperationEvidence::Response {
            signed_event: signed_event.clone(),
            response_receipt: response_receipt.clone(),
        },
        PeerContactSubmitRequestBody::Reject {
            signed_event,
            reject_receipt,
            ..
        } => ContactOperationEvidence::Reject {
            signed_event: signed_event.clone(),
            reject_receipt: reject_receipt.clone(),
        },
        PeerContactSubmitRequestBody::ScopeUpdate {
            signed_event,
            lineage,
            ..
        } => ContactOperationEvidence::ScopeUpdate {
            signed_event: signed_event.clone(),
            lineage: lineage.clone(),
        },
        PeerContactSubmitRequestBody::Tombstone {
            signed_event,
            lineage,
            ..
        } => ContactOperationEvidence::Tombstone {
            signed_event: signed_event.clone(),
            lineage: lineage.clone(),
        },
        _ => return Err(invalid("control request contains no holder operation")),
    })
}

/// Authenticate an original operation without re-admitting its introduction.
/// Original source admission and holder signatures remain independent checks.
pub(super) fn verify_original_operation(
    operation: &ContactOperationEvidence,
    suite: DigestSuite,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<()> {
    operation.validate_shape().map_err(invalid)?;
    if !arkret_wire::ProtocolTimeToleranceScenario::ContactOperation
        .accepts_at(operation.accepted_at(), observed_at)
        || !arkret_wire::ProtocolTimeToleranceScenario::ContactSourceSignature
            .accepts_at(operation.source_signature().created_at, observed_at)
    {
        return Err(invalid("original operation confirmation is in the future"));
    }
    verify_source_signature_at(
        operation.holder().delivery_station_id(),
        operation.source_signature(),
        &operation.source_signing_bytes().map_err(invalid)?,
        operation.source_authority_at(),
        resolver,
    )?;
    verify_contact_event_producer(
        operation.event(),
        operation.holder(),
        operation.producer_signer(),
        suite,
    )?;
    match operation {
        ContactOperationEvidence::Response {
            response_receipt, ..
        } => verify_request_receipt(&response_receipt.request_receipt, resolver)?,
        ContactOperationEvidence::Reject { reject_receipt, .. } => {
            verify_request_receipt(&reject_receipt.request_receipt, resolver)?
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn verify_basis_originals(
    basis: &ContactRoundBasis,
    events: &[Event],
    suite: DigestSuite,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<()> {
    basis.validate_shape().map_err(invalid)?;
    for receipt in &basis.request_receipts {
        let event = events
            .iter()
            .find(|e| e.event_id == receipt.core.request_event_ref)
            .ok_or_else(|| {
                ContactAuthorizationError::MissingMaterial("original round request missing".into())
            })?;
        verify_original_operation(
            &ContactOperationEvidence::Request {
                signed_event: event.clone(),
                request_receipt: receipt.clone(),
            },
            suite,
            observed_at,
            resolver,
        )?;
    }
    if let Some(receipt) = &basis.normal_response_receipt {
        let event = events
            .iter()
            .find(|e| e.event_id == receipt.response_event_ref)
            .ok_or_else(|| {
                ContactAuthorizationError::MissingMaterial("original round accept missing".into())
            })?;
        verify_original_operation(
            &ContactOperationEvidence::Response {
                signed_event: event.clone(),
                response_receipt: receipt.clone(),
            },
            suite,
            observed_at,
            resolver,
        )?;
    }
    if let Some(attestations) = &basis.glare_concurrency_attestations {
        for attestation in attestations {
            if !arkret_wire::ProtocolTimeToleranceScenario::GlareConcurrency
                .accepts_at(attestation.observed_at, observed_at)
                || !arkret_wire::ProtocolTimeToleranceScenario::GlareSignature
                    .accepts_at(attestation.signature.created_at, observed_at)
            {
                return Err(invalid("glare observation is in the future"));
            }
            verify_source_signature_at(
                &attestation.issuer_id,
                &attestation.signature,
                &attestation.canonical_signing_bytes().map_err(invalid)?,
                attestation.observed_at,
                resolver,
            )?;
        }
    }
    Ok(())
}

pub fn verify_contact_initial_identity(
    initial: &ContactInitialIdentity,
    suite: DigestSuite,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<()> {
    initial.validate_shape().map_err(invalid)?;
    verify_basis_originals(
        &initial.round,
        &initial.events,
        suite,
        observed_at,
        resolver,
    )
}

pub(super) fn verify_round_closure(
    closure: &arkret_models_collaboration::contact_operations::ContactRoundClosure,
    holder: &ContactPeer,
    peer: &ContactPeer,
    domain: &arkret_wire::TrustDomainId,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<VerifiedContactTerminalFence> {
    let op = closure.operation.operation();
    verify_original_operation(
        &op,
        op.event()
            .event_id
            .event_digest()
            .digest_suite()
            .map_err(invalid)?,
        observed_at,
        resolver,
    )?;
    if closure.operation.lineage.contact_round_id.as_ref() != Some(&closure.contact_round_id)
        || op.trust_domain_id() != domain
        || !((op.holder() == holder && op.peer() == peer)
            || (op.holder() == peer && op.peer() == holder))
    {
        return Err(invalid(
            "closure does not bind the exact round and direction",
        ));
    }
    Ok(VerifiedContactTerminalFence {
        round: closure.contact_round_id.clone(),
        holder: op.holder().clone(),
        peer: op.peer().clone(),
        event_id: op.event().event_id.clone(),
    })
}

/// Verified bounded response. Consumers retain the original signed control
/// result and install the material atomically with their immutable local root,
/// head conflict checks and known exact-round fences.
#[derive(Clone, Debug)]
pub struct VerifiedContactCurrentMaterial {
    pub(super) material: ContactCurrentMaterial,
    pub(super) direction: Option<VerifiedContactDirection>,
    pub(super) closure: Option<VerifiedContactTerminalFence>,
}

impl VerifiedContactCurrentMaterial {
    pub fn material(&self) -> &ContactCurrentMaterial {
        &self.material
    }
    pub fn direction(&self) -> Option<&VerifiedContactDirection> {
        self.direction.as_ref()
    }
    pub fn closure(&self) -> Option<&VerifiedContactTerminalFence> {
        self.closure.as_ref()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_current_material_inner(
    material: &ContactCurrentMaterial,
    expected_holder: &ContactPeer,
    expected_peer: &ContactPeer,
    expected_domain: &arkret_wire::TrustDomainId,
    suite: DigestSuite,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
    certified_intervals: bool,
) -> Result<VerifiedContactCurrentMaterial> {
    material.validate_shape().map_err(invalid)?;
    if !certified_intervals && !material.historical_intervals.is_empty() {
        return Err(ContactAuthorizationError::MissingMaterial(
            "historical interval boundaries require the exact signed control result".into(),
        ));
    }
    let proof = &material.current_proof;
    if &proof.trust_domain_id != expected_domain {
        return Err(invalid("current domain mismatch"));
    }
    verify_current_identity(
        proof,
        expected_holder,
        expected_peer,
        proof.contact_round_id.as_ref(),
        observed_at,
        resolver,
    )?;
    if observed_at >= proof.cache_expires_at {
        return Err(ContactAuthorizationError::NotCurrent);
    }
    verify_original_operation(&material.head_operation, suite, observed_at, resolver)?;
    for grant in &material.scope_grants {
        verify_original_operation(grant, suite, observed_at, resolver)?;
    }
    if let Some(initial) = &material.initial_identity {
        verify_contact_initial_identity(initial, suite, observed_at, resolver)?;
    }
    if let Some(basis) = &material.round_evidence {
        verify_basis_originals(
            basis,
            material
                .round_events
                .as_deref()
                .ok_or_else(|| invalid("current round originals missing"))?,
            suite,
            observed_at,
            resolver,
        )?;
    }
    let original_closure = material
        .head_operation
        .round_closure()
        .or_else(|| proof.closed_round.as_deref().cloned());
    let closure = original_closure
        .as_ref()
        .map(|close| {
            verify_round_closure(
                close,
                expected_holder,
                expected_peer,
                expected_domain,
                observed_at,
                resolver,
            )
        })
        .transpose()?;
    let mut intervals = Vec::new();
    for instance in &proof.scope_instances {
        let grant = material
            .scope_grants
            .iter()
            .find(|op| op.event().event_id == instance.grant_event_ref)
            .ok_or_else(|| {
                ContactAuthorizationError::MissingMaterial("current grant missing".into())
            })?;
        let closed_by = closure
            .as_ref()
            .filter(|c| Some(&c.round) == proof.contact_round_id.as_ref())
            .map(|c| c.event_id.clone());
        intervals.push(VerifiedContactScopeInterval {
            scope: instance.contact_scope,
            authorization_event_id: grant.event().event_id.clone(),
            generation_event_id: grant.event().event_id.clone(),
            closed_by,
        });
    }
    for interval in &material.historical_intervals {
        verify_original_operation(&interval.grant, suite, observed_at, resolver)?;
        verify_basis_originals(
            &interval.round,
            &interval.round_events,
            suite,
            observed_at,
            resolver,
        )?;
        if let Some(close) = &interval.closed_by {
            verify_original_operation(close, suite, observed_at, resolver)?;
        }
    }
    let direction = proof
        .contact_round_id
        .as_ref()
        .map(|round| VerifiedContactDirection {
            issuer: expected_holder.clone(),
            peer: expected_peer.clone(),
            round: round.clone(),
            head: proof.head_event_ref.clone(),
            current_from: proof.issued_at,
            cache_expires_at: proof.cache_expires_at,
            intervals,
        });
    Ok(VerifiedContactCurrentMaterial {
        material: material.clone(),
        direction,
        closure,
    })
}

pub(super) fn verify_source_signature_at(
    expected_source: &DidCoreId,
    signature: &DetachedObjectSignature,
    bytes: &[u8],
    effective_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<()> {
    let did =
        crate::verification_method_did(signature.verification_method.as_str()).map_err(invalid)?;
    if arkret_wire::project_did_to_core_id(&did).map_err(invalid)? != *expected_source {
        return Err(invalid("signature controller is not the issuer's Station"));
    }
    let history = resolver
        .resolve_complete_history(&did)
        .map_err(|error| ContactAuthorizationError::MissingMaterial(error.to_string()))?;
    if history.did != did {
        return Err(invalid(
            "source history does not bind the exact historical DID",
        ));
    }
    if history.method != DidMethodUri::Webvh || did.method() != "webvh" {
        return Err(ContactAuthorizationError::MissingMaterial(
            "authenticated historical verifier for this DID method is unavailable".to_owned(),
        ));
    }
    if history.native_history == Some(false)
        || history.entries.is_empty()
        || history.has_more
        || history.next_cursor.is_some()
    {
        return Err(ContactAuthorizationError::MissingMaterial(
            "source method history is incomplete".to_owned(),
        ));
    }
    let point =
        arkret_signatures::webvh::validate_webvh_history_at(&did, &history.entries, effective_at)
            .map_err(invalid)?;
    let document: W3cDidDocument = serde_json::from_value(point.document).map_err(invalid)?;
    crate::validate_verification_method_relationship(
        &document,
        &signature.verification_method,
        &did,
        DidVerificationRelationship::AssertionMethod,
    )
    .map_err(invalid)?;
    let key = crate::resolve_verification_method_key_from_document(
        &document,
        signature.verification_method.as_str(),
    )
    .map_err(invalid)?;
    arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
        bytes,
        signature.signature.as_str(),
        &key.public_key,
    )
    .map_err(|_| invalid("source signature is invalid"))?;
    Ok(())
}

/// Full current founding evidence, separate from ordinary message publication.
pub fn verify_contact_founding_bundle(
    bundle: &ContactRoundEvidenceBundle,
    domain: &arkret_wire::TrustDomainId,
    suite: DigestSuite,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<[VerifiedContactDirection; 2]> {
    bundle.validate_shape().map_err(invalid)?;
    let mut directions = Vec::new();
    for proof in &bundle.current_proofs {
        let head = bundle
            .current_operations
            .iter()
            .find(|op| op.holder() == &proof.holder)
            .ok_or_else(|| invalid("founding original head missing"))?;
        let material = ContactCurrentMaterial {
            initial_identity: Some(bundle.initial_identity.clone()),
            round_evidence: Some(bundle.basis()),
            round_events: Some(bundle.round_events.clone()),
            head_operation: head.clone(),
            scope_grants: bundle
                .scope_grants
                .iter()
                .filter(|op| op.holder() == &proof.holder)
                .cloned()
                .collect(),
            historical_intervals: vec![],
            current_proof: proof.clone(),
        };
        let verified = verify_contact_current_material(
            &material,
            &proof.holder,
            &proof.peer,
            domain,
            suite,
            observed_at,
            resolver,
        )?;
        let direction = verified
            .direction
            .ok_or_else(|| invalid("founding Contact round not established"))?;
        direction.require_current_at(observed_at)?;
        if direction
            .open_interval(ContactScope::DirectMessage)
            .is_none()
        {
            return Err(invalid(
                "founding requires both exact direct_message instances",
            ));
        }
        directions.push(direction);
    }
    directions
        .try_into()
        .map_err(|_| invalid("founding requires exactly two directions"))
}

#[allow(clippy::too_many_arguments)]
pub fn verify_contact_current_material(
    material: &ContactCurrentMaterial,
    holder: &ContactPeer,
    peer: &ContactPeer,
    domain: &arkret_wire::TrustDomainId,
    suite: DigestSuite,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<VerifiedContactCurrentMaterial> {
    verify_current_material_inner(
        material,
        holder,
        peer,
        domain,
        suite,
        observed_at,
        resolver,
        false,
    )
}

/// Authenticate exact response ownership and its complete historical boundaries.
pub fn verify_contact_current_refresh_response(
    request: &PeerContactSubmitRequestBody,
    outcome: &arkret_models_collaboration::contact_operations::PeerContactSubmitResponseBody,
    suite: DigestSuite,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<VerifiedContactCurrentMaterial> {
    use arkret_models_collaboration::contact_operations::{
        PeerContactAdmissionAttemptOutcome, PeerContactControlKind,
        PeerContactControlSubmitResponseBody, PeerContactSubmitResponseBody,
        peer_contact_control_result_digest,
    };
    let PeerContactSubmitRequestBody::CurrentRefresh {
        requester,
        trust_domain_id,
        initial_contact_round_id,
        known_revision,
        grant_event_ids,
        contact_address,
        ..
    } = request
    else {
        return Err(invalid("not current_refresh"));
    };
    let PeerContactSubmitResponseBody::Control(
        PeerContactControlSubmitResponseBody::CurrentRefresh {
            status,
            control_receipt,
            material,
        },
    ) = outcome
    else {
        return Err(ContactAuthorizationError::NotCurrent);
    };
    if arkret_canonical::canonical_json_bytes(request)
        .map_err(invalid)?
        .len()
        > 2 * 1024 * 1024
        || arkret_canonical::canonical_json_bytes(outcome)
            .map_err(invalid)?
            .len()
            > 2 * 1024 * 1024
        || grant_event_ids.len() > 5
        || *known_revision > 9_007_199_254_740_991
    {
        return Err(invalid("current recovery exceeds contract budget"));
    }
    let request_digest = Hash::new(arkret_canonical::canonical_sha256(request).map_err(invalid)?)
        .map_err(invalid)?;
    let proof = &material.current_proof;
    let expected_digest = peer_contact_control_result_digest(
        &request_digest,
        PeerContactControlKind::CurrentRefresh,
        None,
        None,
        Some(material),
    )
    .map_err(invalid)?;
    if !matches!(
        status,
        PeerContactAdmissionAttemptOutcome::Accepted
            | PeerContactAdmissionAttemptOutcome::Duplicate
    ) || control_receipt.outcome != *status
        || control_receipt.request_kind != PeerContactControlKind::CurrentRefresh
        || control_receipt.request_digest != request_digest
        || control_receipt.control_material_digest.as_ref() != Some(&expected_digest)
        || control_receipt.issuer_id != *contact_address.recipient.delivery_station_id()
        || control_receipt.recipient_id != control_receipt.issuer_id
        || !arkret_wire::ProtocolTimeToleranceScenario::ContactOperation
            .accepts_at(control_receipt.received_at, observed_at)
        || proof.revision < *known_revision
        || initial_contact_round_id
            .as_ref()
            .is_some_and(|root| Some(root) != proof.initial_contact_round_id.as_ref())
        || material
            .historical_intervals
            .iter()
            .any(|i| !grant_event_ids.contains(&i.grant.event().event_id))
        || grant_event_ids.iter().any(|grant| {
            !material
                .historical_intervals
                .iter()
                .any(|i| &i.grant.event().event_id == grant)
        })
    {
        return Err(invalid(
            "current control response differs from exact request/result/direction",
        ));
    }
    verify_source_signature_at(
        &control_receipt.issuer_id,
        &control_receipt.signature,
        &control_receipt.canonical_signing_bytes().map_err(invalid)?,
        control_receipt.received_at,
        resolver,
    )?;
    verify_current_material_inner(
        material,
        &contact_address.recipient,
        requester,
        trust_domain_id,
        suite,
        observed_at,
        resolver,
        true,
    )
}

pub fn verify_contact_round_closure(
    closure: &arkret_models_collaboration::contact_operations::ContactRoundClosure,
    holder: &ContactPeer,
    peer: &ContactPeer,
    domain: &arkret_wire::TrustDomainId,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<VerifiedContactTerminalFence> {
    verify_round_closure(closure, holder, peer, domain, observed_at, resolver)
}
