//! Authenticated Contact current operations, original grants and exact closures.
//!
//! This module authenticates original Contact carriers, exact bilateral round
//! origins and bounded source-certified current at an actual observation. Source
//! confirmation and holder signatures are separate evidence. Consumers still
//! retain fixed first identity and ordinary-history closures before
//! publication; this adapter does not grant runtime or session capabilities.

use arkret_canonical::{DigestSuite, Timestamp};
use arkret_models_collaboration::contact_operations::{
    ContactCurrentMaterial, ContactCurrentProof, ContactInitialIdentity, ContactOperationEvidence,
    ContactPeer, ContactProducerSigner, ContactRoundBasis, ContactRoundEvidenceBundle,
    ContactScope, PeerContactSubmitRequestBody, RequestAcceptanceReceipt,
};
use arkret_models_collaboration::events_payloads::contact::ContactRequestedPayload;
use arkret_models_identity::W3cDidDocument;
use arkret_wire::{DetachedObjectSignature, DidCoreId, Event, EventId, EventKind, Hash};

use crate::{AuthorityDidHistoryResolver, DidVerificationRelationship};

#[derive(Debug, thiserror::Error)]
pub enum ContactAuthorizationError {
    #[error("Contact historical material is unavailable: {0}")]
    MissingMaterial(String),
    #[error("invalid Contact directional evidence: {0}")]
    InvalidEvidence(String),
    #[error("Contact evidence is not current at the requested observation")]
    NotCurrent,
}

type Result<T> = std::result::Result<T, ContactAuthorizationError>;
fn invalid(error: impl ToString) -> ContactAuthorizationError {
    ContactAuthorizationError::InvalidEvidence(error.to_string())
}

/// An exact open interval, or its authenticated closing transition. Fields are
/// immutable and instances are produced only from verified source evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedContactScopeInterval {
    scope: ContactScope,
    authorization_event_id: EventId,
    generation_event_id: EventId,
    closed_by: Option<EventId>,
}
impl VerifiedContactScopeInterval {
    pub fn scope(&self) -> ContactScope {
        self.scope
    }
    pub fn authorization_event_id(&self) -> &EventId {
        &self.authorization_event_id
    }
    pub fn generation_event_id(&self) -> &EventId {
        &self.generation_event_id
    }
    pub fn closed_by(&self) -> Option<&EventId> {
        self.closed_by.as_ref()
    }
}

/// Non-serializable verified evidence for an independent receiving Station or
/// auditor, not a prerequisite imposed on an ordinary client. Durable restore
/// must retain authenticated evidence and observation provenance; this API does
/// not deserialize a cached allow flag or authenticate a claimed old observation.
#[derive(Clone, Debug)]
pub struct VerifiedContactDirection {
    issuer: ContactPeer,
    peer: ContactPeer,
    round: Hash,
    head: EventId,
    current_from: Timestamp,
    cache_expires_at: Timestamp,
    intervals: Vec<VerifiedContactScopeInterval>,
}
impl VerifiedContactDirection {
    pub fn issuer(&self) -> &ContactPeer {
        &self.issuer
    }
    pub fn peer(&self) -> &ContactPeer {
        &self.peer
    }
    pub fn contact_round_digest(&self) -> &Hash {
        &self.round
    }
    pub fn head_event_id(&self) -> &EventId {
        &self.head
    }
    pub fn intervals(&self) -> &[VerifiedContactScopeInterval] {
        &self.intervals
    }
    /// Scope still open in the authenticated source history. This has no TTL
    /// check: freshness is not revocation. Later verified narrowing/terminal
    /// evidence and ordinary-history cuts must independently fence publication.
    pub fn open_interval(&self, scope: ContactScope) -> Option<&VerifiedContactScopeInterval> {
        self.intervals
            .iter()
            .find(|interval| interval.scope == scope && interval.closed_by.is_none())
    }
    /// Required by current Contact mutations and Direct Conversation founding.
    pub fn require_current_at(&self, at: Timestamp) -> Result<()> {
        if !arkret_wire::ProtocolTimeToleranceScenario::ContactCurrent
            .accepts_at(self.current_from, at)
            || at >= self.cache_expires_at
        {
            return Err(ContactAuthorizationError::NotCurrent);
        }
        Ok(())
    }
}

/// Exact original carrier with independent producer and source authentication.
/// This is evidence of a confirmed Contact command, not a current grant or a
/// complete round. Only authenticated current material derives scope intervals.
#[derive(Clone, Debug)]
pub struct VerifiedContactEvent {
    carrier: PeerContactSubmitRequestBody,
    holder: ContactPeer,
    peer: ContactPeer,
    event_id: EventId,
    kind: EventKind,
    observed_at: Timestamp,
    fence: Option<VerifiedContactTerminalFence>,
}
impl VerifiedContactEvent {
    pub fn carrier(&self) -> &PeerContactSubmitRequestBody {
        &self.carrier
    }
    pub fn holder(&self) -> &ContactPeer {
        &self.holder
    }
    pub fn peer(&self) -> &ContactPeer {
        &self.peer
    }
    pub fn event_id(&self) -> &EventId {
        &self.event_id
    }
    pub fn kind(&self) -> EventKind {
        self.kind.clone()
    }
    pub fn observed_at(&self) -> Timestamp {
        self.observed_at
    }
    pub fn terminal_fence(&self) -> Option<VerifiedContactTerminalFence> {
        self.fence.clone()
    }
}

/// A source-confirmed, holder-signed whole-round tombstone. It can fence an
/// opposite direction without inventing a new local lineage revision.
#[derive(Clone, Debug)]
pub struct VerifiedContactTerminalFence {
    round: Hash,
    holder: ContactPeer,
    peer: ContactPeer,
    event_id: EventId,
}
impl VerifiedContactTerminalFence {
    pub fn holder(&self) -> &ContactPeer {
        &self.holder
    }
    pub fn peer(&self) -> &ContactPeer {
        &self.peer
    }
    pub fn event_id(&self) -> &EventId {
        &self.event_id
    }
    pub fn contact_round_digest(&self) -> &Hash {
        &self.round
    }
}

fn payload<T: serde::de::DeserializeOwned>(event: &Event) -> Result<T> {
    serde_json::from_value(serde_json::to_value(&event.payload).map_err(invalid)?).map_err(invalid)
}

/// Public Agent identity authenticated from its complete native DID history.
/// This proves the exact Contact actor/controller/PCR binding at the Event's
/// historical identity point; command authorization still belongs to admission.
#[derive(Clone, Debug)]
pub struct VerifiedContactAgentIdentity {
    did: arkret_wire::Did,
    event_id: EventId,
}
impl VerifiedContactAgentIdentity {
    pub fn did(&self) -> &arkret_wire::Did {
        &self.did
    }
    pub fn event_id(&self) -> &EventId {
        &self.event_id
    }
}

pub fn verify_contact_agent_identity(
    event: &Event,
    holder: &ContactPeer,
    did: &arkret_wire::Did,
    _resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<VerifiedContactAgentIdentity> {
    if !matches!(holder, ContactPeer::Agent { .. }) {
        return Err(invalid("Contact Agent identity requires an Agent holder"));
    }
    verify_agent_holder_did_only(event, holder, did)?;
    Ok(VerifiedContactAgentIdentity {
        did: did.clone(),
        event_id: event.event_id.clone(),
    })
}

fn verify_agent_holder_did_only(
    event: &Event,
    holder: &ContactPeer,
    did: &arkret_wire::Did,
) -> Result<()> {
    let ContactPeer::Agent {
        actor_id: actor,
        controller_account_id: controller,
    } = holder
    else {
        return Ok(());
    };
    if actor.as_account_id().is_none()
        || actor != &event.actor_id
        || event.scope_ref.as_realm_scope().is_none()
        || actor.fixed_route_service_id() != Some(&controller.station_id)
        || event
            .executed_by
            .as_ref()
            .is_some_and(|executor| executor != &arkret_wire::ActorId::account(controller.clone()))
    {
        return Err(invalid(
            "Agent holder, source Station and controller do not form the exact accepted account pair",
        ));
    }
    crate::contact_producer_identity::decode_ed25519_did_key_birth_pubkey(did).map_err(invalid)?;
    if did.method() != "key"
        || Some(&arkret_wire::project_did_to_core_id(did).map_err(invalid)?)
            != actor.signing_principal_id()
    {
        return Err(invalid(
            "Agent birth did:key does not bind the expected full account principal",
        ));
    }
    if event.executed_by.is_some() {
        let reference = event
            .authorization_ref
            .as_ref()
            .ok_or_else(|| invalid("controller Contact Event omits authorization_ref"))?;
        if EventId::new(reference.as_str()).is_err()
            && arkret_wire::GrantId::new(reference.as_str()).is_err()
        {
            return Err(invalid(
                "controller Contact authorization_ref must be an EventId or GrantId",
            ));
        }
    }
    Ok(())
}

/// Check an exact historical Contact Event against its source-frozen producer.
///
/// Call only after authenticating the source Station signature over this Event
/// and descriptor. This does not authorize new operations or resolve live keys.
pub fn verify_contact_event_producer(
    event: &Event,
    holder: &ContactPeer,
    signer: &ContactProducerSigner,
    suite: DigestSuite,
) -> Result<()> {
    signer.validate_for_event(event, holder).map_err(invalid)?;
    if event.actor_id.fixed_route_service_id() != Some(holder.delivery_station_id()) {
        return Err(invalid(
            "Event actor differs from the expected complete Contact holder account",
        ));
    }
    if matches!(holder, ContactPeer::Agent { .. }) {
        crate::contact_producer_identity::validate_agent_contact_birth_identity(
            event, holder, signer,
        )
        .map_err(invalid)?;
    }
    event
        .validate_for_contact_history_structural()
        .map_err(invalid)?;
    arkret_schema::validate_event_wire_schema(event).map_err(invalid)?;
    event
        .verify_event_id_matches_content_with_digest_suite(suite)
        .map_err(invalid)?;
    let Some(proof) = event.producer_proof.as_ref() else {
        return Err(invalid("Contact requires producer_proof"));
    };
    proof.validate_production().map_err(invalid)?;
    // Ordinary Contact Events do not inherit a native atomic unit's shared
    // authoring checkpoint. The source descriptor binds the exact method/key;
    // the original proof independently binds its own signing timestamp.
    if &proof.verification_method != signer.verification_method() {
        return Err(invalid(
            "producer method differs from the source-authenticated exact Event",
        ));
    }
    let producer = event.executed_by.as_ref().unwrap_or(&event.actor_id);
    match holder {
        ContactPeer::Human { .. } if event.executed_by.is_some() => {
            return Err(invalid(
                "human Contact Event cannot have a delegated executor",
            ));
        }
        ContactPeer::Agent {
            controller_account_id,
            ..
        } if event.executed_by.is_some()
            && producer != &arkret_wire::ActorId::account(controller_account_id.clone()) =>
        {
            return Err(invalid(
                "Agent executor is not its exact controller account",
            ));
        }
        _ => {}
    }
    let did =
        crate::verification_method_did(signer.verification_method().as_str()).map_err(invalid)?;
    if Some(&arkret_wire::project_did_to_core_id(&did).map_err(invalid)?)
        != producer.signing_principal_id()
    {
        return Err(invalid(
            "source-projected method does not belong to the actual Event producer",
        ));
    }
    let key = arkret_signatures::proof::PublicKeyMaterial::Ed25519Raw {
        bytes: signer.public_key_bytes().map_err(invalid)?.to_vec(),
    };
    let bytes = arkret_canonical::canonical_json_bytes(&event.digest_payload().map_err(invalid)?)
        .map_err(invalid)?;
    arkret_signatures::proof::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &bytes,
        &event.actor_id,
        &key,
        suite,
    )
    .map_err(invalid)
}

fn verify_request_receipt(
    receipt: &RequestAcceptanceReceipt,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<()> {
    receipt.validate_shape().map_err(invalid)?;
    if receipt.core.issuer_id != *receipt.core.holder.delivery_station_id() {
        return Err(invalid(
            "request receipt source differs from the holder authority",
        ));
    }
    verify_source_signature_at(
        receipt.core.holder.delivery_station_id(),
        &receipt.signature,
        &arkret_signatures::contact_receipt::contact_request_acceptance_receipt_signing_bytes(
            receipt,
        )
        .map_err(invalid)?,
        receipt.core.accepted_at,
        resolver,
    )
}

fn verify_current_identity(
    proof: &ContactCurrentProof,
    holder: &ContactPeer,
    peer: &ContactPeer,
    round: Option<&Hash>,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<()> {
    proof.validate_shape().map_err(invalid)?;
    if proof.holder != *holder
        || proof.peer != *peer
        || proof.contact_round_digest.as_ref() != round
        || !arkret_wire::ProtocolTimeToleranceScenario::ContactCurrent
            .accepts_at(proof.issued_at, observed_at)
        || !arkret_wire::ProtocolTimeToleranceScenario::ContactCurrent
            .accepts_lifetime(proof.issued_at, proof.cache_expires_at)
    {
        return Err(invalid(
            "current proof does not bind the exact direction and observation",
        ));
    }
    verify_source_signature_at(
        holder.delivery_station_id(),
        &proof.signature,
        &proof.canonical_signing_bytes().map_err(invalid)?,
        proof.issued_at,
        resolver,
    )
}

/// Authenticate original holder intent and its exact source confirmation.
/// This returns no current authorization and does not re-admit cached facts.
pub fn authenticate_contact_event_carrier(
    carrier: &PeerContactSubmitRequestBody,
    expected_holder: &ContactPeer,
    suite: DigestSuite,
    observed_at: Timestamp,
    resolver: &dyn AuthorityDidHistoryResolver,
) -> Result<VerifiedContactEvent> {
    let operation = contact_carrier_operation(carrier)?;
    if operation.holder() != expected_holder {
        return Err(invalid(
            "carrier holder differs from expected exact participant",
        ));
    }
    verify_original_operation(&operation, suite, observed_at, resolver)?;
    if let PeerContactSubmitRequestBody::Request {
        introduction_evidence,
        ..
    } = carrier
    {
        let request: ContactRequestedPayload = payload(operation.event())?;
        let digest = Hash::new(
            arkret_canonical::domain_prefixed_canonical_sha256(
                arkret_wire::DomainSeparationId::CONTACT_INTRODUCTION_EVIDENCE_V1,
                introduction_evidence,
            )
            .map_err(invalid)?,
        )
        .map_err(invalid)?;
        if digest != request.introduction_evidence_digest {
            return Err(invalid("introduction evidence differs from signed digest"));
        }
    }
    let (address, current) = match carrier {
        PeerContactSubmitRequestBody::Request {
            contact_address,
            current_proof,
            ..
        }
        | PeerContactSubmitRequestBody::Response {
            contact_address,
            current_proof,
            ..
        } => (contact_address, current_proof.as_ref()),
        PeerContactSubmitRequestBody::Reject {
            contact_address, ..
        } => (contact_address, None),
        PeerContactSubmitRequestBody::ScopeUpdate {
            contact_address,
            current_proof,
            ..
        }
        | PeerContactSubmitRequestBody::Tombstone {
            contact_address,
            current_proof,
            ..
        } => (contact_address, Some(current_proof)),
        _ => return Err(invalid("not an original Contact carrier")),
    };
    address.validate_shape().map_err(invalid)?;
    if &address.recipient != operation.peer() {
        return Err(invalid("carrier address differs from exact signed peer"));
    }
    if let Some(proof) = current {
        verify_current_identity(
            proof,
            operation.holder(),
            operation.peer(),
            proof.contact_round_digest.as_ref(),
            observed_at,
            resolver,
        )?;
        if proof.trust_domain_id != *operation.trust_domain_id()
            || proof.revision < operation.revision()
            || (proof.revision == operation.revision()
                && proof.head_event_ref != operation.event().event_id)
        {
            return Err(invalid(
                "carrier current predates or changes exact original operation",
            ));
        }
    }
    let fence = match &operation {
        ContactOperationEvidence::Tombstone {
            signed_event,
            lineage,
        } => Some(VerifiedContactTerminalFence {
            round: lineage
                .contact_round_digest
                .clone()
                .ok_or_else(|| invalid("tombstone round missing"))?,
            holder: operation.holder().clone(),
            peer: operation.peer().clone(),
            event_id: signed_event.event_id.clone(),
        }),
        _ => None,
    };
    Ok(VerifiedContactEvent {
        carrier: carrier.clone(),
        holder: operation.holder().clone(),
        peer: operation.peer().clone(),
        event_id: operation.event().event_id.clone(),
        kind: operation.event().kind.clone(),
        observed_at,
        fence,
    })
}

#[cfg(test)]
mod tests;

mod carrier;
pub use carrier::*;
