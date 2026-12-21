//! Structural invariants shared by source writers and authenticated consumers.
//! These checks never substitute for holder or historical source verification.
use std::collections::BTreeSet;

use arkret_wire::{EventKind, TrustDomainId, WireError};

use super::*;

fn invalid(message: &str) -> WireError {
    WireError::Protocol(message.to_owned())
}
pub fn validate_contact_operation_version(
    revision: u64,
    predecessor: Option<&EventId>,
) -> arkret_wire::Result<()> {
    if revision == 0 || revision > 9_007_199_254_740_991 || (revision == 1) == predecessor.is_some()
    {
        return Err(invalid(
            "invalid Contact lifetime operation revision/predecessor",
        ));
    }
    Ok(())
}
impl ContactRoundBasis {
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        self.contact_round.validate_canonical_order()?;
        if self.contact_round.compute_id()? != self.contact_round_id {
            return Err(invalid("Contact round digest differs from its core"));
        }
        let pair = contact_round_participants(&self.contact_round);
        let mut holders = BTreeSet::new();
        for receipt in &self.request_receipts {
            receipt.validate_shape()?;
            if !pair.contains(&receipt.core.holder.contact_actor_id())
                || !pair.contains(&receipt.core.peer.contact_actor_id())
                || !holders.insert(receipt.core.holder.contact_actor_id())
            {
                return Err(invalid(
                    "Contact round request directions differ from exact pair",
                ));
            }
        }
        match &self.contact_round {
            ContactRound::Normal {
                request_event_ref,
                request_acceptance_receipt_digest,
                ..
            } => {
                let [request] = self.request_receipts.as_slice() else {
                    return Err(invalid("normal round requires one request"));
                };
                let response = self
                    .normal_response_receipt
                    .as_ref()
                    .ok_or_else(|| invalid("normal response confirmation missing"))?;
                if self.glare_concurrency_attestations.is_some()
                    || &request.core.request_event_ref != request_event_ref
                    || &request.computed_receipt_digest()? != request_acceptance_receipt_digest
                    || response.request_receipt != *request
                    || response.contact_round_id != self.contact_round_id
                    || response.trust_domain_id != request.core.trust_domain_id
                    || response.issuer_id != *request.core.peer.delivery_station_id()
                {
                    return Err(invalid("normal Contact source confirmations disagree"));
                }
                validate_contact_operation_version(
                    response.revision,
                    response.predecessor_event_ref.as_ref(),
                )?;
            }
            ContactRound::Glare { requests, .. } => {
                if self.normal_response_receipt.is_some() || self.request_receipts.len() != 2 {
                    return Err(invalid(
                        "glare requires two requests and no normal response",
                    ));
                }
                let attestations = self
                    .glare_concurrency_attestations
                    .as_ref()
                    .ok_or_else(|| invalid("glare needs both durable choices"))?;
                let mut subjects = BTreeSet::new();
                for request in requests {
                    let receipt = self
                        .request_receipts
                        .iter()
                        .find(|r| r.core.request_event_ref == request.request_event_ref)
                        .ok_or_else(|| invalid("glare request confirmation missing"))?;
                    if receipt.computed_receipt_digest()?
                        != request.request_acceptance_receipt_digest
                    {
                        return Err(invalid("glare receipt digest mismatch"));
                    }
                }
                let digests = [
                    requests[0].request_acceptance_receipt_digest.clone(),
                    requests[1].request_acceptance_receipt_digest.clone(),
                ];
                for attestation in attestations {
                    attestation.validate_slot_commitment()?;
                    let receipt = self
                        .request_receipts
                        .iter()
                        .find(|r| r.core.holder.contact_actor_id() == attestation.subject_id)
                        .ok_or_else(|| invalid("glare subject mismatch"))?;
                    if !subjects.insert(attestation.subject_id.clone())
                        || attestation.peer_id != receipt.core.peer.contact_actor_id()
                        || attestation.issuer_id != receipt.core.issuer_id
                        || attestation.trust_domain_id != receipt.core.trust_domain_id
                        || attestation.initial_contact_round_id
                            != receipt.core.initial_contact_round_id
                        || attestation.contact_round_id != self.contact_round_id
                        || attestation.request_event_ref != receipt.core.request_event_ref
                        || attestation.revision != receipt.core.revision
                        || attestation.request_receipt_digests != digests
                    {
                        return Err(invalid(
                            "glare choice does not bind the canonical exact requests",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}
impl ContactInitialIdentity {
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        self.round.validate_shape()?;
        if self.events.is_empty()
            || self.events.len() > 3
            || self.round.request_receipts.iter().any(|r| {
                r.core.trust_domain_id != self.trust_domain_id
                    || r.core.initial_contact_round_id.is_some()
            })
        {
            return Err(invalid("fixed first identity is not a first establishment"));
        }
        validate_round_events(&self.round, &self.events)?;
        Ok(())
    }
}
fn validate_round_events(basis: &ContactRoundBasis, events: &[Event]) -> arkret_wire::Result<()> {
    let mut expected: BTreeSet<EventId> = basis
        .request_receipts
        .iter()
        .map(|r| r.core.request_event_ref.clone())
        .collect();
    if let Some(response) = &basis.normal_response_receipt {
        expected.insert(response.response_event_ref.clone());
    }
    let actual: BTreeSet<EventId> = events.iter().map(|event| event.event_id.clone()).collect();
    if actual != expected || actual.len() != events.len() {
        return Err(invalid(
            "round must preserve exactly its original signed Events",
        ));
    }
    Ok(())
}
impl ContactRoundEvidenceBundle {
    pub fn basis(&self) -> ContactRoundBasis {
        ContactRoundBasis {
            contact_round_id: self.contact_round_id.clone(),
            contact_round: self.contact_round.clone(),
            request_receipts: self.request_receipts.clone(),
            normal_response_receipt: self.normal_response_receipt.clone(),
            glare_concurrency_attestations: self.glare_concurrency_attestations.clone(),
        }
    }
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        let basis = self.basis();
        basis.validate_shape()?;
        self.initial_identity.validate_shape()?;
        validate_round_events(&basis, &self.round_events)?;
        if contact_round_participants(&basis.contact_round)
            != contact_round_participants(&self.initial_identity.round.contact_round)
            || self.scope_grants.len() > 10
            || self.current_proofs.len() != 2
        {
            return Err(invalid("Contact current bundle pair or bounds mismatch"));
        }
        validate_contact_evidence_directions(self)?;
        for proof in &self.current_proofs {
            proof.validate_shape()?;
            if proof.trust_domain_id != self.initial_identity.trust_domain_id
                || proof.initial_contact_round_id.as_ref()
                    != Some(&self.initial_identity.round.contact_round_id)
                || proof.contact_round_id.as_ref() != Some(&self.contact_round_id)
            {
                return Err(invalid("current bundle fixed identity/round mismatch"));
            }
            let head = self
                .current_operations
                .iter()
                .find(|op| op.event().event_id == proof.head_event_ref)
                .ok_or_else(|| invalid("current head original operation missing"))?;
            validate_head(proof, head)?;
            validate_scope_grants(proof, &self.scope_grants)?;
            validate_current_intent(proof, head, Some(&basis), &self.scope_grants)?;
        }
        Ok(())
    }
}
impl ContactOperationEvidence {
    pub fn event(&self) -> &Event {
        match self {
            Self::Request { signed_event, .. }
            | Self::Response { signed_event, .. }
            | Self::Reject { signed_event, .. }
            | Self::ScopeUpdate { signed_event, .. }
            | Self::Tombstone { signed_event, .. } => signed_event,
        }
    }
    pub fn holder(&self) -> &ContactPeer {
        match self {
            Self::Request {
                request_receipt, ..
            } => &request_receipt.core.holder,
            Self::Response {
                response_receipt, ..
            } => &response_receipt.request_receipt.core.peer,
            Self::Reject { reject_receipt, .. } => &reject_receipt.request_receipt.core.peer,
            Self::ScopeUpdate { lineage, .. } | Self::Tombstone { lineage, .. } => &lineage.issuer,
        }
    }
    pub fn peer(&self) -> &ContactPeer {
        match self {
            Self::Request {
                request_receipt, ..
            } => &request_receipt.core.peer,
            Self::Response {
                response_receipt, ..
            } => &response_receipt.request_receipt.core.holder,
            Self::Reject { reject_receipt, .. } => &reject_receipt.request_receipt.core.holder,
            Self::ScopeUpdate { lineage, .. } | Self::Tombstone { lineage, .. } => &lineage.peer,
        }
    }
    pub fn trust_domain_id(&self) -> &TrustDomainId {
        match self {
            Self::Request {
                request_receipt, ..
            } => &request_receipt.core.trust_domain_id,
            Self::Response {
                response_receipt, ..
            } => &response_receipt.trust_domain_id,
            Self::Reject { reject_receipt, .. } => &reject_receipt.trust_domain_id,
            Self::ScopeUpdate { lineage, .. } | Self::Tombstone { lineage, .. } => {
                &lineage.trust_domain_id
            }
        }
    }
    pub fn initial_contact_round_id(&self) -> Option<&Hash> {
        match self {
            Self::Request {
                request_receipt, ..
            } => request_receipt.core.initial_contact_round_id.as_ref(),
            Self::Response {
                response_receipt, ..
            } => response_receipt.initial_contact_round_id.as_ref(),
            Self::Reject { reject_receipt, .. } => reject_receipt.initial_contact_round_id.as_ref(),
            Self::ScopeUpdate { lineage, .. } | Self::Tombstone { lineage, .. } => {
                lineage.initial_contact_round_id.as_ref()
            }
        }
    }
    pub fn revision(&self) -> u64 {
        match self {
            Self::Request {
                request_receipt, ..
            } => request_receipt.core.revision,
            Self::Response {
                response_receipt, ..
            } => response_receipt.revision,
            Self::Reject { reject_receipt, .. } => reject_receipt.revision,
            Self::ScopeUpdate { lineage, .. } | Self::Tombstone { lineage, .. } => lineage.revision,
        }
    }
    pub fn predecessor_event_ref(&self) -> Option<&EventId> {
        match self {
            Self::Request {
                request_receipt, ..
            } => request_receipt.core.predecessor_event_ref.as_ref(),
            Self::Response {
                response_receipt, ..
            } => response_receipt.predecessor_event_ref.as_ref(),
            Self::Reject { reject_receipt, .. } => reject_receipt.predecessor_event_ref.as_ref(),
            Self::ScopeUpdate { lineage, .. } | Self::Tombstone { lineage, .. } => {
                lineage.predecessor_event_ref.as_ref()
            }
        }
    }
    pub fn producer_signer(&self) -> &ContactProducerSigner {
        match self {
            Self::Request {
                request_receipt, ..
            } => &request_receipt.core.producer_signer,
            Self::Response {
                response_receipt, ..
            } => &response_receipt.producer_signer,
            Self::Reject { reject_receipt, .. } => &reject_receipt.producer_signer,
            Self::ScopeUpdate { lineage, .. } | Self::Tombstone { lineage, .. } => {
                &lineage.producer_signer
            }
        }
    }
    pub fn source_signature(&self) -> &DetachedObjectSignature {
        match self {
            Self::Request {
                request_receipt, ..
            } => &request_receipt.signature,
            Self::Response {
                response_receipt, ..
            } => &response_receipt.signature,
            Self::Reject { reject_receipt, .. } => &reject_receipt.signature,
            Self::ScopeUpdate { lineage, .. } | Self::Tombstone { lineage, .. } => {
                &lineage.signature
            }
        }
    }
    pub fn accepted_at(&self) -> Timestamp {
        match self {
            Self::Request {
                request_receipt, ..
            } => request_receipt.core.accepted_at,
            Self::Response {
                response_receipt, ..
            } => response_receipt.accepted_at,
            Self::Reject { reject_receipt, .. } => reject_receipt.accepted_at,
            Self::ScopeUpdate { lineage, .. } | Self::Tombstone { lineage, .. } => {
                lineage.accepted_at
            }
        }
    }
    /// Receipts retain the business acceptance key; lineage uses its actual
    /// issuance authority. These cuts can differ after source key rotation.
    pub fn round_closure(&self) -> Option<ContactRoundClosure> {
        match self {
            Self::Tombstone {
                signed_event,
                lineage,
            } => lineage
                .contact_round_id
                .clone()
                .map(|contact_round_id| ContactRoundClosure {
                    contact_round_id,
                    operation: ContactTombstoneEvidence {
                        kind: ContactTombstoneEvidenceKind::Tombstone,
                        signed_event: signed_event.clone(),
                        lineage: lineage.clone(),
                    },
                }),
            _ => None,
        }
    }
    pub fn source_authority_at(&self) -> Timestamp {
        match self {
            Self::ScopeUpdate { .. } | Self::Tombstone { .. } => self.source_signature().created_at,
            _ => self.accepted_at(),
        }
    }
    pub fn source_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        match self {
            Self::Request {
                request_receipt, ..
            } => request_receipt.canonical_signing_bytes(),
            Self::Response {
                response_receipt, ..
            } => response_receipt.canonical_signing_bytes(),
            Self::Reject { reject_receipt, .. } => reject_receipt.canonical_signing_bytes(),
            Self::ScopeUpdate { lineage, .. } | Self::Tombstone { lineage, .. } => {
                lineage.canonical_signing_bytes()
            }
        }
    }
    pub fn granted_scopes(&self) -> arkret_wire::Result<Vec<ContactScope>> {
        let value = serde_json::to_value(&self.event().payload)?;
        match self {
            Self::Reject { .. } | Self::Tombstone { .. } => Ok(Vec::new()),
            _ => serde_json::from_value(
                value
                    .get("granted_to_peer_scopes")
                    .cloned()
                    .ok_or_else(|| invalid("Contact grant scopes absent"))?,
            )
            .map_err(Into::into),
        }
    }
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        let expected = match self {
            Self::Request { .. } => EventKind::ContactRequested,
            Self::Response { .. } => EventKind::ContactAccepted,
            Self::Reject { .. } => EventKind::ContactRejected,
            Self::ScopeUpdate { .. } => EventKind::ContactScopeUpdate,
            Self::Tombstone { .. } => EventKind::ContactTombstone,
        };
        if self.event().kind != expected
            || self.event().actor_id != self.holder().contact_actor_id()
            || self.holder() == self.peer()
            || self.accepted_at() < self.event().created_at
        {
            return Err(invalid(
                "Contact original operation branch/holder/confirmation mismatch",
            ));
        }
        validate_contact_operation_version(self.revision(), self.predecessor_event_ref())?;
        self.producer_signer()
            .validate_for_event(self.event(), self.holder())?;
        let value = serde_json::to_value(&self.event().payload)?;
        match self {
            Self::Request { .. } => {
                let _: crate::events_payloads::contact::ContactRequestedPayload =
                    serde_json::from_value(value.clone())?;
            }
            Self::ScopeUpdate { .. } => {
                let _: ContactScopeUpdatePayload = serde_json::from_value(value.clone())?;
            }
            Self::Tombstone { .. } => {
                let _: crate::events_payloads::contact::ContactTombstonedPayload =
                    serde_json::from_value(value.clone())?;
            }
            _ => {}
        }
        let scopes = self.granted_scopes()?;
        if scopes.len() > 5 || scopes.iter().collect::<BTreeSet<_>>().len() != scopes.len() {
            return Err(invalid("Contact scopes exceed the closed unique scope set"));
        }

        for (key, expected) in [
            (
                "trust_domain_id",
                serde_json::to_value(self.trust_domain_id())?,
            ),
            ("peer", serde_json::to_value(self.peer())?),
            ("revision", serde_json::to_value(self.revision())?),
        ] {
            if value.get(key) != Some(&expected) {
                return Err(invalid("Contact payload/source cursor mismatch"));
            }
        }
        if value.get("initial_contact_round_id").cloned()
            != self
                .initial_contact_round_id()
                .map(serde_json::to_value)
                .transpose()?
            || value.get("predecessor_event_id").cloned()
                != self
                    .predecessor_event_ref()
                    .map(serde_json::to_value)
                    .transpose()?
        {
            return Err(invalid(
                "Contact payload/source predecessor or fixed identity mismatch",
            ));
        }
        match self {
            Self::Request {
                signed_event,
                request_receipt,
            } => {
                request_receipt.validate_shape()?;

                if request_receipt.core.request_event_ref != signed_event.event_id
                    || request_receipt.core.issuer_id != *self.holder().delivery_station_id()
                {
                    return Err(invalid("request confirmation mismatch"));
                }
            }
            Self::Response {
                signed_event,
                response_receipt,
            } => {
                let p: crate::events_payloads::contact::ContactAcceptedPayload =
                    serde_json::from_value(value)?;
                response_receipt.request_receipt.validate_shape()?;
                if response_receipt.trust_domain_id
                    != response_receipt.request_receipt.core.trust_domain_id
                    || response_receipt.initial_contact_round_id
                        != response_receipt
                            .request_receipt
                            .core
                            .initial_contact_round_id
                {
                    return Err(invalid(
                        "nested request changes domain or fixed first identity",
                    ));
                }
                if ContactRound::normal_from_request_receipt(&response_receipt.request_receipt)?
                    .compute_id()?
                    != response_receipt.contact_round_id
                {
                    return Err(invalid(
                        "normal response round does not bind its original request",
                    ));
                }
                if response_receipt.response_event_ref != signed_event.event_id
                    || response_receipt.contact_round_id != p.contact_round_id
                    || response_receipt.issuer_id != *self.holder().delivery_station_id()
                    || p.request_event_ref
                        != response_receipt.request_receipt.core.request_event_ref
                    || p.request_acceptance_receipt_digest
                        != response_receipt.request_receipt.computed_receipt_digest()?
                {
                    return Err(invalid("response confirmation mismatch"));
                }
            }
            Self::Reject {
                signed_event,
                reject_receipt,
            } => {
                let p: crate::events_payloads::contact::ContactRejectedPayload =
                    serde_json::from_value(value)?;
                reject_receipt.request_receipt.validate_shape()?;
                if reject_receipt.trust_domain_id
                    != reject_receipt.request_receipt.core.trust_domain_id
                    || reject_receipt.initial_contact_round_id
                        != reject_receipt.request_receipt.core.initial_contact_round_id
                {
                    return Err(invalid(
                        "nested request changes domain or fixed first identity",
                    ));
                }
                if reject_receipt.reject_event_ref != signed_event.event_id
                    || reject_receipt.issuer_id != *self.holder().delivery_station_id()
                    || p.request_event_ref != reject_receipt.request_receipt.core.request_event_ref
                    || p.request_acceptance_receipt_digest
                        != reject_receipt.request_receipt.computed_receipt_digest()?
                {
                    return Err(invalid("reject confirmation mismatch"));
                }
            }
            Self::ScopeUpdate {
                signed_event,
                lineage,
            }
            | Self::Tombstone {
                signed_event,
                lineage,
            } => {
                if lineage.event_ref != signed_event.event_id
                    || value.get("contact_round_id").cloned()
                        != lineage
                            .contact_round_id
                            .as_ref()
                            .map(serde_json::to_value)
                            .transpose()?
                    || self.granted_scopes()? != lineage.granted_to_peer_scopes
                {
                    return Err(invalid("successor confirmation mismatch"));
                }
            }
        }
        Ok(())
    }
}
impl ContactCurrentProof {
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        if self.holder == self.peer
            || self.issuer_id != *self.holder.delivery_station_id()
            || self.revision == 0
            || self.revision > 9_007_199_254_740_991
            || self.issued_at != self.signature.created_at
            || self.cache_expires_at <= self.issued_at
            || self.scope_instances.len() > 5
            || self
                .scope_instances
                .iter()
                .map(|i| i.contact_scope)
                .collect::<BTreeSet<_>>()
                .len()
                != self.scope_instances.len()
        {
            return Err(invalid(
                "invalid Contact current direction/bounds/freshness",
            ));
        }
        if let Some(closure) = &self.closed_round {
            closure.operation.validate_shape()?;
            let op = closure.operation.operation();
            if op.trust_domain_id() != &self.trust_domain_id
                || op.initial_contact_round_id() != self.initial_contact_round_id.as_ref()
                || !((op.holder() == &self.holder && op.peer() == &self.peer)
                    || (op.holder() == &self.peer && op.peer() == &self.holder))
            {
                return Err(invalid(
                    "current closure changes exact pair, domain or fixed identity",
                ));
            }
        }
        Ok(())
    }
}
impl ContactTombstoneEvidence {
    pub fn operation(&self) -> ContactOperationEvidence {
        ContactOperationEvidence::Tombstone {
            signed_event: self.signed_event.clone(),
            lineage: self.lineage.clone(),
        }
    }
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        self.operation().validate_shape()
    }
}
fn validate_head(
    proof: &ContactCurrentProof,
    head: &ContactOperationEvidence,
) -> arkret_wire::Result<()> {
    head.validate_shape()?;
    if proof.holder != *head.holder()
        || proof.peer != *head.peer()
        || proof.trust_domain_id != *head.trust_domain_id()
        || proof.revision != head.revision()
        || proof.head_event_ref != head.event().event_id
        || head
            .initial_contact_round_id()
            .is_some_and(|root| Some(root) != proof.initial_contact_round_id.as_ref())
    {
        return Err(invalid(
            "current proof differs from its exact original head",
        ));
    }
    Ok(())
}
fn validate_operation_round(
    operation: &ContactOperationEvidence,
    basis: &ContactRoundBasis,
) -> arkret_wire::Result<()> {
    let pair = contact_round_participants(&basis.contact_round);
    let participants = [
        operation.holder().contact_actor_id(),
        operation.peer().contact_actor_id(),
    ];
    if operation.trust_domain_id() != &basis.request_receipts[0].core.trust_domain_id
        || !participants.iter().all(|actor| pair.contains(actor))
    {
        return Err(invalid(
            "current original differs from established pair/domain",
        ));
    }
    let belongs = match operation {
        ContactOperationEvidence::Request {
            request_receipt, ..
        } => basis.request_receipts.contains(request_receipt),
        ContactOperationEvidence::Response {
            response_receipt, ..
        } => basis.normal_response_receipt.as_ref() == Some(response_receipt),
        ContactOperationEvidence::Reject { .. } => false,
        ContactOperationEvidence::ScopeUpdate { lineage, .. }
        | ContactOperationEvidence::Tombstone { lineage, .. } => {
            let root = basis.request_receipts[0]
                .core
                .initial_contact_round_id
                .as_ref()
                .unwrap_or(&basis.contact_round_id);
            let start_version = basis
                .request_receipts
                .iter()
                .find(|r| r.core.holder == *operation.holder())
                .map(|r| r.core.revision)
                .or_else(|| {
                    basis
                        .normal_response_receipt
                        .as_ref()
                        .filter(|r| r.request_receipt.core.peer == *operation.holder())
                        .map(|r| r.revision)
                });
            lineage.contact_round_id.as_ref() == Some(&basis.contact_round_id)
                && lineage.initial_contact_round_id.as_ref() == Some(root)
                && start_version.is_some_and(|v| operation.revision() > v)
        }
    };
    if !belongs {
        return Err(invalid(
            "current original is not an operation in its claimed round",
        ));
    }
    Ok(())
}
fn validate_current_intent(
    proof: &ContactCurrentProof,
    head: &ContactOperationEvidence,
    basis: Option<&ContactRoundBasis>,
    grants: &[ContactOperationEvidence],
) -> arkret_wire::Result<()> {
    if let Some(basis) = basis {
        validate_operation_round(head, basis)?;
        for grant in grants.iter().filter(|g| g.holder() == &proof.holder) {
            validate_operation_round(grant, basis)?;
        }
    }
    let closed = head.round_closure().is_some()
        || proof
            .closed_round
            .as_ref()
            .is_some_and(|c| Some(&c.contact_round_id) == proof.contact_round_id.as_ref());
    let expected: BTreeSet<_> = if basis.is_some() && !closed {
        head.granted_scopes()?.into_iter().collect()
    } else {
        BTreeSet::new()
    };
    let actual: BTreeSet<_> = proof
        .scope_instances
        .iter()
        .map(|i| i.contact_scope)
        .collect();
    if actual != expected {
        return Err(invalid(
            "current scopes contradict the original holder head or closure",
        ));
    }
    Ok(())
}
fn validate_scope_grants(
    proof: &ContactCurrentProof,
    grants: &[ContactOperationEvidence],
) -> arkret_wire::Result<()> {
    for instance in &proof.scope_instances {
        let grant = grants
            .iter()
            .find(|op| op.event().event_id == instance.grant_event_ref)
            .ok_or_else(|| invalid("exact current scope grant missing"))?;
        grant.validate_shape()?;
        if grant.holder() != &proof.holder
            || grant.peer() != &proof.peer
            || grant.trust_domain_id() != &proof.trust_domain_id
            || grant.revision() > proof.revision
            || !grant.granted_scopes()?.contains(&instance.contact_scope)
        {
            return Err(invalid(
                "scope instance is not an original grant in this direction",
            ));
        }
    }
    Ok(())
}
impl ContactCurrentMaterial {
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        self.current_proof.validate_shape()?;
        validate_head(&self.current_proof, &self.head_operation)?;
        if self.scope_grants.len() > 5 || self.historical_intervals.len() > 5 {
            return Err(invalid("Contact current material exceeds object bounds"));
        }
        validate_scope_grants(&self.current_proof, &self.scope_grants)?;
        validate_current_intent(
            &self.current_proof,
            &self.head_operation,
            self.round_evidence.as_ref(),
            &self.scope_grants,
        )?;
        if let Some(initial) = &self.initial_identity {
            initial.validate_shape()?;
            if initial.trust_domain_id != self.current_proof.trust_domain_id
                || Some(&initial.round.contact_round_id)
                    != self.current_proof.initial_contact_round_id.as_ref()
            {
                return Err(invalid("current material fixed identity mismatch"));
            }
        } else if self.current_proof.initial_contact_round_id.is_some() {
            return Err(invalid("fixed first identity missing"));
        }
        if let Some(round) = &self.round_evidence {
            round.validate_shape()?;
            let initial = self
                .initial_identity
                .as_ref()
                .ok_or_else(|| invalid("established current lacks fixed initial originals"))?;
            if contact_round_participants(&round.contact_round)
                != contact_round_participants(&initial.round.contact_round)
                || round.request_receipts[0]
                    .core
                    .initial_contact_round_id
                    .as_ref()
                    .unwrap_or(&round.contact_round_id)
                    != &initial.round.contact_round_id
            {
                return Err(invalid("current round changes fixed first pair or root"));
            }
            validate_round_events(
                round,
                self.round_events
                    .as_deref()
                    .ok_or_else(|| invalid("current round originals missing"))?,
            )?;
            if Some(&round.contact_round_id) != self.current_proof.contact_round_id.as_ref() {
                return Err(invalid("current round basis mismatch"));
            }
        }
        if !self.current_proof.scope_instances.is_empty()
            && (self.round_evidence.is_none() || self.initial_identity.is_none())
        {
            return Err(invalid(
                "live scope lacks fixed identity or established round",
            ));
        }
        for interval in &self.historical_intervals {
            interval.grant.validate_shape()?;
            interval.round.validate_shape()?;
            validate_round_events(&interval.round, &interval.round_events)?;
            if interval.grant.holder() != &self.current_proof.holder
                || interval.grant.peer() != &self.current_proof.peer
                || interval.grant.trust_domain_id() != &self.current_proof.trust_domain_id
                || !interval
                    .grant
                    .granted_scopes()?
                    .contains(&interval.contact_scope)
            {
                return Err(invalid("historical scope origin mismatch"));
            }
            if let Some(close) = &interval.closed_by {
                close.validate_shape()?;
                let same = close.holder() == interval.grant.holder()
                    && close.peer() == interval.grant.peer();
                let opposite = close.holder() == interval.grant.peer()
                    && close.peer() == interval.grant.holder();
                let close_round = serde_json::to_value(&close.event().payload)?
                    .get("contact_round_id")
                    .cloned();
                if close.trust_domain_id() != interval.grant.trust_domain_id()
                    || close_round != Some(serde_json::to_value(&interval.round.contact_round_id)?)
                    || (!same
                        && !(opposite
                            && matches!(close, ContactOperationEvidence::Tombstone { .. })))
                    || (same
                        && (close.revision() <= interval.grant.revision()
                            || close.revision() > self.current_proof.revision))
                    || !matches!(
                        close,
                        ContactOperationEvidence::ScopeUpdate { .. }
                            | ContactOperationEvidence::Tombstone { .. }
                    )
                    || (matches!(close, ContactOperationEvidence::ScopeUpdate { .. })
                        && close.granted_scopes()?.contains(&interval.contact_scope))
                {
                    return Err(invalid(
                        "historical interval has no actual closing operation in its exact round",
                    ));
                }
            }
        }
        Ok(())
    }
}

mod private_state;
pub use private_state::*;
