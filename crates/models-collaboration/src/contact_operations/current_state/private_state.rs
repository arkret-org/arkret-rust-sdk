use super::*;

/// Private durable projection. It is not a public wire result or Event reducer.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContactPrivateState {
    pub local_glare_attestations: Vec<GlareConcurrencyAttestation>,
    pub observed_closure: Option<Box<ContactRoundClosure>>,
    pub initial_root_floor: Option<Hash>,
    pub observed_scope_update: Option<Box<ContactOperationEvidence>>,
    pub initial_identity: Option<ContactInitialIdentity>,
    pub round_basis: Option<ContactRoundBasis>,
    pub round_events: Vec<Event>,
    pub directions: Vec<ContactDirectionCurrent>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactDirectionCurrent {
    pub head_operation: ContactOperationEvidence,
    pub scope_instances: Vec<ContactScopeInstance>,
    pub scope_grants: Vec<ContactOperationEvidence>,
    pub closed_round: Option<ContactRoundClosure>,
    pub current_proof: Option<ContactCurrentProof>,
}

impl ContactPrivateState {
    pub fn direction(&self, holder: &ContactPeer) -> Option<&ContactDirectionCurrent> {
        self.directions
            .iter()
            .find(|d| d.head_operation.holder() == holder)
    }
    pub fn direction_actor(&self, holder: &ActorId) -> Option<&ContactDirectionCurrent> {
        self.directions
            .iter()
            .find(|d| d.head_operation.holder().contact_actor_id() == *holder)
    }
    pub fn next_operation(
        &self,
        holder: &ContactPeer,
    ) -> arkret_wire::Result<(u64, Option<EventId>)> {
        if self.initial_root_floor.is_some() && self.initial_identity.is_none() {
            return Err(invalid(
                "fixed first identity must be recovered before authoring",
            ));
        }
        self.direction(holder).map_or(Ok((1, None)), |current| {
            Ok((
                current
                    .head_operation
                    .revision()
                    .checked_add(1)
                    .filter(|v| *v <= 9_007_199_254_740_991)
                    .ok_or_else(|| invalid("Contact operation revision exhausted"))?,
                Some(current.head_operation.event().event_id.clone()),
            ))
        })
    }
    /// Record authenticated restrictive facts without advancing a directional
    /// head. The caller atomically persists the observation cursor and indexes
    /// removed exact grant instances before replacing this bounded original.
    pub fn observe_authenticated_operation(
        &mut self,
        operation: &ContactOperationEvidence,
    ) -> arkret_wire::Result<()> {
        operation.validate_shape()?;
        if self.directions.iter().any(|d| {
            operation.trust_domain_id() != d.head_operation.trust_domain_id()
                || !((operation.holder() == d.head_operation.holder()
                    && operation.peer() == d.head_operation.peer())
                    || (operation.holder() == d.head_operation.peer()
                        && operation.peer() == d.head_operation.holder()))
        }) {
            return Err(invalid(
                "observed operation changes full pair or trust domain",
            ));
        }
        let root = operation
            .initial_contact_round_id()
            .cloned()
            .or_else(|| match operation {
                ContactOperationEvidence::Response {
                    response_receipt, ..
                } => Some(response_receipt.contact_round_id.clone()),
                _ => None,
            });
        if let Some(root) = root {
            if self
                .initial_root_floor
                .as_ref()
                .is_some_and(|known| known != &root)
                || self
                    .initial_identity
                    .as_ref()
                    .is_some_and(|known| known.round.contact_round_id != root)
            {
                return Err(invalid(
                    "observed operation changes immutable first identity",
                ));
            }
            self.initial_root_floor = Some(root);
        }
        if let Some(closure) = operation.round_closure() {
            self.close_round(closure)?;
        }
        if matches!(operation, ContactOperationEvidence::ScopeUpdate { .. }) {
            let round = operation.event().payload.get("contact_round_id");
            if self.round_basis.as_ref().is_some_and(|basis| {
                serde_json::to_value(&basis.contact_round_id).ok().as_ref() == round
            }) {
                let scopes = operation.granted_scopes()?;
                if let Some(direction) = self
                    .directions
                    .iter_mut()
                    .find(|d| d.head_operation.holder() == operation.holder())
                {
                    let removed: Vec<_> = direction
                        .scope_grants
                        .iter()
                        .filter(|grant| grant.revision() < operation.revision())
                        .map(|grant| grant.event().event_id.clone())
                        .collect();
                    direction.scope_instances.retain(|i| {
                        scopes.contains(&i.contact_scope) || !removed.contains(&i.grant_event_ref)
                    });
                    direction.scope_grants.retain(|g| {
                        direction
                            .scope_instances
                            .iter()
                            .any(|i| i.grant_event_ref == g.event().event_id)
                    });
                    direction.current_proof = None;
                }
                self.observed_scope_update = Some(Box::new(operation.clone()));
            }
        }
        Ok(())
    }
    /// Source-side exact next operation. Remote revision gaps require a complete
    /// authenticated current response instead of inferring scope continuity.
    pub fn apply_confirmed(
        &mut self,
        operation: ContactOperationEvidence,
    ) -> arkret_wire::Result<()> {
        operation.validate_shape()?;
        let holder = operation.holder().clone();
        let current = self
            .directions
            .iter()
            .position(|d| d.head_operation.holder() == &holder);
        if let Some(index) = current {
            let prior = &self.directions[index].head_operation;
            if operation.revision() == prior.revision() {
                if arkret_canonical::canonical_json_bytes(prior)?
                    != arkret_canonical::canonical_json_bytes(&operation)?
                {
                    return Err(invalid(
                        "same Contact revision names different immutable operation bytes",
                    ));
                }
                return Ok(());
            }
            if operation.revision() < prior.revision() {
                return Ok(());
            }
            if operation.revision() != prior.revision() + 1
                || operation.predecessor_event_ref() != Some(&prior.event().event_id)
            {
                return Err(invalid(
                    "Contact operation gap requires authenticated current recovery",
                ));
            }
        } else if operation.revision() != 1 {
            return Err(invalid(
                "missing Contact direction requires authenticated current recovery",
            ));
        }
        let mut direction = current
            .map(|i| self.directions.remove(i))
            .unwrap_or_else(|| ContactDirectionCurrent {
                head_operation: operation.clone(),
                scope_instances: vec![],
                scope_grants: vec![],
                closed_round: None,
                current_proof: None,
            });
        let scopes = operation.granted_scopes()?;
        let established = self.round_basis.as_ref().is_some_and(|r| {
            self.round_events
                .iter()
                .any(|event| event.event_id == operation.event().event_id)
                || serde_json::to_value(&operation.event().payload)
                    .ok()
                    .and_then(|v| v.get("contact_round_id").cloned())
                    == serde_json::to_value(&r.contact_round_id).ok()
        });
        if established
            && !matches!(
                operation,
                ContactOperationEvidence::Request { .. } | ContactOperationEvidence::Reject { .. }
            )
        {
            direction
                .scope_instances
                .retain(|i| scopes.contains(&i.contact_scope));
            for scope in &scopes {
                if !direction
                    .scope_instances
                    .iter()
                    .any(|i| i.contact_scope == *scope)
                {
                    direction.scope_instances.push(ContactScopeInstance {
                        contact_scope: *scope,
                        grant_event_ref: operation.event().event_id.clone(),
                    });
                }
            }
            direction.scope_instances.sort_by_key(|i| i.contact_scope);
            if direction
                .scope_instances
                .iter()
                .any(|i| i.grant_event_ref == operation.event().event_id)
            {
                direction.scope_grants.push(operation.clone());
            }
            direction.scope_grants.retain(|g| {
                direction
                    .scope_instances
                    .iter()
                    .any(|i| i.grant_event_ref == g.event().event_id)
            });
        } else {
            direction.scope_instances.clear();
            direction.scope_grants.clear();
        }
        direction.head_operation = operation;
        direction.current_proof = None;
        self.directions.push(direction);
        self.directions
            .sort_by_key(|d| d.head_operation.holder().contact_actor_id());
        if self.directions.len() > 2 {
            return Err(invalid(
                "Contact private state contains more than two directions",
            ));
        }
        Ok(())
    }
    pub fn establish(
        &mut self,
        basis: ContactRoundBasis,
        events: Vec<Event>,
    ) -> arkret_wire::Result<()> {
        basis.validate_shape()?;
        validate_round_events(&basis, &events)?;
        if self
            .observed_closure
            .as_ref()
            .is_some_and(|c| c.contact_round_id == basis.contact_round_id)
            || self.directions.iter().any(|d| {
                d.closed_round
                    .as_ref()
                    .is_some_and(|c| c.contact_round_id == basis.contact_round_id)
            })
        {
            return Err(invalid(
                "establishment cannot revive an independently closed exact round",
            ));
        }
        let root = basis.request_receipts[0]
            .core
            .initial_contact_round_id
            .as_ref()
            .unwrap_or(&basis.contact_round_id);
        if self
            .initial_root_floor
            .as_ref()
            .is_some_and(|known| known != root)
        {
            return Err(invalid(
                "establishment changes observed fixed first identity",
            ));
        }
        self.initial_root_floor = Some(root.clone());
        let initial = ContactInitialIdentity {
            trust_domain_id: basis.request_receipts[0].core.trust_domain_id.clone(),
            round: basis.clone(),
            events: events.clone(),
        };
        if let Some(prior) = &self.initial_identity {
            if basis.contact_round_id == prior.round.contact_round_id {
                if prior.round != basis || prior.events != events {
                    return Err(invalid("first establishment originals changed"));
                }
            } else if prior.trust_domain_id != initial.trust_domain_id
                || contact_round_participants(&prior.round.contact_round)
                    != contact_round_participants(&basis.contact_round)
                || basis.request_receipts.iter().any(|r| {
                    r.core.initial_contact_round_id.as_ref() != Some(&prior.round.contact_round_id)
                })
            {
                return Err(invalid(
                    "Contact establishment changes the immutable first identity",
                ));
            }
        } else {
            initial.validate_shape()?;
            self.initial_identity = Some(initial);
        }
        self.round_basis = Some(basis);
        self.round_events = events;
        for direction in &mut self.directions {
            if !self
                .round_events
                .iter()
                .any(|e| e.event_id == direction.head_operation.event().event_id)
            {
                continue;
            }
            let scopes = direction.head_operation.granted_scopes()?;
            direction.scope_instances = scopes
                .into_iter()
                .map(|scope| ContactScopeInstance {
                    contact_scope: scope,
                    grant_event_ref: direction.head_operation.event().event_id.clone(),
                })
                .collect();
            direction.scope_instances.sort_by_key(|i| i.contact_scope);
            direction.scope_grants = if direction.scope_instances.is_empty() {
                vec![]
            } else {
                vec![direction.head_operation.clone()]
            };
        }
        Ok(())
    }
    /// The caller independently authenticates the original closure and persists
    /// its exact round in the durable closure index before dropping old heads.
    pub fn close_round(&mut self, closure: ContactRoundClosure) -> arkret_wire::Result<()> {
        closure.operation.validate_shape()?;
        if closure.operation.lineage.contact_round_id.as_ref() != Some(&closure.contact_round_id) {
            return Err(invalid("closure round differs from original tombstone"));
        }
        let close = closure.operation.operation();
        if self.directions.iter().any(|d| {
            close.trust_domain_id() != d.head_operation.trust_domain_id()
                || !((close.holder() == d.head_operation.holder()
                    && close.peer() == d.head_operation.peer())
                    || (close.holder() == d.head_operation.peer()
                        && close.peer() == d.head_operation.holder()))
        }) {
            return Err(invalid("closure changes full pair or trust domain"));
        }
        if self.initial_identity.as_ref().is_some_and(|initial| {
            close.initial_contact_round_id() != Some(&initial.round.contact_round_id)
        }) {
            return Err(invalid("closure changes fixed first identity"));
        }
        if self
            .initial_root_floor
            .as_ref()
            .is_some_and(|known| close.initial_contact_round_id() != Some(known))
        {
            return Err(invalid("closure changes observed first identity"));
        }
        if let Some(root) = close.initial_contact_round_id() {
            self.initial_root_floor = Some(root.clone());
        }
        self.observed_closure = Some(Box::new(closure.clone()));
        for direction in &mut self.directions {
            let preserve_active = direction.closed_round.as_ref().is_some_and(|known| {
                self.round_basis.as_ref().is_some_and(|r| {
                    known.contact_round_id == r.contact_round_id
                        && closure.contact_round_id != r.contact_round_id
                })
            });
            if !preserve_active {
                direction.closed_round = Some(closure.clone());
            }
            if self
                .round_basis
                .as_ref()
                .is_some_and(|r| r.contact_round_id == closure.contact_round_id)
            {
                direction.scope_instances.clear();
                direction.scope_grants.clear();
                direction.current_proof = None;
            }
        }
        Ok(())
    }
    pub fn install_authenticated_current(
        &mut self,
        material: ContactCurrentMaterial,
    ) -> arkret_wire::Result<()> {
        material.validate_shape()?;
        if let Some(root) = &self.initial_root_floor
            && material
                .initial_identity
                .as_ref()
                .map(|i| &i.round.contact_round_id)
                != Some(root)
        {
            return Err(invalid("current recovery changes observed first identity"));
        }
        if let Some(close) = &self.observed_scope_update
            && close.holder() == material.head_operation.holder()
            && close.event().payload.get("contact_round_id")
                == material
                    .head_operation
                    .event()
                    .payload
                    .get("contact_round_id")
        {
            let retained = close.granted_scopes()?;
            if material.current_proof.scope_instances.iter().any(|i| {
                !retained.contains(&i.contact_scope)
                    && material.scope_grants.iter().any(|g| {
                        g.event().event_id == i.grant_event_ref && g.revision() < close.revision()
                    })
            }) {
                return Err(invalid(
                    "current recovery revives an observed removed grant instance",
                ));
            }
        }
        if let Some(root) = self
            .observed_closure
            .as_ref()
            .and_then(|c| c.operation.lineage.initial_contact_round_id.as_ref())
            && material
                .initial_identity
                .as_ref()
                .map(|i| &i.round.contact_round_id)
                != Some(root)
        {
            return Err(invalid(
                "recovery conflicts with authenticated closed-round first identity",
            ));
        }
        if let Some(initial) = &self.initial_identity
            && material.initial_identity.as_ref() != Some(initial)
        {
            return Err(invalid("current recovery changes immutable first identity"));
        }
        if let Some(closure) = &material.current_proof.closed_round {
            self.close_round((**closure).clone())?;
        }
        let head_closure = material.head_operation.round_closure();
        if let Some(closure) = &head_closure {
            self.close_round(closure.clone())?;
        }
        let holder = material.head_operation.holder();
        if let Some(prior) = self.direction(holder) {
            if prior.head_operation.revision() > material.head_operation.revision() {
                return Ok(());
            }
            if prior.head_operation.revision() == material.head_operation.revision()
                && arkret_canonical::canonical_json_bytes(&prior.head_operation)?
                    != arkret_canonical::canonical_json_bytes(&material.head_operation)?
            {
                return Err(invalid(
                    "same Contact revision carries conflicting operation bytes",
                ));
            }
            if let Some(closure) = &prior.closed_round
                && material.current_proof.contact_round_id.as_ref()
                    == Some(&closure.contact_round_id)
                && !material.current_proof.scope_instances.is_empty()
            {
                return Err(invalid("current response revives a known closed round"));
            }
            if prior.head_operation.revision() == material.head_operation.revision() {
                if prior
                    .current_proof
                    .as_ref()
                    .is_some_and(|p| p.issued_at > material.current_proof.issued_at)
                {
                    return Ok(());
                }
                if self.round_basis.is_some() && material.round_evidence.is_none() {
                    return Ok(());
                }
                if let (Some(old), Some(new)) = (&self.round_basis, &material.round_evidence)
                    && old.contact_round_id != new.contact_round_id
                {
                    return Err(invalid(
                        "same original operation establishes conflicting rounds",
                    ));
                }
            }
        }
        if self.initial_identity.is_none() {
            self.initial_identity = material.initial_identity.clone();
        }
        if let Some(initial) = &self.initial_identity {
            self.initial_root_floor = Some(initial.round.contact_round_id.clone());
        }
        let resets_round = material.round_evidence.is_none()
            && matches!(
                material.head_operation,
                ContactOperationEvidence::Request { .. } | ContactOperationEvidence::Reject { .. }
            );
        let reset_owner = holder.clone();
        self.directions
            .retain(|d| d.head_operation.holder() != holder);
        self.directions.push(ContactDirectionCurrent {
            head_operation: material.head_operation,
            scope_instances: material.current_proof.scope_instances.clone(),
            scope_grants: material.scope_grants,
            closed_round: head_closure
                .or_else(|| material.current_proof.closed_round.as_deref().cloned()),
            current_proof: Some(material.current_proof),
        });
        if let Some(basis) = material.round_evidence {
            let closed = self
                .observed_closure
                .as_ref()
                .is_some_and(|c| c.contact_round_id == basis.contact_round_id)
                || self.directions.iter().any(|d| {
                    d.closed_round
                        .as_ref()
                        .is_some_and(|c| c.contact_round_id == basis.contact_round_id)
                });
            if !closed
                || self
                    .round_basis
                    .as_ref()
                    .is_some_and(|known| known.contact_round_id == basis.contact_round_id)
            {
                self.round_basis = Some(basis);
                self.round_events = material.round_events.unwrap_or_default();
            }
        }
        if resets_round {
            self.round_basis = None;
            self.round_events.clear();
            for direction in &mut self.directions {
                if direction.head_operation.holder() != &reset_owner {
                    direction.scope_instances.clear();
                    direction.scope_grants.clear();
                    direction.current_proof = None;
                }
            }
        }
        Ok(())
    }
    pub fn evidence_bundle(&self) -> arkret_wire::Result<ContactRoundEvidenceBundle> {
        let basis = self
            .round_basis
            .as_ref()
            .ok_or_else(|| invalid("Contact round not established"))?;
        let initial = self
            .initial_identity
            .as_ref()
            .ok_or_else(|| invalid("Contact fixed first identity missing"))?;
        let [a, b] = self.directions.as_slice() else {
            return Err(invalid("Contact needs both original direction heads"));
        };
        let proofs = self
            .directions
            .iter()
            .map(|d| {
                d.current_proof
                    .clone()
                    .ok_or_else(|| invalid("Contact current proof missing"))
            })
            .collect::<arkret_wire::Result<Vec<_>>>()?;
        let mut grants = Vec::new();
        for grant in a.scope_grants.iter().chain(&b.scope_grants) {
            if !grants
                .iter()
                .any(|g: &ContactOperationEvidence| g.event().event_id == grant.event().event_id)
            {
                grants.push(grant.clone());
            }
        }
        let bundle = ContactRoundEvidenceBundle {
            contact_round_id: basis.contact_round_id.clone(),
            contact_round: basis.contact_round.clone(),
            request_receipts: basis.request_receipts.clone(),
            normal_response_receipt: basis.normal_response_receipt.clone(),
            glare_concurrency_attestations: basis.glare_concurrency_attestations.clone(),
            current_proofs: proofs,
            initial_identity: initial.clone(),
            scope_grants: grants,
            round_events: self.round_events.clone(),
            current_operations: [a.head_operation.clone(), b.head_operation.clone()],
        };
        bundle.validate_shape()?;
        Ok(bundle)
    }
}

/// Exact non-recursive control result commitment from the Contact contract.
pub fn peer_contact_control_result_digest(
    request_digest: &Hash,
    operation_kind: PeerContactControlKind,
    attestation: Option<&GlareConcurrencyAttestation>,
    current_proof: Option<&ContactCurrentProof>,
    material: Option<&ContactCurrentMaterial>,
) -> arkret_wire::Result<Hash> {
    #[derive(Serialize)]
    struct ResultTranscript<'a> {
        request_digest: &'a Hash,
        operation_kind: PeerContactControlKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        glare_concurrency_attestation: Option<&'a GlareConcurrencyAttestation>,
        #[serde(skip_serializing_if = "Option::is_none")]
        current_proof: Option<&'a ContactCurrentProof>,
        #[serde(skip_serializing_if = "Option::is_none")]
        material: Option<&'a ContactCurrentMaterial>,
    }
    if (operation_kind == PeerContactControlKind::CurrentRefresh
        && (material.is_none() || attestation.is_some() || current_proof.is_some()))
        || (operation_kind == PeerContactControlKind::GlareFinalize
            && (attestation.is_none() || material.is_some()))
    {
        return Err(invalid(
            "control result branch contains inconsistent members",
        ));
    }
    Hash::new(arkret_canonical::domain_prefixed_canonical_sha256(
        "ak.peer-contact.control-result.v1",
        &ResultTranscript {
            request_digest,
            operation_kind,
            glare_concurrency_attestation: attestation,
            current_proof,
            material,
        },
    )?)
    .map_err(Into::into)
}

impl PeerContactControlReceipt {
    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        canonical_signing_bytes_without_signature(self, "ak.peer_contact.control_receipt.v1")
    }
}

#[derive(Serialize)]
pub(super) struct GlareSlotObservation<'a> {
    pub(super) trust_domain_id: &'a TrustDomainId,
    #[serde(rename = "subject_actor_id")]
    pub(super) subject_id: &'a ActorId,
    #[serde(rename = "peer_actor_id")]
    pub(super) peer_id: &'a ActorId,
    pub(super) contact_round_id: &'a Hash,
    #[serde(rename = "request_event_id")]
    pub(super) request_event_ref: &'a EventId,
    pub(super) revision: u64,
    pub(super) request_receipt_digests: &'a [Hash; 2],
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub(super) observed_at: Timestamp,
    pub(super) slot_state: &'static str,
}

#[derive(Serialize)]
pub(super) struct UnsignedGlareConcurrencyAttestation {
    pub(super) trust_domain_id: TrustDomainId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) initial_contact_round_id: Option<Hash>,
    pub(super) contact_round_id: Hash,
    pub(super) revision: u64,
    #[serde(rename = "request_event_id")]
    pub(super) request_event_ref: EventId,
    #[serde(rename = "subject_actor_id")]
    pub(super) subject_id: ActorId,
    pub(super) issuer_id: DidCoreId,
    #[serde(rename = "peer_actor_id")]
    pub(super) peer_id: ActorId,
    pub(super) request_receipt_digests: [Hash; 2],
    pub(super) unconsumed_slot_checkpoint: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub(super) observed_at: Timestamp,
}

impl GlareConcurrencyAttestation {
    pub fn slot_commitment(&self) -> arkret_wire::Result<Hash> {
        glare_slot_commitment(
            &self.trust_domain_id,
            &self.subject_id,
            &self.peer_id,
            &self.contact_round_id,
            &self.request_event_ref,
            self.revision,
            &self.request_receipt_digests,
            self.observed_at,
        )
    }
    pub fn validate_slot_commitment(&self) -> arkret_wire::Result<()> {
        if self.revision == 0
            || self.request_receipt_digests[0] == self.request_receipt_digests[1]
            || self.slot_commitment()? != self.unconsumed_slot_checkpoint
        {
            return Err(invalid(
                "glare source choice has an invalid bounded slot commitment",
            ));
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with(
        trust_domain_id: TrustDomainId,
        initial_contact_round_id: Option<Hash>,
        contact_round_id: Hash,
        revision: u64,
        request_event_ref: EventId,
        subject_id: ActorId,
        issuer_id: DidCoreId,
        peer_id: ActorId,
        request_receipt_digests: [Hash; 2],
        observed_at: Timestamp,
        sign: impl FnOnce(&[u8]) -> arkret_wire::Result<DetachedObjectSignature>,
    ) -> arkret_wire::Result<Self> {
        let unconsumed_slot_checkpoint = glare_slot_commitment(
            &trust_domain_id,
            &subject_id,
            &peer_id,
            &contact_round_id,
            &request_event_ref,
            revision,
            &request_receipt_digests,
            observed_at,
        )?;
        let unsigned = UnsignedGlareConcurrencyAttestation {
            trust_domain_id,
            initial_contact_round_id,
            contact_round_id,
            revision,
            request_event_ref,
            subject_id,
            issuer_id,
            peer_id,
            request_receipt_digests,
            unconsumed_slot_checkpoint,
            observed_at,
        };
        let signature = sign(&contact_signature_bytes(
            "ak.contact.glare_concurrency_attestation.v1",
            &unsigned,
        )?)?;
        validate_contact_signature(&signature)?;
        let result = Self {
            trust_domain_id: unsigned.trust_domain_id,
            initial_contact_round_id: unsigned.initial_contact_round_id,
            contact_round_id: unsigned.contact_round_id,
            revision: unsigned.revision,
            request_event_ref: unsigned.request_event_ref,
            subject_id: unsigned.subject_id,
            issuer_id: unsigned.issuer_id,
            peer_id: unsigned.peer_id,
            request_receipt_digests: unsigned.request_receipt_digests,
            unconsumed_slot_checkpoint: unsigned.unconsumed_slot_checkpoint,
            observed_at: unsigned.observed_at,
            signature,
        };
        result.validate_slot_commitment()?;
        Ok(result)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn glare_slot_commitment(
    trust_domain_id: &TrustDomainId,
    subject_id: &ActorId,
    peer_id: &ActorId,
    contact_round_id: &Hash,
    request_event_ref: &EventId,
    revision: u64,
    request_receipt_digests: &[Hash; 2],
    observed_at: Timestamp,
) -> arkret_wire::Result<Hash> {
    Hash::new(arkret_canonical::domain_prefixed_canonical_sha256(
        arkret_wire::DomainSeparationId::CONTACT_GLARE_UNCONSUMED_SLOT_V1,
        &GlareSlotObservation {
            trust_domain_id,
            subject_id,
            peer_id,
            contact_round_id,
            request_event_ref,
            revision,
            request_receipt_digests,
            observed_at,
            slot_state: "glare_selected",
        },
    )?)
    .map_err(Into::into)
}
