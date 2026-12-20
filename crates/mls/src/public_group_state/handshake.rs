use super::*;

impl MlsPublicGroupTracker {
    /// Verify and install one public Proposal/Commit. Failure leaves the
    /// original state and queued proposals untouched.
    pub fn process_public_handshake(
        &mut self,
        bytes: &[u8],
    ) -> Result<MlsPublicHandshakeTransition> {
        let mut candidate = Self::restore(&self.export_state()?, &self.group_id(), self.epoch())?;
        let transition = candidate.process_inner(bytes, None)?;
        candidate.validate_public_state()?;
        *self = candidate;
        Ok(transition)
    }

    /// The caller verifies current native replacement authority, the original
    /// origin proof, frozen inventory and accepted-base CAS before this gate.
    /// Failure never changes the original tracker or its proposal store.
    pub fn process_recovery_external_commit(
        &mut self,
        bytes: &[u8],
        recovery: &arkret_models_crypto::ContentRecoveryBinding,
        current: &crate::MlsGovernanceBindingPublicState,
        binding: &arkret_models_crypto::MlsGovernanceBindingPayload,
    ) -> Result<MlsPublicHandshakeTransition> {
        recovery.validate()?;
        crate::verify_governance_binding_against_public_state_and_payload(
            binding, current, binding,
        )
        .map_err(|error| Error::Protocol(error.code().into()))?;
        if binding.mls_group_id()?.as_str() != self.group_id()
            || binding.previous_epoch() != self.epoch()
            || recovery.expected_epoch != self.epoch()
            || binding.base_group_state_ref() != Some(&recovery.base_group_state_ref)
        {
            return Err(Error::Protocol(
                "recovery Commit differs from exact current group base".into(),
            ));
        }
        let before = self.leaves()?;
        if !before
            .iter()
            .any(|leaf| leaf.actor_id == recovery.replacement.actor_id)
            || before.iter().any(|leaf| {
                leaf.signature_key.as_str() == recovery.replacement.signature_key_base64url
            })
        {
            return Err(Error::Protocol(
                "recovery requires a joined Actor and a fresh replacement key".into(),
            ));
        }
        let inherited = self
            .public_group
            .group_context()
            .extensions()
            .tls_serialize_detached()
            .map_err(mls_error)?;
        let mut candidate = Self::restore(&self.export_state()?, &self.group_id(), self.epoch())?;
        let transition = candidate.process_inner(bytes, Some(binding))?;
        let MlsPublicHandshakeTransition::Commit {
            sender_class,
            added_leaves,
            removed_leaf_indices,
            consumed_proposals,
            referenced_proposal_refs,
            ..
        } = &transition
        else {
            return Err(Error::Protocol(
                "recovery must contain one External Commit".into(),
            ));
        };
        if *sender_class != MlsProposalSenderClass::NewMemberCommit
            || added_leaves.len() != 1
            || added_leaves[0].actor_id != recovery.replacement.actor_id
            || added_leaves[0].signature_key.as_str()
                != recovery.replacement.signature_key_base64url
            || !removed_leaf_indices.is_empty()
            || !consumed_proposals.is_empty()
            || !referenced_proposal_refs.is_empty()
            || candidate
                .public_group
                .group_context()
                .extensions()
                .tls_serialize_detached()
                .map_err(mls_error)?
                != inherited
        {
            return Err(Error::Protocol(
                "recovery path or inherited GroupContext differs from approved replacement".into(),
            ));
        }
        candidate.validate_public_state()?;
        *self = candidate;
        Ok(transition)
    }

    pub(super) fn validate_public_state(&self) -> Result<()> {
        self.ciphersuite_canonical_id()?;
        let binding = self.governance_binding()?;
        // A recovery External Commit inherits the prior context verbatim.
        // Its new epoch coordinates are checked separately in authenticated_data.
        if binding.effective_scope().canonical_mls_group_id()?.as_str() != self.group_id()
            || binding.next_epoch() > self.epoch()
        {
            return Err(Error::Protocol(
                "MLS governance binding differs from public group".into(),
            ));
        }
        let required = crate::group::group_required_capabilities(
            self.public_group.group_context().extensions(),
        )?;
        for member in self.public_group.members() {
            let leaf = self
                .public_group
                .leaf(member.index)
                .ok_or_else(|| Error::Protocol("missing occupied MLS leaf".into()))?;
            crate::group::validate_leaf_capability_floor(leaf, &required)?;
        }
        if self
            .public_group
            .group_context()
            .extensions()
            .external_senders()
            .is_some()
        {
            return Err(Error::UnsupportedFeature(
                "v1 forbids the external_senders GroupContext extension".to_owned(),
            ));
        }
        Ok(())
    }

    pub(super) fn process_inner(
        &mut self,
        bytes: &[u8],
        recovery_binding: Option<&arkret_models_crypto::MlsGovernanceBindingPayload>,
    ) -> Result<MlsPublicHandshakeTransition> {
        let message = MlsMessageIn::tls_deserialize_exact(bytes).map_err(mls_error)?;
        if message.tls_serialize_detached().map_err(mls_error)? != bytes {
            return Err(Error::Protocol(
                "public MLSMessage does not round-trip to its exact signed wire".into(),
            ));
        }
        let MlsMessageBodyIn::PublicMessage(message) = message.extract() else {
            return Err(Error::Protocol(
                "public MLS tracker requires PublicMessage Proposal/Commit".into(),
            ));
        };
        if recovery_binding.is_some()
            && (!matches!(message.sender(), Sender::NewMemberCommit)
                || message.content_type() != openmls::prelude::ContentType::Commit)
        {
            return Err(Error::Protocol(
                "recovery gate rejects ordinary or non-Commit senders".into(),
            ));
        }
        let previous_epoch = self.epoch();
        let previous_leaves = self
            .leaves()?
            .into_iter()
            .map(|leaf| (leaf.leaf_index, leaf))
            .collect::<BTreeMap<_, _>>();
        let processed = self
            .public_group
            .process_message(
                self.provider.crypto(),
                ProtocolMessage::PublicMessage(Box::new(message)),
            )
            .map_err(mls_error)?;
        let sender = processed.sender().clone();
        if let Some(binding) = recovery_binding
            && processed.aad() != binding.to_deterministic_cbor()?
        {
            return Err(Error::Protocol(
                "External Commit authenticated_data differs from governance binding".into(),
            ));
        }
        let sender_class = match &sender {
            Sender::Member(_) => MlsProposalSenderClass::Member,
            Sender::External(_) => MlsProposalSenderClass::External,
            Sender::NewMemberProposal => MlsProposalSenderClass::NewMemberProposal,
            Sender::NewMemberCommit => MlsProposalSenderClass::NewMemberCommit,
        };
        let sender_leaf = match &sender {
            Sender::Member(index) => Some(
                previous_leaves
                    .get(&index.u32())
                    .ok_or_else(|| {
                        Error::Protocol("public handshake sender leaf is absent".into())
                    })?
                    .clone(),
            ),
            _ => None,
        };
        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(proposal)
            | ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                let proposed_leaf = match proposal.proposal() {
                    openmls::prelude::Proposal::Add(add) => Some(add.key_package().leaf_node()),
                    openmls::prelude::Proposal::Update(update) => Some(update.leaf_node()),
                    _ => None,
                };
                if let Some(leaf) = proposed_leaf {
                    let required = crate::group::group_required_capabilities(
                        self.public_group.group_context().extensions(),
                    )?;
                    crate::group::validate_leaf_capability_floor(leaf, &required)?;
                }
                let proposal_ref = proposal
                    .proposal_reference_ref()
                    .tls_serialize_detached()
                    .map_err(mls_error)?;
                let proposal_type = u16::from(proposal.proposal().proposal_type());
                let add_key_package_bytes = match proposal.proposal() {
                    openmls::prelude::Proposal::Add(add) => Some(
                        add.key_package()
                            .tls_serialize_detached()
                            .map_err(mls_error)?,
                    ),
                    _ => None,
                };
                let remove_leaf_index = match proposal.proposal() {
                    openmls::prelude::Proposal::Remove(remove) => Some(remove.removed().u32()),
                    _ => None,
                };
                self.public_group
                    .add_proposal(self.provider.storage(), *proposal)
                    .map_err(mls_error)?;
                Ok(MlsPublicHandshakeTransition::Proposal {
                    proposal_ref,
                    proposal_type,
                    sender_class,
                    sender_leaf,
                    add_key_package_bytes,
                    remove_leaf_index,
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if matches!(sender, Sender::Member(_)) {
                    let binding = crate::group::decode_group_context_governance_binding(
                        staged.group_context(),
                    )?;
                    if binding.previous_epoch() != self.epoch()
                        || binding.next_epoch() != staged.group_context().epoch().as_u64()
                    {
                        return Err(Error::Protocol(
                            "MLS member Commit failed to refresh governance binding".into(),
                        ));
                    }
                }
                if recovery_binding.is_some()
                    && (staged.queued_proposals().count() != 1
                        || !staged.queued_proposals().all(|proposal| {
                            matches!(
                                proposal.proposal(),
                                openmls::prelude::Proposal::ExternalInit(_)
                            ) && proposal.proposal_or_ref_type()
                                == openmls::prelude::ProposalOrRefType::Proposal
                        }))
                {
                    return Err(Error::Protocol(
                        "recovery External Commit requires exactly one inline ExternalInit".into(),
                    ));
                }
                // OpenMLS StagedCommit::queued_proposals preserves the original
                // Commit.proposals[] order. The parsed MLSMessage above must
                // round-trip to the exact signed input before we use that
                // verified queue as the historical ordinal/body source.
                let mut consumed_proposals = Vec::new();
                for (ordinal, proposal) in staged.queued_proposals().enumerate() {
                    if recovery_binding.is_some()
                        && matches!(
                            proposal.proposal(),
                            openmls::prelude::Proposal::ExternalInit(_)
                        )
                    {
                        continue;
                    }
                    if proposal.proposal_or_ref_type()
                        == openmls::prelude::ProposalOrRefType::Reference
                    {
                        return Err(Error::UnsupportedFeature(
                            "v1 Commit cannot consume a referenced Proposal".to_owned(),
                        ));
                    }
                    let Sender::Member(sender_index) = proposal.sender() else {
                        return Err(Error::UnsupportedFeature(
                            "v1 Commit Proposal sender must be a member".to_owned(),
                        ));
                    };
                    let sender_leaf = previous_leaves
                        .get(&sender_index.u32())
                        .ok_or_else(|| {
                            Error::Protocol("consumed Proposal sender leaf is absent".into())
                        })?
                        .clone();
                    let target_before = match proposal.proposal() {
                        openmls::prelude::Proposal::Add(_)
                        | openmls::prelude::Proposal::PreSharedKey(_)
                        | openmls::prelude::Proposal::GroupContextExtensions(_) => None,
                        openmls::prelude::Proposal::Remove(remove) => Some(
                            previous_leaves
                                .get(&remove.removed().u32())
                                .ok_or_else(|| {
                                    Error::Protocol("removed Proposal target leaf is absent".into())
                                })?
                                .clone(),
                        ),
                        openmls::prelude::Proposal::Update(_) => Some(sender_leaf.clone()),
                        _ => {
                            return Err(Error::UnsupportedFeature(
                                "v1 Commit contains an unsupported Proposal kind".to_owned(),
                            ));
                        }
                    };
                    consumed_proposals.push(MlsVerifiedConsumedProposal {
                        ordinal: u64::try_from(ordinal).map_err(mls_error)?,
                        proposal_ref: proposal
                            .proposal_reference_ref()
                            .tls_serialize_detached()
                            .map_err(mls_error)?,
                        proposal_type: u16::from(proposal.proposal().proposal_type()),
                        proposal_wire: proposal
                            .proposal()
                            .tls_serialize_detached()
                            .map_err(mls_error)?,
                        sender_leaf,
                        target_before,
                        target_after: None,
                    });
                }
                let mut removed = staged
                    .remove_proposals()
                    .map(|p| p.remove_proposal().removed().u32())
                    .collect::<Vec<_>>();
                removed.sort();
                removed.dedup();
                // An Arkret member Commit must refresh 0xF1C0 via one RFC
                // GroupContextExtensions proposal. All other extensions must
                // survive unchanged. Compare the actual proposal queue before
                // merging, not just the leaves that happened to disappear.
                let removal_base = (matches!(sender, Sender::Member(_))
                    && staged.update_path_leaf_node().is_some()
                    && !removed.is_empty()
                    && removed.len() == staged.remove_proposals().count()
                    && staged.queued_proposals().count() == removed.len() + 1
                    && staged.queued_proposals().any(|proposal| {
                        matches!(
                            proposal.proposal(),
                            openmls::prelude::Proposal::GroupContextExtensions(_)
                        )
                    }))
                .then(|| self.public_group.group_context().extensions().clone());
                let mut updated = staged
                    .update_proposals()
                    .filter_map(|p| {
                        if let Sender::Member(index) = p.sender() {
                            Some(index.u32())
                        } else {
                            None
                        }
                    })
                    .collect::<BTreeSet<_>>();
                if staged.update_path_leaf_node().is_some()
                    && let Sender::Member(index) = sender
                {
                    updated.insert(index.u32());
                }
                let mut additions = staged
                    .queued_proposals()
                    .filter_map(|proposal| match proposal.proposal() {
                        openmls::prelude::Proposal::Add(add) => Some((add, proposal)),
                        _ => None,
                    })
                    .map(|(add, proposal)| {
                        Ok((
                            add.key_package()
                                .leaf_node()
                                .tls_serialize_detached()
                                .map_err(mls_error)?,
                            Some(
                                proposal
                                    .proposal_reference_ref()
                                    .tls_serialize_detached()
                                    .map_err(mls_error)?,
                            ),
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                if matches!(sender, Sender::NewMemberCommit) {
                    let path = staged.update_path_leaf_node().ok_or_else(|| {
                        Error::Protocol("external commit omitted its public leaf".into())
                    })?;
                    additions.push((path.tls_serialize_detached().map_err(mls_error)?, None));
                }
                let referenced_proposal_refs = staged
                    .queued_proposals()
                    .filter(|p| {
                        p.proposal_or_ref_type() == openmls::prelude::ProposalOrRefType::Reference
                    })
                    .map(|p| {
                        p.proposal_reference_ref()
                            .tls_serialize_detached()
                            .map_err(mls_error)
                    })
                    .collect::<Result<Vec<_>>>()?;
                let consumed_proposal_refs = staged
                    .queued_proposals()
                    .map(|p| {
                        p.proposal_reference_ref()
                            .tls_serialize_detached()
                            .map_err(mls_error)
                    })
                    .collect::<Result<Vec<_>>>()?;
                self.public_group
                    .merge_commit(self.provider.storage(), *staged)
                    .map_err(mls_error)?;
                if self.epoch()
                    != previous_epoch
                        .checked_add(1)
                        .ok_or_else(|| Error::Protocol("MLS epoch overflow".into()))?
                {
                    return Err(Error::Protocol(
                        "public commit did not advance one epoch".into(),
                    ));
                }
                let mut added_leaves = Vec::new();
                let mut added_leaf_proposal_refs = Vec::new();
                for leaf in self.leaves()? {
                    if !removed.contains(&leaf.leaf_index)
                        && previous_leaves
                            .get(&leaf.leaf_index)
                            .is_some_and(|previous| {
                                previous.actor_id != leaf.actor_id
                                    || previous.signature_key != leaf.signature_key
                            })
                    {
                        return Err(Error::Protocol(
                            "MLS credential or signature-key replacement requires Remove+Add"
                                .into(),
                        ));
                    }
                    let node = self
                        .public_group
                        .leaf(LeafNodeIndex::new(leaf.leaf_index))
                        .ok_or_else(|| Error::Protocol("public leaf disappeared".into()))?;
                    let node_bytes = node.tls_serialize_detached().map_err(mls_error)?;
                    let matches = additions
                        .iter()
                        .filter(|(bytes, _)| bytes == &node_bytes)
                        .collect::<Vec<_>>();
                    if matches.len() > 1 {
                        return Err(Error::Protocol(
                            "multiple staged Adds match one public leaf".into(),
                        ));
                    }
                    if let Some((_, proposal_ref)) = matches.first() {
                        if let Some(proposal_ref) = proposal_ref {
                            added_leaf_proposal_refs.push((leaf.leaf_index, proposal_ref.clone()));
                        }
                        updated.remove(&leaf.leaf_index);
                        added_leaves.push(leaf);
                    }
                }
                if added_leaves.len() != additions.len() {
                    return Err(Error::Protocol(
                        "staged Add proposals do not match installed public leaves".into(),
                    ));
                }
                for proposal in &mut consumed_proposals {
                    match proposal.proposal_type {
                        1 => {
                            let matches = added_leaf_proposal_refs
                                .iter()
                                .filter(|(_, reference)| reference == &proposal.proposal_ref)
                                .collect::<Vec<_>>();
                            if matches.len() != 1 {
                                return Err(Error::Protocol(
                                    "consumed Add has no unique installed leaf".into(),
                                ));
                            }
                            proposal.target_after = Some(
                                added_leaves
                                    .iter()
                                    .find(|leaf| leaf.leaf_index == matches[0].0)
                                    .ok_or_else(|| {
                                        Error::Protocol("installed Add leaf disappeared".into())
                                    })?
                                    .clone(),
                            );
                        }
                        2 => {
                            let before = proposal.target_before.as_ref().ok_or_else(|| {
                                Error::Protocol("Update has no prior target leaf".into())
                            })?;
                            proposal.target_after = Some(
                                self.leaves()?
                                    .into_iter()
                                    .find(|leaf| leaf.leaf_index == before.leaf_index)
                                    .ok_or_else(|| {
                                        Error::Protocol("updated target leaf disappeared".into())
                                    })?,
                            );
                        }
                        _ => {}
                    }
                }
                for index in &removed {
                    updated.remove(index);
                }
                let pure_removals = removal_base.and_then(|mut before| {
                    let governance = openmls::prelude::ExtensionType::Unknown(
                        arkret_models_crypto::MLS_GOVERNANCE_BINDING_EXTENSION_TYPE,
                    );
                    let mut after = self.public_group.group_context().extensions().clone();
                    before.remove(governance)?;
                    after.remove(governance)?;
                    let binding = self.governance_binding().ok()?;
                    (before == after
                        && binding.previous_epoch() == previous_epoch
                        && binding.next_epoch() == self.epoch())
                    .then(|| removed.clone())
                });
                Ok(MlsPublicHandshakeTransition::Commit {
                    pure_removals,
                    sender_class,
                    sender_leaf,
                    previous_epoch,
                    epoch: self.epoch(),
                    consumed_proposal_refs,
                    consumed_proposals,
                    referenced_proposal_refs,
                    removed_leaf_indices: removed,
                    added_leaves,
                    added_leaf_proposal_refs,
                    updated_leaf_indices: updated.into_iter().collect(),
                })
            }
            _ => Err(Error::Protocol(
                "public MLS tracker rejects non-handshake content".into(),
            )),
        }
    }
}
