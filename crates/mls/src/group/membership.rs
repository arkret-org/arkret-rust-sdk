use super::*;

impl ArkretMlsGroup {
    pub fn add_member(
        &mut self,
        member_key_package: &MlsKeyPackageRecord,
    ) -> Result<MlsMemberAdditionArtifacts> {
        self.add_member_with_optional_governance_binding(member_key_package, None)
    }

    pub fn add_member_with_governance_binding(
        &mut self,
        member_key_package: &MlsKeyPackageRecord,
        governance_binding: &MlsGovernanceBindingPayload,
    ) -> Result<MlsMemberAdditionArtifacts> {
        self.add_member_with_optional_governance_binding(
            member_key_package,
            Some(governance_binding),
        )
    }

    pub(super) fn add_member_with_optional_governance_binding(
        &mut self,
        member_key_package: &MlsKeyPackageRecord,
        governance_binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsMemberAdditionArtifacts> {
        let result = self.add_members_with_optional_governance_binding(
            std::slice::from_ref(member_key_package),
            governance_binding,
            &[],
        )?;
        let welcome = result
            .welcomes
            .into_iter()
            .next()
            .ok_or_else(|| Error::Protocol("MLS add_member returned no Welcome".to_owned()))?;
        Ok(MlsMemberAdditionArtifacts {
            commit: result.commit,
            welcome,
        })
    }

    pub fn add_members(
        &mut self,
        member_key_packages: &[MlsKeyPackageRecord],
    ) -> Result<MlsMemberBatchAdditionArtifacts> {
        self.add_members_with_optional_governance_binding(member_key_packages, None, &[])
    }

    /// Add a batch under the same verified governance binding and Commit.
    pub fn add_members_with_governance_binding(
        &mut self,
        member_key_packages: &[MlsKeyPackageRecord],
        governance_binding: &MlsGovernanceBindingPayload,
    ) -> Result<MlsMemberBatchAdditionArtifacts> {
        self.add_members_with_optional_governance_binding(
            member_key_packages,
            Some(governance_binding),
            &[],
        )
    }

    /// Locate an accepted endpoint incarnation of the exact member. Human
    /// devices are distinct endpoints; an Agent's current runtime replaces
    /// that same Agent's previous runtime authorization.
    pub fn member_endpoint_replacement_actor(
        &self,
        endpoint: &MlsEndpointIdentity,
        actor: &ActorId,
    ) -> Result<Option<ActorId>> {
        Ok(self
            .verified_leaf_bindings()?
            .into_iter()
            .find(|leaf| leaf.actor_id == *actor && endpoint_replaces(&leaf.endpoint, endpoint))
            .map(|leaf| leaf.actor_id))
    }

    pub fn replace_member_endpoint(
        &mut self,
        package: &MlsKeyPackageRecord,
        actor: &ActorId,
        binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsMemberAdditionArtifacts> {
        if self
            .member_endpoint_replacement_actor(&package.endpoint, actor)?
            .is_none()
        {
            return Err(Error::Protocol(
                "endpoint replacement requires the exact current member ActorId and endpoint"
                    .to_owned(),
            ));
        }
        let result = self.add_members_with_optional_governance_binding(
            std::slice::from_ref(package),
            binding,
            std::slice::from_ref(actor),
        )?;
        Ok(MlsMemberAdditionArtifacts {
            commit: result.commit,
            welcome: result.welcomes.into_iter().next().ok_or_else(|| {
                Error::Protocol("endpoint replacement produced no Welcome".to_owned())
            })?,
        })
    }

    pub(crate) fn add_members_with_optional_governance_binding(
        &mut self,
        member_key_packages: &[MlsKeyPackageRecord],
        governance_binding: Option<&MlsGovernanceBindingPayload>,
        replace_actors: &[ActorId],
    ) -> Result<MlsMemberBatchAdditionArtifacts> {
        if member_key_packages.is_empty() {
            return Err(Error::Protocol(
                "refusing to add an empty MLS KeyPackage batch".to_owned(),
            ));
        }
        let governance_extensions = governance_binding
            .map(|binding| {
                self.verify_governance_binding_for_next_epoch(binding)
                    .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))
                    .and_then(group_context_extensions_for_verified_binding)
            })
            .transpose()?;
        let mut keypackages = Vec::with_capacity(member_key_packages.len());
        let required_capabilities = self.required_keypackage_capabilities()?;
        for member_key_package in member_key_packages {
            if member_key_package.state != arkret_models_crypto::MlsKeyPackageState::Claimed {
                return Err(Error::Protocol(
                    "MLS Add requires an authority-claimed KeyPackage".to_owned(),
                ));
            }
            let claim_id = member_key_package.claim_id.as_deref().ok_or_else(|| {
                Error::Protocol("claimed MLS KeyPackage omits claim_id".to_owned())
            })?;
            KeypackageClaimId::new(claim_id.to_owned())?;
            let keypackage = decode_key_package(&self.identity.provider, member_key_package)?;
            validate_keypackage_capability_binding(
                member_key_package,
                &keypackage,
                &required_capabilities,
            )?;
            keypackages.push(keypackage);
        }
        let base_epoch = self.epoch();
        let ratchet_tree = Some(self.ratchet_tree()?);
        // A fresh package for an existing endpoint repairs that endpoint in
        // the same winning Commit. Keeping both leaves would give one device
        // two incarnations and leave the abandoned package active.
        let replacements: Vec<_> = self
            .leaf_bindings
            .values()
            .filter(|binding| {
                replace_actors.contains(&binding.actor_id)
                    && member_key_packages
                        .iter()
                        .any(|record| endpoint_replaces(&binding.endpoint, &record.endpoint))
            })
            .map(|binding| LeafNodeIndex::new(binding.leaf_index))
            .collect();
        if replacements.contains(&self.group.own_leaf_index()) {
            return Err(Error::Protocol(
                "an MLS sender cannot replace its own endpoint via Add".to_owned(),
            ));
        }
        // Every Proposal travels inline in the one Commit
        // (authority-commit-log.md §9): the governance Station verifies the
        // whole public transition from the Commit bytes alone.
        let mut commit_builder = self
            .group
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(true)
            .propose_removals(replacements)
            .propose_adds(keypackages);
        if let Some(extensions) = governance_extensions {
            commit_builder = commit_builder
                .propose_group_context_extensions(extensions)
                .map_err(mls_error)?;
        }
        let bundle = commit_builder
            .load_psks(self.identity.provider.storage())
            .map_err(mls_error)?
            .build(
                self.identity.provider.rand(),
                self.identity.provider.crypto(),
                &self.identity.signer,
                |_| true,
            )
            .map_err(mls_error)?
            .stage_commit(&self.identity.provider)
            .map_err(mls_error)?;
        let welcome = bundle.to_welcome_msg().ok_or_else(|| {
            Error::Protocol("MLS add_members produced no Welcome message".to_owned())
        })?;
        let (commit, ..) = bundle.into_contents();

        let commit_bytes = commit.tls_serialize_detached().map_err(mls_error)?;
        let welcome_bytes = welcome.tls_serialize_detached().map_err(mls_error)?;
        let commit_digest = Hash::new(canonical::sha256_digest(&commit_bytes))?;
        let group_id = self.group_id();
        let epoch = base_epoch
            .checked_add(1)
            .ok_or_else(|| Error::Protocol("MLS epoch overflow".to_owned()))?;
        let welcomes = member_key_packages
            .iter()
            .map(|member_key_package| {
                Ok(MlsWelcomeDraft {
                    recipient: member_key_package.endpoint.clone(),
                    keypackage_claim_ref: KeypackageClaimId::new(
                        member_key_package
                            .claim_id
                            .clone()
                            .expect("claimed package was validated"),
                    )?,
                    ciphertext_base64url: Base64UrlString::new(encode(&welcome_bytes))
                        .map_err(|error| Error::Protocol(error.to_owned()))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.own_pending_commit_digest = Some(commit_digest.clone());

        Ok(MlsMemberBatchAdditionArtifacts {
            commit: MlsCommitEnvelope {
                group_id,
                epoch,
                commit: encode(&commit_bytes),
                commit_digest,
                ratchet_tree,
            },
            welcomes,
        })
    }

    /// Remove every leaf owned by any complete actor in `targets` in one MLS
    /// Commit. Each removed leaf produces a durable Remove proposal and the
    /// single Commit consumes all of them by reference.
    ///
    /// Errors when `targets` is empty or any target actor has no leaf in
    /// the group. This keeps a membership-transition rotation fail-closed:
    /// callers cannot accidentally commit only a subset of the required
    /// removals.
    pub fn remove_members_by_actor(
        &mut self,
        targets: &[ActorId],
    ) -> Result<MlsMemberRemovalArtifacts> {
        self.remove_members_by_actor_with_optional_governance_binding(targets, None)
    }

    pub fn remove_members_by_actor_with_governance_binding(
        &mut self,
        targets: &[ActorId],
        governance_binding: &MlsGovernanceBindingPayload,
    ) -> Result<MlsMemberRemovalArtifacts> {
        self.remove_members_by_actor_with_optional_governance_binding(
            targets,
            Some(governance_binding),
        )
    }

    pub(super) fn remove_members_by_actor_with_optional_governance_binding(
        &mut self,
        targets: &[ActorId],
        governance_binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsMemberRemovalArtifacts> {
        if targets.is_empty() {
            return Err(Error::Protocol(
                "remove_members_by_actor requires at least one target".to_owned(),
            ));
        }
        self.require_complete_leaf_bindings()?;

        let mut canonical_targets: Vec<&ActorId> = targets.iter().collect();
        canonical_targets.sort_unstable();
        canonical_targets.dedup();
        let leaves: Vec<LeafNodeIndex> = self
            .group
            .members()
            .filter(|member| {
                self.leaf_bindings
                    .get(&member.index.u32())
                    .is_some_and(|binding| canonical_targets.contains(&&binding.actor_id))
            })
            .map(|member| member.index)
            .collect();

        for target in canonical_targets {
            if !self
                .leaf_bindings
                .values()
                .any(|binding| &binding.actor_id == target)
            {
                return Err(Error::Protocol(format!(
                    "actor {target} has no leaf in group {}",
                    self.group_id()
                )));
            }
        }

        self.remove_leaves(&leaves, governance_binding)
    }

    /// Remove exactly the selected occupied leaves, preserving other endpoints
    /// even when they belong to the same Actor.
    pub fn remove_members_by_leaf_indices_with_governance_binding(
        &mut self,
        leaf_indices: &[u32],
        governance_binding: &MlsGovernanceBindingPayload,
    ) -> Result<MlsMemberRemovalArtifacts> {
        self.remove_members_by_leaf_indices_internal(leaf_indices, Some(governance_binding))
    }

    pub fn remove_members_by_leaf_indices(
        &mut self,
        leaf_indices: &[u32],
    ) -> Result<MlsMemberRemovalArtifacts> {
        self.remove_members_by_leaf_indices_internal(leaf_indices, None)
    }

    pub(super) fn remove_members_by_leaf_indices_internal(
        &mut self,
        leaf_indices: &[u32],
        governance_binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsMemberRemovalArtifacts> {
        if leaf_indices.is_empty()
            || leaf_indices.len() > 65_536
            || leaf_indices.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::Protocol(
                "MLS removal indices must be nonempty, bounded and strictly increasing".to_owned(),
            ));
        }
        self.require_complete_leaf_bindings()?;
        let leaves = leaf_indices
            .iter()
            .copied()
            .map(LeafNodeIndex::new)
            .collect::<Vec<_>>();
        self.remove_leaves(&leaves, governance_binding)
    }

    pub(super) fn remove_leaves(
        &mut self,
        leaves: &[LeafNodeIndex],
        governance_binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsMemberRemovalArtifacts> {
        let governance_extensions = governance_binding
            .map(|binding| {
                self.verify_governance_binding_for_next_epoch(binding)
                    .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))
                    .and_then(group_context_extensions_for_verified_binding)
            })
            .transpose()?;
        // Capture the complete actor before commit so we can report
        // which Station-bound member owned each removed leaf even after it
        // is gone from the post-commit group state.
        let pre_commit: Vec<(LeafNodeIndex, ActorId)> = self
            .group
            .members()
            .filter(|member| leaves.contains(&member.index))
            .map(|member| {
                let binding = self.leaf_bindings.get(&member.index.u32()).ok_or_else(|| {
                    Error::Protocol("removed MLS leaf has no verified binding".to_owned())
                })?;
                Ok((member.index, binding.actor_id.clone()))
            })
            .collect::<Result<Vec<_>>>()?;

        if pre_commit.len() != leaves.len() {
            return Err(Error::Protocol(format!(
                "remove_leaves: {} of {} leaf indices not present in group {}",
                leaves.len() - pre_commit.len(),
                leaves.len(),
                self.group_id()
            )));
        }

        let base_epoch = self.epoch();
        let ratchet_tree = Some(self.ratchet_tree()?);
        let mut commit_builder = self
            .group
            .commit_builder()
            .consume_proposal_store(false)
            .propose_removals(leaves.iter().copied());
        if let Some(extensions) = governance_extensions {
            commit_builder = commit_builder
                .propose_group_context_extensions(extensions)
                .map_err(mls_error)?;
        }
        let (commit, _welcome_opt, _) = commit_builder
            .load_psks(self.identity.provider.storage())
            .map_err(mls_error)?
            .build(
                self.identity.provider.rand(),
                self.identity.provider.crypto(),
                &self.identity.signer,
                |_| true,
            )
            .map_err(mls_error)?
            .stage_commit(&self.identity.provider)
            .map_err(mls_error)?
            .into_contents();

        let commit_bytes = commit.tls_serialize_detached().map_err(mls_error)?;

        let mut removed_leaves: Vec<u32> = Vec::with_capacity(pre_commit.len());
        let mut removed_actors: Vec<ActorId> = Vec::with_capacity(pre_commit.len());
        for (idx, principal) in pre_commit {
            removed_leaves.push(idx.u32());
            removed_actors.push(principal);
        }
        let commit_digest = Hash::new(canonical::sha256_digest(&commit_bytes))?;
        self.own_pending_commit_digest = Some(commit_digest.clone());

        Ok(MlsMemberRemovalArtifacts {
            commit: MlsCommitEnvelope {
                group_id: self.group_id(),
                epoch: base_epoch
                    .checked_add(1)
                    .ok_or_else(|| Error::Protocol("MLS epoch overflow".to_owned()))?,
                commit: encode(&commit_bytes),
                commit_digest,
                ratchet_tree,
            },
            removed_leaves,
            removed_actors,
        })
    }
}
