use super::*;

impl ArkretMlsGroup {
    /// Produce a "self-update" commit envelope — the MLS commit that
    /// rotates the local member's leaf-node key without changing
    /// membership. Callers (e.g. inkson's chat Send Secure path) use
    /// this to get a real `MlsCommitEnvelope` over the actual ratchet
    /// state instead of synthesizing one with hardcoded epoch / hash
    /// values.
    ///
    /// Returns an `MlsCommitEnvelope` whose `commit` field is the
    /// TLS-serialised commit message (base64-url encoded) and whose
    /// `commit_digest` is the SHA-256 of that wire bytes — the same
    /// shape the SDK already emits from `add_member` / `remove_member_*`.
    /// The resulting commit remains staged. It is installed only by
    /// [`Self::install_accepted_commit`] after the governance Station has
    /// committed the Event to this scope's independent stream.
    pub fn self_update_commit(&mut self) -> Result<MlsCommitEnvelope> {
        self.self_update_commit_with_optional_governance_binding(None)
    }

    /// Rotate the sender's leaf and replace the fixed GroupContext binding in
    /// the same inline Commit, without changing membership.
    pub fn self_update_commit_with_governance_binding(
        &mut self,
        binding: &MlsGovernanceBindingPayload,
    ) -> Result<MlsCommitEnvelope> {
        self.self_update_commit_with_optional_governance_binding(Some(binding))
    }

    pub(super) fn self_update_commit_with_optional_governance_binding(
        &mut self,
        binding: Option<&MlsGovernanceBindingPayload>,
    ) -> Result<MlsCommitEnvelope> {
        if self.has_pending_commit() {
            return Err(Error::Protocol(
                "MLS self-update requires installation of the existing pending Commit".to_owned(),
            ));
        }
        let bundle = if let Some(binding) = binding {
            let extensions = self
                .verify_governance_binding_for_next_epoch(binding)
                .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))
                .and_then(group_context_extensions_for_verified_binding)?;
            self.group
                .commit_builder()
                .consume_proposal_store(false)
                .force_self_update(true)
                .propose_group_context_extensions(extensions)
                .map_err(mls_error)?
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
        } else {
            self.group
                .self_update(
                    &self.identity.provider,
                    &self.identity.signer,
                    LeafNodeParameters::default(),
                )
                .map_err(mls_error)?
        };
        let commit_bytes = bundle
            .commit()
            .tls_serialize_detached()
            .map_err(mls_error)?;
        let ratchet_tree = Some(self.ratchet_tree()?);
        let commit_digest = Hash::new(canonical::sha256_digest(&commit_bytes))?;
        self.own_pending_commit_digest = Some(commit_digest.clone());
        Ok(MlsCommitEnvelope {
            group_id: self.group_id(),
            epoch: self
                .epoch()
                .checked_add(1)
                .ok_or_else(|| Error::Protocol("MLS epoch overflow".to_owned()))?,
            commit: encode(&commit_bytes),
            commit_digest,
            ratchet_tree,
        })
    }

    /// Whether a local transition still awaits exact authority acceptance.
    pub fn has_pending_commit(&self) -> bool {
        self.group.pending_commit().is_some()
    }

    /// Abandon the exact own candidate after its frozen submission has received
    /// a definitive authority rejection. The caller must establish that terminal
    /// outcome; a timeout, retryable failure or missing response is insufficient.
    /// This preserves the installed epoch and live application ratchets.
    /// An unrelated historical rejection leaves the current candidate untouched.
    pub fn discard_rejected_own_commit(&mut self, envelope: &MlsCommitEnvelope) -> Result<bool> {
        if !self.has_pending_commit()
            || self.own_pending_commit_digest.as_ref() != Some(&envelope.commit_digest)
        {
            return Ok(false);
        }
        self.verify_exact_own_pending_commit(envelope)?;
        self.group
            .clear_pending_commit(self.identity.provider.storage())
            .map_err(mls_error)?;
        self.own_pending_commit_digest = None;
        Ok(true)
    }

    /// Restore one already frozen own transition on its identical private
    /// base, retaining the live base's application ratchets and Signal nonce.
    /// This does not install or authorize a Commit. The caller must still
    /// obtain and verify authority acceptance before merging it.
    pub fn resume_frozen_pending_commit(
        &self,
        frozen: &MlsGroupStateRecord,
        envelope: &MlsCommitEnvelope,
        binding: &MlsGovernanceBindingPayload,
    ) -> Result<Self> {
        let live_record = self.export_state_record()?;
        let live: OpenMlsStateSnapshot = serde_json::from_slice(&live_record.serialized_state)?;
        let mut saved: OpenMlsStateSnapshot = serde_json::from_slice(&frozen.serialized_state)?;
        if live.context != saved.context
            || live.group_id != saved.group_id
            || live.scope != saved.scope
            || live.epoch != saved.epoch
            || live.actor_id != saved.actor_id
            || live.endpoint != saved.endpoint
            || live.profile != saved.profile
            || live.signer_public_key != saved.signer_public_key
            || live.leaf_bindings != saved.leaf_bindings
            || live.installed_recovery != saved.installed_recovery
        {
            return Err(Error::Protocol(
                "frozen MLS transition has another private base".into(),
            ));
        }
        // These are the pinned MemoryStorage adapter's candidate-only entries.
        // All epoch secrets, public context, tree, proposals and identity keys
        // must remain byte-identical. Unknown storage entries also fail closed.
        let candidate_entry = |key: &str| -> Result<bool> {
            let key = decode(key)?;
            Ok([
                b"GroupState".as_slice(),
                b"OwnLeafNodes",
                b"EncryptionKeyPair",
                b"MessageSecrets",
            ]
            .iter()
            .any(|label| key.starts_with(label)))
        };
        for (key, value) in live
            .storage_entries
            .iter()
            .chain(saved.storage_entries.iter())
        {
            if !candidate_entry(key)?
                && (live.storage_entries.get(key) != Some(value)
                    || saved.storage_entries.get(key) != Some(value))
            {
                return Err(Error::Protocol(
                    "frozen MLS transition would replace its private base".into(),
                ));
            }
        }
        for (key, value) in live.storage_entries.iter() {
            if !decode(key)?.starts_with(b"MessageSecrets") {
                continue;
            }
            let original = saved.storage_entries.get(key).ok_or_else(|| {
                Error::Protocol("frozen MLS transition has no matching message secrets".into())
            })?;
            let live_secrets = Zeroizing::new(decode(value)?);
            let saved_secrets = Zeroizing::new(decode(original)?);
            if message_secret_base(&live_secrets)? != message_secret_base(&saved_secrets)? {
                return Err(Error::Protocol(
                    "frozen MLS transition has another message-secret base".into(),
                ));
            }
            // Preserve the entire live store, including every retained epoch's
            // used and skipped generations. Never rewind to the frozen copy.
            if let Some(old) = saved.storage_entries.0.get_mut(key) {
                old.zeroize();
                old.push_str(value);
            }
        }
        saved.signal_nonce_counter = live
            .signal_nonce_counter
            .merge(&saved.signal_nonce_counter)?;
        for (context, root) in live.content_roots {
            if saved
                .content_roots
                .get(&context)
                .is_some_and(|old| old != &root)
            {
                return Err(Error::Protocol(
                    "frozen MLS snapshot conflicts with retained content root".to_owned(),
                ));
            }
            saved.content_roots.insert(context, root);
        }
        let record = MlsGroupStateRecord {
            group_id: frozen.group_id.clone(),
            actor_id: frozen.actor_id.clone(),
            endpoint: frozen.endpoint.clone(),
            epoch: frozen.epoch,
            updated_at: frozen.updated_at,
            serialized_state: Zeroizing::new(serde_json::to_vec(&saved)?),
        };
        let mut resumed = self.restore_candidate(&record)?;
        resumed
            .verify_governance_binding_for_next_epoch(binding)
            .map_err(|rejection| Error::Protocol(rejection.code().into()))?;
        if envelope.group_id != resumed.group_id()
            || Some(envelope.epoch) != resumed.epoch().checked_add(1)
        {
            return Err(Error::Protocol(
                "frozen MLS Commit has another group or epoch".into(),
            ));
        }
        resumed.verify_exact_own_pending_commit(envelope)?;
        let pending = resumed
            .group
            .pending_commit()
            .ok_or_else(|| Error::Protocol("frozen MLS Commit has no pending state".into()))?;
        let authenticated = decode_group_context_governance_binding(pending.group_context())?;
        crate::verify_historical_governance_binding(&authenticated, binding)
            .map_err(|rejection| Error::Protocol(rejection.code().into()))?;
        Ok(resumed)
    }
}
