use super::*;

impl ArkretMlsGroup {
    /// Install an MLS Commit only after the containing Event has an accepted
    /// `StreamCommit` in the same independent Realm/Sidecar stream.
    /// `current` is the exact Station `MlsGroupValue` base result pinned
    /// before this transition; callers must not reconstruct it from the Event
    /// payload being verified.
    pub fn install_accepted_commit(
        &mut self,
        item: &CommittedEventFullView,
        current: &MlsGroupValue,
    ) -> Result<u64> {
        item.validate_shape()?;
        if item.event.kind != EventKind::MlsCommit {
            return Err(Error::Protocol(
                "accepted MLS transition must contain ak.mls.commit".to_owned(),
            ));
        }
        let payload = serde_json::from_value::<MlsCommitPayload>(serde_json::Value::Object(
            item.event.payload.clone().into_iter().collect(),
        ))?;
        payload.validate()?;
        if payload.governance_binding().effective_scope() != &item.event.scope_ref {
            return Err(Error::Protocol(
                "accepted MLS Commit payload differs from its independent Event stream".to_owned(),
            ));
        }
        let public_state = MlsGovernanceBindingPublicState::new(
            current.effective_scope.clone(),
            Some(current.current_mls_commit_event_ref.clone()),
            current.epoch,
            current.current_key_access_revision,
        );
        if let Some(recovery) = payload.recovery_binding() {
            let wire = decode(payload.commit_base64url())?;
            if let MlsMessageBodyIn::PublicMessage(message) =
                MlsMessageIn::tls_deserialize_exact(&wire)
                    .map_err(mls_error)?
                    .extract()
                && matches!(message.sender(), openmls::prelude::Sender::NewMemberCommit)
            {
                return self.merge_accepted_recovery_external_commit(
                    &payload.commit_envelope()?,
                    recovery,
                    &public_state,
                    payload.governance_binding(),
                );
            }
        }
        self.merge_accepted_commit_envelope(
            &payload.commit_envelope()?,
            &public_state,
            payload.governance_binding(),
        )
    }

    /// Bind a persisted accepted base Event to this group's actual installed
    /// GroupContext. The caller must independently verify this full Event's
    /// authority signature and its continuous stream before calling.
    pub fn verify_installed_historical_base(
        &self,
        predecessor: &CommittedEventFullView,
        installed_base: &EventId,
    ) -> Result<()> {
        predecessor.validate_shape()?;
        if &predecessor.event.event_id != installed_base
            || &predecessor.event.scope_ref != self.scope()
        {
            return Err(Error::Protocol(
                "historical MLS base differs from installed scope/reference".to_owned(),
            ));
        }
        let value =
            serde_json::Value::Object(predecessor.event.payload.clone().into_iter().collect());
        let binding = match predecessor.event.kind {
            EventKind::MlsGenesis => {
                let payload: arkret_models_kernel::events_payloads::MlsGenesisPayload =
                    serde_json::from_value(value)?;
                payload.validate()?;
                payload.governance_binding
            }
            EventKind::MlsCommit => {
                let payload: MlsCommitPayload = serde_json::from_value(value)?;
                payload.validate()?;
                if let Some(recovery) = &self.installed_recovery {
                    if payload.recovery_binding() != Some(&recovery.recovery)
                        || payload.governance_binding() != &recovery.binding
                        || payload.commit_envelope()? != recovery.commit
                    {
                        return Err(Error::Protocol(
                            "historical recovery base differs from frozen evidence".into(),
                        ));
                    }
                    return recovery.verify_group(self);
                }
                payload.governance_binding().clone()
            }
            _ => {
                return Err(Error::Protocol(
                    "historical MLS base is not Genesis or Commit".to_owned(),
                ));
            }
        };
        if binding.mls_group_id()? != self.group_id() || binding.next_epoch() != self.epoch() {
            return Err(Error::Protocol(
                "historical MLS base differs from actual installed group/epoch".to_owned(),
            ));
        }
        let extension = self
            .group
            .extensions()
            .unknown(MLS_GOVERNANCE_BINDING_EXTENSION_TYPE)
            .ok_or_else(|| {
                Error::Protocol("installed MLS governance binding is missing".to_owned())
            })?;
        let actual = MlsGovernanceBindingPayload::from_deterministic_cbor(&extension.0)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        crate::verify_historical_governance_binding(&actual, &binding)
            .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))?;
        Ok(())
    }

    /// Finish this device's durably staged Commit after recovering its exact
    /// accepted Event. The installed checkpoint supplies the accepted base
    /// Event; the authenticated pending GroupContext supplies the immutable
    /// historical binding. This cannot install a remote or newly authored
    /// transition and does not use a later current result as its base.
    pub fn install_recovered_own_commit(
        &mut self,
        item: &CommittedEventFullView,
        installed_base: &EventId,
    ) -> Result<u64> {
        item.validate_shape()?;
        if item.event.kind != EventKind::MlsCommit {
            return Err(Error::Protocol(
                "recovery requires an accepted MLS Commit".to_owned(),
            ));
        }
        let payload: MlsCommitPayload = serde_json::from_value(serde_json::Value::Object(
            item.event.payload.clone().into_iter().collect(),
        ))?;
        payload.validate()?;
        let binding = payload.governance_binding();
        if binding.effective_scope() != &item.event.scope_ref
            || binding.effective_scope() != self.scope()
            || binding.base_group_state_ref() != Some(installed_base)
            || binding.previous_epoch() != self.epoch()
        {
            return Err(Error::Protocol(
                "recovered MLS Commit differs from its installed base".to_owned(),
            ));
        }
        let envelope = payload.commit_envelope()?;
        if envelope.group_id != self.group_id()
            || Some(envelope.epoch) != self.epoch().checked_add(1)
        {
            return Err(Error::Protocol(
                "recovered MLS Commit is not the next local epoch".to_owned(),
            ));
        }
        self.verify_exact_own_pending_commit(&envelope)?;
        let pending = self
            .group
            .pending_commit()
            .ok_or_else(|| Error::Protocol("own MLS Commit has no pending state".to_owned()))?;
        let authenticated = decode_group_context_governance_binding(pending.group_context())?;
        let verified = crate::verify_historical_governance_binding(&authenticated, binding)
            .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))?;
        self.merge_verified_pending_commit(&envelope, verified)
    }

    /// Replay a remote Commit from a verified, authorized continuous stream.
    /// The caller pins the installed accepted base and verifies the Event's
    /// authority Commit before calling. Historical GroupContext evidence is
    /// compared to that immutable Event, never to today's key-access revision.
    /// Own pending commits must use their separate exact recovery path.
    pub fn install_recovered_remote_commit(
        &mut self,
        item: &CommittedEventFullView,
        installed_base: &EventId,
    ) -> Result<u64> {
        item.validate_shape()?;
        if item.event.kind != EventKind::MlsCommit {
            return Err(Error::Protocol(
                "recovery requires an accepted MLS Commit".to_owned(),
            ));
        }
        let payload: MlsCommitPayload = serde_json::from_value(serde_json::Value::Object(
            item.event.payload.clone().into_iter().collect(),
        ))?;
        payload.validate()?;
        let binding = payload.governance_binding();
        if binding.effective_scope() != &item.event.scope_ref
            || binding.effective_scope() != self.scope()
            || binding.base_group_state_ref() != Some(installed_base)
            || binding.previous_epoch() != self.epoch()
        {
            return Err(Error::Protocol(
                "recovered remote Commit differs from its installed base".to_owned(),
            ));
        }
        let envelope = payload.commit_envelope()?;
        if let Some(recovery) = payload.recovery_binding() {
            let wire = decode(payload.commit_base64url())?;
            if let MlsMessageBodyIn::PublicMessage(message) =
                MlsMessageIn::tls_deserialize_exact(&wire)
                    .map_err(mls_error)?
                    .extract()
                && matches!(message.sender(), openmls::prelude::Sender::NewMemberCommit)
            {
                let state = MlsGovernanceBindingPublicState::new(
                    self.scope().clone(),
                    Some(installed_base.clone()),
                    self.epoch(),
                    binding.key_access_revision(),
                );
                return self
                    .merge_accepted_recovery_external_commit(&envelope, recovery, &state, binding);
            }
        }
        if envelope.group_id != self.group_id()
            || Some(envelope.epoch) != self.epoch().checked_add(1)
        {
            return Err(Error::Protocol(
                "recovered remote Commit is not the next local epoch".to_owned(),
            ));
        }
        let bytes = decode(&envelope.commit)?;
        if canonical::sha256_digest(&bytes) != envelope.commit_digest.as_str() {
            return Err(Error::Protocol("MLS Commit hash mismatch".to_owned()));
        }
        let message = MlsMessageIn::tls_deserialize_exact(bytes.as_slice()).map_err(mls_error)?;
        let protocol = message
            .try_into_protocol_message()
            .map_err(|_| Error::Protocol("MLS Commit is not a protocol message".to_owned()))?;
        let processed = self
            .group
            .process_message(&self.identity.provider, protocol)
            .map_err(mls_error)?;
        let ProcessedMessageContent::StagedCommitMessage(commit) = processed.into_content() else {
            return Err(Error::Protocol(
                "remote recovery requires a remote staged Commit".to_owned(),
            ));
        };
        validate_staged_commit_capability_floor(&self.group, &self.identity.provider, &commit)?;
        let authenticated = decode_group_context_governance_binding(commit.group_context())?;
        let verified = crate::verify_historical_governance_binding(&authenticated, binding)
            .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))?;
        self.merge_verified_staged_commit(&envelope, *commit, verified)
    }

    pub(super) fn merge_accepted_recovery_external_commit(
        &mut self,
        envelope: &MlsCommitEnvelope,
        recovery: &arkret_models_crypto::ContentRecoveryBinding,
        current: &MlsGovernanceBindingPublicState,
        binding: &MlsGovernanceBindingPayload,
    ) -> Result<u64> {
        let bytes = decode(&envelope.commit)?;
        if envelope.group_id != self.group_id()
            || Some(envelope.epoch) != self.epoch().checked_add(1)
            || canonical::sha256_digest(&bytes) != envelope.commit_digest.as_str()
        {
            return Err(Error::Protocol(
                "recovery Commit differs from exact group, epoch or wire digest".into(),
            ));
        }
        let (info, tree) = self.public_group_state_bytes()?;
        let mut public = crate::MlsPublicGroupTracker::from_accepted_external(
            &info,
            &tree,
            self.group_id().as_str(),
            self.epoch(),
        )?;
        public.process_recovery_external_commit(&bytes, recovery, current, binding)?;
        let verified = crate::verify_governance_binding_against_public_state_and_payload(
            binding, current, binding,
        )
        .map_err(|error| Error::Protocol(error.code().into()))?;
        let mut candidate = self.restore_candidate(&self.export_state_record()?)?;
        let message = MlsMessageIn::tls_deserialize_exact(&bytes)
            .map_err(mls_error)?
            .try_into_protocol_message()
            .map_err(mls_error)?;
        let processed = candidate
            .group
            .process_message(&candidate.identity.provider, message)
            .map_err(mls_error)?;
        let ProcessedMessageContent::StagedCommitMessage(commit) = processed.into_content() else {
            return Err(Error::Protocol(
                "recovery did not stage an RFC Commit".into(),
            ));
        };
        validate_staged_commit_capability_floor(
            &candidate.group,
            &candidate.identity.provider,
            &commit,
        )?;
        let epoch = candidate.merge_verified_staged_commit(envelope, *commit, verified)?;
        candidate.installed_recovery = Some(InstalledMlsRecovery {
            base_group_info: info,
            base_ratchet_tree: tree,
            commit: envelope.clone(),
            recovery: recovery.clone(),
            binding: binding.clone(),
        });
        candidate
            .installed_recovery
            .as_ref()
            .expect("just installed")
            .verify_group(&candidate)?;
        *self = candidate;
        Ok(epoch)
    }

    pub(super) fn merge_accepted_commit_envelope(
        &mut self,
        envelope: &MlsCommitEnvelope,
        public_state: &MlsGovernanceBindingPublicState,
        event_payload_binding: &MlsGovernanceBindingPayload,
    ) -> Result<u64> {
        if envelope.group_id != self.group_id() {
            return Err(Error::Protocol(
                "MLS Commit group_id does not match the local group".to_owned(),
            ));
        }
        let expected_epoch = self
            .epoch()
            .checked_add(1)
            .ok_or_else(|| Error::Protocol("MLS epoch overflow".to_owned()))?;
        if envelope.epoch != expected_epoch {
            return Err(Error::Protocol(format!(
                "MLS Commit epoch {} is not the next local epoch {expected_epoch}",
                envelope.epoch
            )));
        }
        let commit_bytes = decode(&envelope.commit)?;
        let actual_commit_digest = canonical::sha256_digest(&commit_bytes);
        if actual_commit_digest != envelope.commit_digest.as_str() {
            return Err(Error::Protocol("MLS Commit hash mismatch".to_owned()));
        }

        if self.own_pending_commit_digest.as_ref() == Some(&envelope.commit_digest) {
            self.verify_exact_own_pending_commit(envelope)?;
            let verified = verify_group_context_governance_binding(
                self.group
                    .pending_commit()
                    .ok_or_else(|| Error::Protocol("own MLS Commit has no pending state".into()))?
                    .group_context(),
                public_state,
                event_payload_binding,
            )?;
            return self.merge_verified_pending_commit(envelope, verified);
        }

        let message =
            MlsMessageIn::tls_deserialize_exact(commit_bytes.as_slice()).map_err(mls_error)?;
        let protocol_message = message
            .try_into_protocol_message()
            .map_err(|_| Error::Protocol("MLS Commit is not a protocol message".to_owned()))?;
        let processed = self
            .group
            .process_message(&self.identity.provider, protocol_message)
            .map_err(mls_error)?;

        match processed.into_content() {
            ProcessedMessageContent::OwnPendingCommit => Err(Error::Protocol(
                "own MLS Commit differs from its exact staged wire binding".into(),
            )),
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                validate_staged_commit_capability_floor(
                    &self.group,
                    &self.identity.provider,
                    &commit,
                )?;
                let verified = verify_group_context_governance_binding(
                    commit.group_context(),
                    public_state,
                    event_payload_binding,
                )?;
                self.merge_verified_staged_commit(envelope, *commit, verified)
            }
            _ => Err(Error::Protocol("expected MLS Commit".to_owned())),
        }
    }

    pub(super) fn verify_exact_own_pending_commit(
        &mut self,
        envelope: &MlsCommitEnvelope,
    ) -> Result<()> {
        if self.own_pending_commit_digest.as_ref() != Some(&envelope.commit_digest)
            || !self.has_pending_commit()
            || envelope.group_id != self.group_id()
            || Some(envelope.epoch) != self.epoch().checked_add(1)
        {
            return Err(Error::Protocol(
                "MLS state is not the exact own pending Commit".into(),
            ));
        }
        let bytes = decode(&envelope.commit)?;
        if canonical::sha256_digest(&bytes) != envelope.commit_digest.as_str() {
            return Err(Error::Protocol("MLS Commit hash mismatch".into()));
        }
        let protocol = MlsMessageIn::tls_deserialize_exact(bytes.as_slice())
            .map_err(mls_error)?
            .try_into_protocol_message()
            .map_err(|_| Error::Protocol("MLS Commit is not a protocol message".into()))?;
        self.scope.requires_public_mls_handshake()?;
        if protocol.group_id() != self.group.group_id()
            || protocol.epoch().as_u64() != self.epoch()
            || protocol.content_type() != ContentType::Commit
            || protocol.wire_format() != WireFormat::PublicMessage
        {
            return Err(Error::Protocol(
                "own MLS Commit has another framing or handshake policy".into(),
            ));
        }
        let processed = self
            .group
            .process_message(&self.identity.provider, protocol)
            .map_err(mls_error)?;
        if !matches!(
            processed.into_content(),
            ProcessedMessageContent::OwnPendingCommit
        ) {
            return Err(Error::Protocol(
                "MLS state is not the exact own pending Commit".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn merge_verified_pending_commit(
        &mut self,
        envelope: &MlsCommitEnvelope,
        _verified: VerifiedMlsGovernanceBinding,
    ) -> Result<u64> {
        // The original staged wire identity and pending GroupContext have
        // been verified. Authority acceptance is required before this mutation.
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(mls_error)?;
        let applied_epoch = self.epoch();
        if applied_epoch != envelope.epoch {
            return Err(Error::Protocol(
                "pending MLS Commit epoch mismatch".to_owned(),
            ));
        }
        self.leaf_bindings.clear();
        self.own_pending_commit_digest = None;
        self.installed_recovery = None;
        Ok(applied_epoch)
    }

    pub(super) fn merge_verified_staged_commit(
        &mut self,
        envelope: &MlsCommitEnvelope,
        commit: StagedCommit,
        _verified: VerifiedMlsGovernanceBinding,
    ) -> Result<u64> {
        self.group
            .merge_staged_commit(&self.identity.provider, commit)
            .map_err(mls_error)?;
        let applied_epoch = self.epoch();
        if applied_epoch != envelope.epoch {
            return Err(Error::Protocol(format!(
                "MLS Commit entered epoch {applied_epoch}, envelope declared {}",
                envelope.epoch
            )));
        }
        // A transition may add, remove, or replace occupied leaves. The old
        // map is never a valid compatibility fallback; the caller must install
        // the every-and-only accepted-transition binding before roster access.
        self.leaf_bindings.clear();
        self.own_pending_commit_digest = None;
        self.installed_recovery = None;
        Ok(applied_epoch)
    }
}
