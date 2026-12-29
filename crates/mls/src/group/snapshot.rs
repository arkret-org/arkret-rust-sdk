use super::*;

impl ArkretMlsGroup {
    fn snapshot_metadata(&self) -> Result<OpenMlsStateSnapshot> {
        self.require_complete_leaf_bindings()?;
        if self.has_pending_commit() != self.own_pending_commit_digest.is_some() {
            return Err(Error::Protocol(
                "MLS pending Commit has no exact wire binding".into(),
            ));
        }
        Ok(OpenMlsStateSnapshot {
            installed_recovery: self.installed_recovery.clone(),
            content_roots: BTreeMap::new(),
            context: ARKRET_OPENMLS_STATE_SNAPSHOT.to_owned(),
            group_id: self.group_id.clone(),
            scope: self.scope.clone(),
            epoch: self.epoch(),
            actor_id: self.identity.actor_id.clone(),
            endpoint: self.identity.endpoint.clone(),
            endpoint_auth_bundle: self.identity.endpoint_auth_bundle.clone(),
            profile: self.identity.profile().clone(),
            signer_public_key: encode(self.identity.signer.public()),
            storage_entries: PrivateEntries(BTreeMap::new()),
            leaf_bindings: self.leaf_bindings.clone(),
            signal_nonce_counter: self.signal_nonce_counter.clone(),
            own_pending_commit_digest: self.own_pending_commit_digest.clone(),
        })
    }

    pub fn export_state_record(&self) -> Result<MlsGroupStateRecord> {
        let mut snapshot = self.snapshot_metadata()?;
        snapshot.content_roots = self.content_roots.clone();
        snapshot.storage_entries =
            PrivateEntries(snapshot_provider_storage(&self.identity.provider)?);
        Ok(MlsGroupStateRecord {
            group_id: snapshot.group_id.clone(),
            actor_id: snapshot.actor_id.clone(),
            endpoint: snapshot.endpoint.clone(),
            epoch: snapshot.epoch,
            serialized_state: crate::provider::serialize_private(&snapshot)?,
            updated_at: arkret_canonical::Timestamp::now(),
        })
    }

    pub fn persist_state(&self, store: &mut impl MlsGroupStateSink) -> Result<()> {
        store
            .put_mls_group_state(self.export_state_record()?)
            .map_err(Into::into)
    }

    pub fn restore_from_state_record(record: &MlsGroupStateRecord) -> Result<Self> {
        Self::restore_checked(record, ArkretMlsIdentity::validate_local_authority)
    }

    /// Restore an isolated codec fixture with a preassigned actor ID.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn restore_test_codec_group(record: &MlsGroupStateRecord) -> Result<Self> {
        Self::restore_checked(record, ArkretMlsIdentity::validate_test_codec_authority)
    }

    // An internal fork retains exactly the already verified credential.
    // Never import different authority from an untrusted pending transition.
    pub(super) fn restore_candidate(&self, record: &MlsGroupStateRecord) -> Result<Self> {
        Self::restore_checked(record, |candidate| {
            if candidate.actor_id != self.identity.actor_id
                || candidate.endpoint != self.identity.endpoint
                || candidate.profile != self.identity.profile
                || candidate.signer.public() != self.identity.signer.public()
                || candidate.endpoint_auth_bundle != self.identity.endpoint_auth_bundle
            {
                return Err(Error::Protocol(
                    "MLS candidate changed local authority".into(),
                ));
            }
            candidate.validate_local_binding()
        })
    }

    pub(super) fn restore_checked(
        record: &MlsGroupStateRecord,
        check: impl FnOnce(&ArkretMlsIdentity) -> Result<()>,
    ) -> Result<Self> {
        let snapshot: OpenMlsStateSnapshot = serde_json::from_slice(&record.serialized_state)?;
        if snapshot.context != ARKRET_OPENMLS_STATE_SNAPSHOT {
            return Err(Error::Protocol(
                "unsupported OpenMLS state snapshot".to_owned(),
            ));
        }
        if snapshot.group_id != record.group_id
            || snapshot.epoch != record.epoch
            || snapshot.actor_id != record.actor_id
            || snapshot.endpoint != record.endpoint
        {
            return Err(Error::Protocol(
                "OpenMLS state snapshot metadata mismatch".to_owned(),
            ));
        }
        let provider = PrivateProvider::default();
        restore_provider_storage(&provider, &snapshot.storage_entries)?;
        Self::load_snapshot(snapshot, provider, check)
    }

    /// An isolated fork for public export only. It cannot be installed or
    /// persisted, and never needs the application's content root secrets.
    pub(super) fn public_export_candidate(&self) -> Result<Self> {
        let metadata = self.snapshot_metadata()?;
        let provider = PrivateProvider::default();
        let values = self
            .identity
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| Error::Protocol("OpenMLS storage lock poisoned".into()))?;
        *provider
            .storage()
            .values
            .write()
            .map_err(|_| Error::Protocol("OpenMLS storage lock poisoned".into()))? = values.clone();
        drop(values);
        Self::load_snapshot(metadata, provider, |candidate| {
            if candidate.signer.public() != self.identity.signer.public() {
                return Err(Error::Protocol("MLS candidate changed local signer".into()));
            }
            candidate.validate_local_binding()
        })
    }

    fn load_snapshot(
        snapshot: OpenMlsStateSnapshot,
        provider: PrivateProvider,
        check: impl FnOnce(&ArkretMlsIdentity) -> Result<()>,
    ) -> Result<Self> {
        // The persisted scope is what decides the handshake policy below, so a
        // snapshot whose scope does not derive its own group_id is rejected
        // here rather than quietly serving the wrong policy.
        let group_id = snapshot.scope.canonical_mls_group_id()?;
        if group_id != snapshot.group_id {
            return Err(Error::Protocol(
                "OpenMLS state snapshot scope does not derive its own group_id".to_owned(),
            ));
        }

        let signer_public_key = decode(&snapshot.signer_public_key)?;
        let signer = SignatureKeyPair::read(
            provider.storage(),
            &signer_public_key,
            ARKRET_MLS_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| Error::Protocol("OpenMLS signer is missing from snapshot".to_owned()))?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(
                snapshot.profile.credential_bytes(&snapshot.actor_id)?,
            )
            .into(),
            signature_key: signer.public().into(),
        };
        let raw_group_id = GroupId::from_slice(&decode(snapshot.group_id.as_str())?);
        let group = MlsGroup::load(provider.storage(), &raw_group_id)
            .map_err(mls_error)?
            .ok_or_else(|| Error::Protocol("OpenMLS group state is missing".to_owned()))?;
        if group.configuration().wire_format_policy() != handshake_policy(&snapshot.scope)? {
            return Err(Error::Protocol(
                "OpenMLS snapshot does not enforce the handshake wire-format policy its scope requires"
                    .to_owned(),
            ));
        }
        if group.epoch().as_u64() != snapshot.epoch {
            return Err(Error::Protocol(
                "OpenMLS restored epoch mismatch".to_owned(),
            ));
        }
        if group.pending_commit().is_some() != snapshot.own_pending_commit_digest.is_some() {
            return Err(Error::Protocol(
                "MLS snapshot pending Commit has no exact wire binding".into(),
            ));
        }

        let bindings = snapshot.leaf_bindings;
        let mut restored = Self {
            installed_recovery: snapshot.installed_recovery,
            identity: ArkretMlsIdentity {
                actor_id: snapshot.actor_id.clone(),
                endpoint: snapshot.endpoint.clone(),
                endpoint_auth_bundle: snapshot.endpoint_auth_bundle,
                profile: snapshot.profile,
                provider,
                signer,
                credential,
            },
            group,
            scope: snapshot.scope,
            group_id,
            leaf_bindings: BTreeMap::new(),
            signal_nonce_counter: snapshot.signal_nonce_counter,
            own_pending_commit_digest: snapshot.own_pending_commit_digest,
            content_roots: snapshot.content_roots,
        };
        check(&restored.identity)?;
        if restored.identity.signer.public() != signer_public_key.as_slice()
            || restored.group.ciphersuite() != ARKRET_MLS_CIPHERSUITE
        {
            return Err(Error::Protocol(
                "restored MLS signer or ciphersuite mismatch".into(),
            ));
        }
        let required = restored.required_keypackage_capabilities()?;
        validate_group_capability_floor(&restored.group, &required)?;
        if restored.group.is_active() {
            let own = restored
                .group
                .own_leaf_node()
                .ok_or_else(|| Error::Protocol("active MLS snapshot lacks local leaf".into()))?;
            if own.signature_key().as_slice() != restored.identity.signer.public()
                || crate::identity::endpoint_bundle_ref(own)?.as_ref()
                    != restored
                        .identity
                        .endpoint_auth_bundle
                        .as_ref()
                        .map(|entry| &entry.endpoint_bundle_ref)
            {
                return Err(Error::Protocol(
                    "MLS snapshot endpoint differs from local leaf".into(),
                ));
            }
        }
        restored.install_verified_leaf_bindings(bindings.into_values().collect())?;
        if restored.group.is_active() {
            restored.local_content_endpoint()?;
        }
        restored
            .signal_nonce_counter
            .validate(&restored.group_id(), restored.epoch())?;
        if let Some(context) = &restored.signal_nonce_counter.context
            && context.epoch == restored.epoch()
            && context != &restored.local_signal_nonce_context()?
        {
            return Err(Error::Protocol(
                "restored Signal allocator belongs to another accepted endpoint".into(),
            ));
        }
        if let Some(recovery) = &restored.installed_recovery {
            recovery.verify_group(&restored)?;
        }
        Ok(restored)
    }
}
