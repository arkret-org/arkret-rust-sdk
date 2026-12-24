use super::*;

impl ArkretMlsGroup {
    /// Consume an authority-queued Welcome only after resolving the exact
    /// accepted Commit Event it names. Producer-proof verification is a
    /// prerequisite performed by the caller against the accepted producer
    /// identity; this method validates every MLS and stream binding.
    pub fn join_from_verified_welcome_delivery(
        identity: ArkretMlsIdentity,
        delivery: &MlsWelcomeDelivery,
        accepted_commit: &CommittedEventFullView,
    ) -> Result<Self> {
        Self::install_verified_welcome(identity, delivery, accepted_commit, None)
    }

    /// Replace the previous local snapshot only after the caller verified the
    /// contiguous accepted removal and re-add of this exact endpoint. The
    /// caller must persist the new snapshot and consume record atomically.
    pub fn rejoin_after_verified_removal(
        &self,
        identity: ArkretMlsIdentity,
        delivery: &MlsWelcomeDelivery,
        accepted_commit: &CommittedEventFullView,
    ) -> Result<Self> {
        Self::install_verified_welcome(identity, delivery, accepted_commit, Some(self))
    }

    fn install_verified_welcome(
        identity: ArkretMlsIdentity,
        delivery: &MlsWelcomeDelivery,
        accepted_commit: &CommittedEventFullView,
        prior: Option<&Self>,
    ) -> Result<Self> {
        delivery.validate_shape()?;
        accepted_commit.validate_shape()?;
        if accepted_commit.event.kind != EventKind::MlsCommit
            || delivery.commit_event_ref != accepted_commit.event.event_id
            || delivery.effective_scope != accepted_commit.event.scope_ref
        {
            return Err(Error::Protocol(
                "MLS Welcome does not name the exact accepted Commit Event".to_owned(),
            ));
        }
        let expected_stream = StreamRef::from_scope(&delivery.effective_scope, None)?;
        if accepted_commit.commit.stream_ref != expected_stream {
            return Err(Error::Protocol(
                "MLS Welcome Commit is in a different independent stream".to_owned(),
            ));
        }
        let commit_payload = serde_json::from_value::<MlsCommitPayload>(
            serde_json::Value::Object(accepted_commit.event.payload.clone().into_iter().collect()),
        )?;
        commit_payload.validate()?;
        if commit_payload.governance_binding().effective_scope() != &delivery.effective_scope {
            return Err(Error::Protocol(
                "MLS Welcome scope differs from the accepted Commit payload".to_owned(),
            ));
        }
        let recipient_matches = match (&identity.endpoint, &delivery.recipient_endpoint) {
            (
                MlsEndpointIdentity::RealmDevice {
                    realm_actor_id,
                    device_id,
                },
                EndpointId::Device {
                    device_id: delivered_device,
                },
            ) => {
                device_id == delivered_device
                    && delivery.recipient_actor_id.as_realm_actor_id() == Some(realm_actor_id)
            }
            (
                MlsEndpointIdentity::HumanDevice {
                    principal_id,
                    device_id,
                },
                EndpointId::Device {
                    device_id: delivered_device,
                },
            ) => {
                device_id == delivered_device
                    && delivery.recipient_actor_id.signing_principal_id() == Some(principal_id)
            }
            (
                MlsEndpointIdentity::AgentRuntime {
                    agent_id,
                    verification_method,
                    ..
                },
                EndpointId::AgentRuntime {
                    verification_method: delivered_method,
                },
            ) => {
                verification_method == delivered_method
                    && delivery.recipient_actor_id.signing_principal_id() == Some(agent_id)
            }
            _ => false,
        };
        if !recipient_matches || delivery.recipient_actor_id != identity.actor_id {
            return Err(Error::Protocol(
                "MLS Welcome recipient does not match this endpoint".to_owned(),
            ));
        }

        if let Some(previous) = prior
            && (previous.identity().actor_id != identity.actor_id
                || previous.identity().endpoint != identity.endpoint
                || previous.identity().credential.signature_key
                    != identity.credential.signature_key
                || previous.group_id().as_str() != commit_payload.mls_group_id()?.as_str()
                || previous.epoch().checked_add(2) != Some(commit_payload.next_epoch()))
        {
            return Err(Error::Protocol(
                "Welcome reentry differs from the previous endpoint, group or epoch".into(),
            ));
        }

        let welcome_bytes = decode(delivery.ciphertext_base64url.as_str())?;
        let message =
            MlsMessageIn::tls_deserialize_exact(welcome_bytes.as_slice()).map_err(mls_error)?;
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            return Err(Error::Protocol(
                "MLS delivery does not contain a Welcome".to_owned(),
            ));
        };
        let builder = StagedWelcome::build_from_welcome(
            &identity.provider,
            &MlsGroupJoinConfig::default(),
            welcome,
        )
        .map_err(mls_error)?;
        let builder = if prior.is_some() {
            builder.replace_old_group()
        } else {
            builder
        };
        let package = builder
            .processed_welcome()
            .own_key_package()
            .ok_or_else(|| Error::Protocol("Welcome has no matching original KeyPackage".into()))?;
        let accepted_at: u64 = accepted_commit
            .commit
            .committed_at
            .as_second()
            .try_into()
            .map_err(|_| Error::Protocol("Welcome admission predates Unix epoch".into()))?;
        let lifetime = package.life_time();
        // OpenMLS uses different SystemTime types on native and WASM. The
        // wire lifetime is the same inclusive-start, exclusive-end interval.
        if accepted_at < lifetime.not_before() || accepted_at >= lifetime.not_after() {
            return Err(Error::Protocol(
                "Welcome admission is outside the original KeyPackage lifetime".into(),
            ));
        }
        // Existing members' leaf lifetimes were checked on their own Add.
        let staged_welcome = builder
            .skip_lifetime_validation()
            .build()
            .map_err(mls_error)?;
        let context = staged_welcome.group_context();
        if encode(context.group_id().as_slice()) != commit_payload.mls_group_id()?.as_str()
            || context.epoch().as_u64() != commit_payload.next_epoch()
        {
            return Err(Error::Protocol(
                "MLS Welcome authenticated group state differs from the accepted Commit".to_owned(),
            ));
        }
        let authenticated_binding = decode_group_context_governance_binding(context)?;
        let verified = crate::verify_historical_governance_binding(
            &authenticated_binding,
            commit_payload.governance_binding(),
        )
        .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))?;
        Self::join_staged_welcome(
            identity,
            &delivery.effective_scope,
            staged_welcome,
            verified,
        )
    }

    pub(super) fn join_staged_welcome(
        identity: ArkretMlsIdentity,
        scope: &ScopeRef,
        staged_welcome: StagedWelcome,
        _verified: VerifiedMlsGovernanceBinding,
    ) -> Result<Self> {
        let context = staged_welcome.group_context();
        // The joiner is told which scope it is joining; it cannot read that
        // back out of the authenticated group_id, so it checks the two agree
        // instead. A Welcome whose group_id is not this scope's derivation is
        // a Welcome into a different group.
        let group_id = scope.canonical_mls_group_id()?;
        if encode(context.group_id().as_slice()) != group_id.as_str() {
            return Err(Error::Protocol(
                "MLS Welcome group_id is not the derivation of the named effective scope"
                    .to_owned(),
            ));
        }
        // Like a group it creates, a joined member carries the ratchet tree
        // in every Welcome it seals: a member it adds has no other source
        // for the tree.
        let join_config = MlsGroupJoinConfig::builder()
            .wire_format_policy(handshake_policy(scope)?)
            .use_ratchet_tree_extension(true)
            .build();
        let required = group_required_capabilities(context.extensions())?;
        let required_refs = required.iter().map(String::as_str).collect::<Vec<_>>();
        validate_required_keypackage_capabilities(
            &required_refs,
            crate::identity::ARKRET_MLS_KEY_PACKAGE_CAPABILITIES,
        )
        .map_err(|error| Error::Protocol(error.to_string()))?;

        let mut group = staged_welcome
            .into_group(&identity.provider)
            .map_err(mls_error)?;
        group
            .set_configuration(identity.provider.storage(), &join_config)
            .map_err(mls_error)?;
        if let Err(error) = validate_group_capability_floor(&group, &required) {
            group
                .delete(identity.provider.storage())
                .map_err(mls_error)?;
            return Err(error);
        }
        Ok(Self {
            identity,
            group,
            scope: scope.clone(),
            group_id,
            installed_recovery: None,
            leaf_bindings: BTreeMap::new(),
            signal_nonce_counter: Default::default(),
            own_pending_commit_digest: None,
            content_roots: BTreeMap::new(),
        })
    }
}
