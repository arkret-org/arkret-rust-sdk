use super::*;

/// Exact accepted creation and its authority-root resolution retained by the
/// transaction. Shape checks cannot replace producer/Commit/route verification.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapAcceptedCreate {
    pub(super) accepted_event: Event,
    pub(super) covering_commit: arkret_wire::StreamCommit,
    pub(super) digest_suite: arkret_canonical::DigestSuite,
    pub(super) accepted_bytes_digest: arkret_wire::Hash,
    pub(super) authority_root: MlsCreatorBootstrapAuthority,
}

/// Local retention of one exact row from the authenticated own-Station self
/// keys/query surface. It is not portable origin evidence and must never be
/// exposed to a peer as an attestation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapDeviceAuthority {
    pub(super) account_id: arkret_wire::AccountId,
    pub(super) device_id: DeviceId,
    pub(super) signer_evidence_ref: arkret_wire::SignerEvidenceRef,
    pub(super) projection: arkret_models_crypto::VerifiedDeviceProjection,
    pub(super) generation: arkret_models_crypto::DeviceGenerationState,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub(super) verified_at: arkret_canonical::Timestamp,
}

impl MlsCreatorBootstrapDeviceAuthority {
    pub fn from_self_keys_query(
        intent: &MlsCreatorBootstrapIntent,
        outcome: &arkret_models_crypto::KeysQueryResponseBody,
        verified_at: arkret_canonical::Timestamp,
    ) -> Result<Self> {
        outcome.validate()?;
        let account_id = intent.owner_actor_id().as_account_id().ok_or_else(|| {
            WireError::Protocol("Device creator needs an exact Account ActorId".into())
        })?;
        let row = outcome
            .devices_for(account_id)
            .and_then(|rows| rows.get(intent.creator_device_id()))
            .ok_or_else(|| {
                WireError::Protocol("creator Device authorization unavailable".into())
            })?;
        row.validate_projection()?;
        let generation = outcome
            .generation_for(account_id)
            .ok_or_else(|| WireError::Protocol("creator Device generation unavailable".into()))?;
        let value = Self {
            account_id: account_id.clone(),
            device_id: intent.creator_device_id().clone(),
            signer_evidence_ref: row.signer_evidence_ref.clone(),
            projection: row.device_projection.clone(),
            generation: generation.clone(),
            verified_at: arkret_canonical::normalize_timestamp_canonical(verified_at),
        };
        value.validate_binding(intent)?;
        Ok(value)
    }

    pub fn validate_binding(&self, intent: &MlsCreatorBootstrapIntent) -> Result<()> {
        let window = &self.projection.authorization_window;
        self.signer_evidence_ref.content_digest()?;
        if intent.owner_actor_id().as_account_id() != Some(&self.account_id)
            || intent.creator_device_id() != &self.device_id
            || intent.creator_endpoint()
                != &(arkret_wire::EndpointId::Device {
                    device_id: self.device_id.clone(),
                })
            || self.projection.device_status != arkret_models_crypto::DeviceStatus::Active
            || self.projection.authorized_device_generation
                != self.generation.current_device_generation
            || self.projection.attested_at > self.verified_at
            || self.verified_at >= self.projection.expires_at
            || self.verified_at < window.not_before
            || window.expires_at.is_some_and(|at| self.verified_at >= at)
        {
            return Err(WireError::Protocol("creator Device evidence does not bind the exact current endpoint at the verified cut".into()));
        }
        Ok(())
    }

    pub fn projection(&self) -> &arkret_models_crypto::VerifiedDeviceProjection {
        &self.projection
    }
}

/// One immutable local pin of independently verified authority/current data
/// and the exact original proposal. Cryptographic and authenticated transport
/// verification are host duties, before the atomic pin commit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapGovernanceEvidence {
    pub(super) accepted_create: MlsCreatorBootstrapAcceptedCreate,
    #[serde(with = "arkret_wire::stored_snapshot")]
    pub(super) genesis_absence: arkret_wire::RealmStateSnapshot,
    pub(super) creator_authority: MlsCreatorBootstrapEndpointAuthority,
    pub(super) canonical_proposal_bytes: Vec<u8>,
    pub(super) proposal_digest: arkret_wire::Hash,
    pub(super) governance_binding: MlsGovernanceBindingPayload,
}

impl MlsCreatorBootstrapGovernanceEvidence {
    pub fn new_device(
        intent: &MlsCreatorBootstrapIntent,
        accepted_create: MlsCreatorBootstrapAcceptedCreate,
        genesis_absence: arkret_wire::RealmStateSnapshot,
        creator_device_authority: MlsCreatorBootstrapDeviceAuthority,
    ) -> Result<Self> {
        Self::new_with_endpoint_authority(
            intent,
            accepted_create,
            genesis_absence,
            MlsCreatorBootstrapEndpointAuthority::Device(creator_device_authority),
        )
    }

    pub fn new_with_endpoint_authority(
        intent: &MlsCreatorBootstrapIntent,
        accepted_create: MlsCreatorBootstrapAcceptedCreate,
        genesis_absence: arkret_wire::RealmStateSnapshot,
        creator_authority: MlsCreatorBootstrapEndpointAuthority,
    ) -> Result<Self> {
        let canonical_proposal_bytes = arkret_canonical::canonical_json_bytes(intent.proposal())?;
        let proposal_digest = arkret_wire::Hash::new(arkret_canonical::canonical::digest(
            accepted_create.digest_suite(),
            &canonical_proposal_bytes,
        ))?;
        let value = Self {
            accepted_create,
            genesis_absence,
            creator_authority,
            canonical_proposal_bytes,
            proposal_digest,
            governance_binding: intent.proposal().proposed_group_genesis_binding().clone(),
        };
        value.validate_binding(intent)?;
        Ok(value)
    }

    pub fn validate_binding(&self, intent: &MlsCreatorBootstrapIntent) -> Result<()> {
        self.accepted_create.validate_binding(intent)?;
        validate_creator_genesis_absence_snapshot(
            intent,
            &self.accepted_create,
            &self.genesis_absence,
        )?;
        self.creator_authority.validate_binding(intent)?;
        let verified_at = self.creator_authority.verified_at();
        self.accepted_create
            .authority_root
            .validate_fresh_at(verified_at)?;
        if !arkret_wire::ProtocolTimeToleranceScenario::GenesisAbsence
            .accepts_at(self.genesis_absence.created_at, verified_at)
        {
            return Err(WireError::Protocol("creator pin does not bind fresh authority and current evidence at the verified cut".into()));
        }
        if self.canonical_proposal_bytes
            != arkret_canonical::canonical_json_bytes(intent.proposal())?
            || self.proposal_digest.as_str()
                != arkret_canonical::canonical::digest(
                    self.accepted_create.digest_suite(),
                    &self.canonical_proposal_bytes,
                )
            || &self.governance_binding != intent.proposal().proposed_group_genesis_binding()
        {
            return Err(WireError::Protocol(
                "pinned creator proposal or binding changed".into(),
            ));
        }
        Ok(())
    }

    pub fn accepted_create(&self) -> &MlsCreatorBootstrapAcceptedCreate {
        &self.accepted_create
    }
    pub fn governance_binding(&self) -> &MlsGovernanceBindingPayload {
        &self.governance_binding
    }
    #[cfg(test)]
    pub(super) fn device_authority_mut(&mut self) -> &mut MlsCreatorBootstrapDeviceAuthority {
        match &mut self.creator_authority {
            MlsCreatorBootstrapEndpointAuthority::Device(value) => value,
            _ => panic!("Device fixture required"),
        }
    }

    pub fn creator_authority(&self) -> &MlsCreatorBootstrapEndpointAuthority {
        &self.creator_authority
    }
    pub fn creator_device_authority(&self) -> Result<&MlsCreatorBootstrapDeviceAuthority> {
        match &self.creator_authority {
            MlsCreatorBootstrapEndpointAuthority::Device(value) => Ok(value),
            _ => Err(WireError::Protocol(
                "creator endpoint is not a Device".into(),
            )),
        }
    }
}

/// One immutable epoch-zero recovery unit. The private bytes are an opaque
/// device-secret envelope; the host decrypts and restores them to verify the
/// MLS engine output against both exact public byte strings before use.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapEpochZero {
    pub(super) encrypted_private_state: Vec<u8>,
    pub(super) group_info_bytes: Vec<u8>,
    pub(super) ratchet_tree_bytes: Vec<u8>,
    pub(super) unsigned_genesis: arkret_wire::AuthoredEvent,
}

impl MlsCreatorBootstrapEpochZero {
    pub fn new(
        intent: &MlsCreatorBootstrapIntent,
        evidence: &MlsCreatorBootstrapGovernanceEvidence,
        encrypted_private_state: Vec<u8>,
        group_info_bytes: Vec<u8>,
        ratchet_tree_bytes: Vec<u8>,
        unsigned_genesis: arkret_wire::AuthoredEvent,
    ) -> Result<Self> {
        let value = Self {
            encrypted_private_state,
            group_info_bytes,
            ratchet_tree_bytes,
            unsigned_genesis,
        };
        value.validate_binding(intent, evidence)?;
        Ok(value)
    }

    pub fn validate_binding(
        &self,
        intent: &MlsCreatorBootstrapIntent,
        evidence: &MlsCreatorBootstrapGovernanceEvidence,
    ) -> Result<()> {
        evidence.validate_binding(intent)?;
        let event = self.unsigned_genesis.event();
        self.unsigned_genesis.verify_identity()?;
        let payload = self.payload()?;
        payload.validate()?;
        let blob_ref = |bytes: &[u8]| {
            format!(
                "ak:blob:{}",
                arkret_canonical::canonical::digest(arkret_canonical::DigestSuite::Sha256, bytes)
            )
        };
        if self.encrypted_private_state.is_empty()
            || self.group_info_bytes.is_empty()
            || self.ratchet_tree_bytes.is_empty()
            || event.producer_proof.is_some()
            || event.kind != EventKind::MlsGenesis
            || &event.actor_id != intent.owner_actor_id()
            || &event.scope_ref != intent.effective_scope()
            || event.realm_id().as_ref() != intent.effective_scope().realm_id()
            || self.unsigned_genesis.digest_suite() != evidence.accepted_create.digest_suite()
            || payload.governance_binding != evidence.governance_binding
            || !arkret_wire::generated::security_strings::MLS_CIPHERSUITES
                .iter()
                .any(|suite| {
                    suite.canonical_id == payload.cipher_suite.as_str()
                        && suite.status == "active"
                        && suite.profile_gate.is_none()
                })
            || &payload.creator_leaf_authority.endpoint != intent.creator_endpoint()
            || payload.creator_leaf_authority.authorization_event_ref
                != *evidence.creator_authority.authorization_event_ref()
            || payload.group_info_ref.as_str() != blob_ref(&self.group_info_bytes)
            || payload.ratchet_tree_ref.as_str() != blob_ref(&self.ratchet_tree_bytes)
        {
            return Err(WireError::Protocol("creator epoch-zero unit changed its scope, author, binding, public material or unsigned core".into()));
        }
        Ok(())
    }

    pub fn payload(&self) -> Result<arkret_models_kernel::events_payloads::mls::MlsGenesisPayload> {
        serde_json::from_value(serde_json::Value::Object(
            self.unsigned_genesis.payload.clone().into_iter().collect(),
        ))
        .map_err(|error| {
            WireError::Protocol(format!("invalid creator unsigned Genesis payload: {error}"))
        })
    }
    pub fn encrypted_private_state(&self) -> &[u8] {
        &self.encrypted_private_state
    }
    pub fn group_info_bytes(&self) -> &[u8] {
        &self.group_info_bytes
    }
    pub fn ratchet_tree_bytes(&self) -> &[u8] {
        &self.ratchet_tree_bytes
    }
    pub fn unsigned_genesis(&self) -> &arkret_wire::AuthoredEvent {
        &self.unsigned_genesis
    }
}

/// The one signed original associated with its queue ledger by Event id.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapQueuedGenesis {
    pub(super) signed_genesis: arkret_wire::AuthoredEvent,
    pub(super) canonical_signed_bytes: Vec<u8>,
    pub(super) canonical_bytes_digest: arkret_wire::Hash,
    pub(super) outbound_queue_item_id: EventId,
}

impl MlsCreatorBootstrapQueuedGenesis {
    pub fn new(
        intent: &MlsCreatorBootstrapIntent,
        epoch_zero: &MlsCreatorBootstrapEpochZero,
        signed_genesis: arkret_wire::AuthoredEvent,
    ) -> Result<Self> {
        let bytes = arkret_canonical::canonical_json_bytes(signed_genesis.event())?;
        let value = Self {
            outbound_queue_item_id: signed_genesis.event_id().clone(),
            canonical_bytes_digest: arkret_wire::Hash::new(arkret_canonical::canonical::digest(
                signed_genesis.digest_suite(),
                &bytes,
            ))?,
            canonical_signed_bytes: bytes,
            signed_genesis,
        };
        value.validate_binding(intent, epoch_zero)?;
        Ok(value)
    }
    pub fn validate_binding(
        &self,
        intent: &MlsCreatorBootstrapIntent,
        epoch_zero: &MlsCreatorBootstrapEpochZero,
    ) -> Result<()> {
        self.signed_genesis.verify_identity()?;
        let event = self.signed_genesis.event();
        event.validate_proof_bindings_with_digest_suite(self.signed_genesis.digest_suite())?;
        let proof = event
            .producer_proof
            .as_ref()
            .ok_or_else(|| WireError::Protocol("creator queue requires a signed Genesis".into()))?;
        let mut unsigned = self.signed_genesis.clone();
        unsigned.clear_producer_proof();
        if &unsigned != epoch_zero.unsigned_genesis()
            || proof.verification_method != *intent.creator_signer_method()
            || self.outbound_queue_item_id != event.event_id
            || self.canonical_signed_bytes != arkret_canonical::canonical_json_bytes(event)?
            || self.canonical_bytes_digest.as_str()
                != arkret_canonical::canonical::digest(
                    self.signed_genesis.digest_suite(),
                    &self.canonical_signed_bytes,
                )
        {
            return Err(WireError::Protocol(
                "creator queue changed the frozen unsigned core, original signer or signed bytes"
                    .into(),
            ));
        }
        Ok(())
    }
    pub fn signed_genesis(&self) -> &arkret_wire::AuthoredEvent {
        &self.signed_genesis
    }
    pub fn outbound_queue_item_id(&self) -> &EventId {
        &self.outbound_queue_item_id
    }
}

/// Exact accepted Genesis and the independently verified authority root.
/// Hosts authenticate the complete stream before constructing this carrier.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapAcceptedGenesis {
    pub(super) accepted: arkret_wire::CommittedEventFullView,
    pub(super) canonical_accepted_bytes: Vec<u8>,
    pub(super) accepted_bytes_digest: arkret_wire::Hash,
    pub(super) authority_root: MlsCreatorBootstrapAuthority,
}

impl MlsCreatorBootstrapAcceptedGenesis {
    pub fn new(
        intent: &MlsCreatorBootstrapIntent,
        queued: &MlsCreatorBootstrapQueuedGenesis,
        accepted: arkret_wire::CommittedEventFullView,
        authority_root: impl Into<MlsCreatorBootstrapAuthority>,
    ) -> Result<Self> {
        let authority_root = authority_root.into();
        let bytes = arkret_canonical::canonical_json_bytes(&accepted.event)?;
        let value = Self {
            accepted_bytes_digest: arkret_wire::Hash::new(arkret_canonical::canonical::digest(
                queued.signed_genesis.digest_suite(),
                &bytes,
            ))?,
            canonical_accepted_bytes: bytes,
            accepted,
            authority_root,
        };
        value.validate_binding(intent, queued)?;
        Ok(value)
    }
    pub fn validate_binding(
        &self,
        intent: &MlsCreatorBootstrapIntent,
        queued: &MlsCreatorBootstrapQueuedGenesis,
    ) -> Result<()> {
        self.accepted.validate_shape()?;
        self.authority_root.validate_shape()?;
        self.authority_root
            .validate_accepted_commit(&self.accepted.commit)?;
        self.authority_root.validate_holder(intent)?;
        let suite = queued.signed_genesis.digest_suite();
        self.accepted
            .event
            .verify_event_id_matches_content_with_digest_suite(suite)?;
        self.accepted
            .event
            .validate_proof_bindings_with_digest_suite(suite)?;
        if self.accepted.event != *queued.signed_genesis.event()
            || self.canonical_accepted_bytes != queued.canonical_signed_bytes
            || self.canonical_accepted_bytes
                != arkret_canonical::canonical_json_bytes(&self.accepted.event)?
            || self.accepted_bytes_digest != queued.canonical_bytes_digest
            || Some(self.authority_root.realm_id()) != intent.effective_scope().realm_id()
            || self.accepted.commit.governance_generation > self.authority_root.generation()
        {
            return Err(WireError::Protocol(
                "accepted Genesis does not bind the exact frozen signed bytes and authority".into(),
            ));
        }
        Ok(())
    }
    pub fn accepted(&self) -> &arkret_wire::CommittedEventFullView {
        &self.accepted
    }
    pub fn accepted_bytes_digest(&self) -> &arkret_wire::Hash {
        &self.accepted_bytes_digest
    }
}

/// A distinct accepted slot winner. The host authenticates its covering
/// Commit, full authority chain and exact current cut before construction.
/// This carrier never licenses adoption of the losing private state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapWinner {
    pub(super) accepted_create: Box<MlsCreatorBootstrapAcceptedCreate>,
    pub(super) accepted: arkret_wire::CommittedEventFullView,
    pub(super) canonical_accepted_bytes: Vec<u8>,
    pub(super) accepted_bytes_digest: arkret_wire::Hash,
    pub(super) digest_suite: arkret_canonical::DigestSuite,
    pub(super) immutable_genesis_binding: MlsGovernanceBindingPayload,
    pub(super) authority_root: MlsCreatorBootstrapAuthority,
}

impl MlsCreatorBootstrapWinner {
    pub fn new(
        record: &MlsCreatorBootstrapRecord,
        accepted: arkret_wire::CommittedEventFullView,
        authority_root: impl Into<MlsCreatorBootstrapAuthority>,
    ) -> Result<Self> {
        let authority_root = authority_root.into();
        let create = record.accepted_create().ok_or_else(|| {
            WireError::Protocol("creator winner requires accepted scope create".into())
        })?;
        let value = Self::from_accepted(record.intent(), create.clone(), accepted, authority_root)?;
        value.validate_binding(record)?;
        Ok(value)
    }

    /// A winner may precede the local accepted-create checkpoint. The host
    /// authenticates both originals without ever inventing an absent result.
    pub fn from_accepted(
        intent: &MlsCreatorBootstrapIntent,
        accepted_create: MlsCreatorBootstrapAcceptedCreate,
        accepted: arkret_wire::CommittedEventFullView,
        authority_root: impl Into<MlsCreatorBootstrapAuthority>,
    ) -> Result<Self> {
        let authority_root = authority_root.into();
        accepted_create.validate_binding(intent)?;
        let suite = accepted_create.digest_suite();
        let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
            serde_json::from_value(serde_json::Value::Object(
                accepted.event.payload.clone().into_iter().collect(),
            ))
            .map_err(|error| {
                WireError::Protocol(format!("invalid winning Genesis payload: {error}"))
            })?;
        let bytes = arkret_canonical::canonical_json_bytes(&accepted.event)?;
        let value = Self {
            accepted_create: Box::new(accepted_create),
            accepted_bytes_digest: arkret_wire::Hash::new(arkret_canonical::canonical::digest(
                suite, &bytes,
            ))?,
            canonical_accepted_bytes: bytes,
            digest_suite: suite,
            accepted,
            immutable_genesis_binding: payload.governance_binding,
            authority_root,
        };
        value.validate_scope_binding(intent, suite)?;
        Ok(value)
    }
    pub(super) fn validate_scope_binding(
        &self,
        intent: &MlsCreatorBootstrapIntent,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.accepted_create.validate_binding(intent)?;
        if self.accepted_create.digest_suite() != suite {
            return Err(WireError::Protocol(
                "creator winner changed original create digest suite".into(),
            ));
        }
        self.accepted.validate_shape()?;
        self.authority_root.validate_shape()?;
        self.authority_root
            .validate_accepted_commit(&self.accepted.commit)?;
        self.authority_root.validate_holder(intent)?;
        self.accepted
            .event
            .verify_event_id_matches_content_with_digest_suite(self.digest_suite)?;
        self.accepted
            .event
            .validate_proof_bindings_with_digest_suite(self.digest_suite)?;
        let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
            serde_json::from_value(serde_json::Value::Object(
                self.accepted.event.payload.clone().into_iter().collect(),
            ))
            .map_err(|error| {
                WireError::Protocol(format!("invalid winning Genesis payload: {error}"))
            })?;
        payload.validate()?;
        let producer = self.accepted.event.account_device_producer()?;
        let endpoint_matches = match &payload.creator_leaf_authority.endpoint {
            arkret_wire::EndpointId::Device { device_id } => {
                producer.is_some_and(|producer| &producer.device_id == device_id)
            }
            arkret_wire::EndpointId::AgentRuntime {
                verification_method,
            } => {
                producer.is_none()
                    && self
                        .accepted
                        .event
                        .producer_proof
                        .as_ref()
                        .is_some_and(|proof| &proof.verification_method == verification_method)
            }
        };
        if self.digest_suite != suite
            || self.accepted.event.producer_proof.is_none()
            || !endpoint_matches
            || !arkret_wire::generated::security_strings::MLS_CIPHERSUITES
                .iter()
                .any(|suite| {
                    suite.canonical_id == payload.cipher_suite.as_str()
                        && suite.status == "active"
                        && suite.profile_gate.is_none()
                })
            || self.accepted.event.kind != EventKind::MlsGenesis
            || &self.accepted.event.scope_ref != intent.effective_scope()
            || self.accepted.commit.stream_ref
                != arkret_wire::StreamRef::from_scope(intent.effective_scope(), None)?
            || Some(self.authority_root.realm_id()) != intent.effective_scope().realm_id()
            || self.accepted.commit.governance_generation > self.authority_root.generation()
            || payload.governance_binding != self.immutable_genesis_binding
            || self.immutable_genesis_binding.effective_scope() != intent.effective_scope()
            || self.immutable_genesis_binding.mls_group_id()? != *intent.mls_group_id()
            || self.canonical_accepted_bytes
                != arkret_canonical::canonical_json_bytes(&self.accepted.event)?
            || self.accepted_bytes_digest.as_str()
                != arkret_canonical::canonical::digest(
                    self.digest_suite,
                    &self.canonical_accepted_bytes,
                )
        {
            return Err(WireError::Protocol(
                "creator winner is not a distinct exact-scope accepted Genesis".into(),
            ));
        }
        Ok(())
    }
    pub fn validate_binding(&self, record: &MlsCreatorBootstrapRecord) -> Result<()> {
        let suite = record
            .accepted_create()
            .unwrap_or(&self.accepted_create)
            .digest_suite();
        self.validate_scope_binding(record.intent(), suite)?;
        let original = match record {
            MlsCreatorBootstrapRecord::Superseded { loser_record, .. } => loser_record.as_ref(),
            _ => record,
        };
        if original.diagnostic_queued_genesis().is_some_and(|queued| {
            queued.signed_genesis().event_id() == &self.accepted.event.event_id
        }) || record
            .closed_attempts()
            .iter()
            .any(|closed| closed.event_id() == &self.accepted.event.event_id)
        {
            return Err(WireError::Protocol(
                "creator winner is not a distinct exact-scope accepted Genesis".into(),
            ));
        }
        Ok(())
    }
    pub fn accepted(&self) -> &arkret_wire::CommittedEventFullView {
        &self.accepted
    }
    pub fn immutable_genesis_binding(&self) -> &MlsGovernanceBindingPayload {
        &self.immutable_genesis_binding
    }
}

/// Complete observations made by restoring the original private MLS state.
/// Hosts obtain these from the engine, never from a UI or an emitted flag.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapArtifactChecks {
    pub effective_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub epoch: u64,
    pub cipher_suite: String,
    pub creator_leaf_authority:
        arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority,
    pub group_info_bytes: Vec<u8>,
    pub ratchet_tree_bytes: Vec<u8>,
}

/// One installed winning epoch, bound to the retained exact recovery unit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapArtifacts {
    pub(super) accepted_artifact_ref: EventId,
    pub(super) private_state_binding: arkret_wire::Hash,
    pub(super) public_material_binding: (arkret_wire::BlobRef, arkret_wire::BlobRef),
    pub(super) consistency_checks: MlsCreatorBootstrapArtifactChecks,
}

impl MlsCreatorBootstrapArtifacts {
    pub fn new(
        record: &MlsCreatorBootstrapRecord,
        checks: MlsCreatorBootstrapArtifactChecks,
    ) -> Result<Self> {
        let unit = record
            .epoch_zero()
            .ok_or_else(|| WireError::Protocol("creator artifact lost private unit".into()))?;
        let accepted = record.accepted_genesis().ok_or_else(|| {
            WireError::Protocol("creator artifact requires exact acceptance".into())
        })?;
        let payload = unit.payload()?;
        let value = Self {
            accepted_artifact_ref: accepted.accepted().event.event_id.clone(),
            private_state_binding: arkret_wire::Hash::new(arkret_canonical::canonical::digest(
                unit.unsigned_genesis().digest_suite(),
                unit.encrypted_private_state(),
            ))?,
            public_material_binding: (payload.group_info_ref, payload.ratchet_tree_ref),
            consistency_checks: checks,
        };
        value.validate_binding(record)?;
        Ok(value)
    }
    pub fn validate_binding(&self, record: &MlsCreatorBootstrapRecord) -> Result<()> {
        let unit = record
            .epoch_zero()
            .ok_or_else(|| WireError::Protocol("creator artifact lost private unit".into()))?;
        let accepted = record
            .accepted_genesis()
            .ok_or_else(|| WireError::Protocol("creator artifact lost exact acceptance".into()))?;
        let payload = unit.payload()?;
        let checks = &self.consistency_checks;
        if self.accepted_artifact_ref != accepted.accepted().event.event_id
            || self.private_state_binding.as_str()
                != arkret_canonical::canonical::digest(
                    unit.unsigned_genesis().digest_suite(),
                    unit.encrypted_private_state(),
                )
            || self.public_material_binding != (payload.group_info_ref, payload.ratchet_tree_ref)
            || &checks.effective_scope != record.intent().effective_scope()
            || &checks.mls_group_id != record.intent().mls_group_id()
            || checks.epoch != 0
            || checks.cipher_suite != payload.cipher_suite.as_str()
            || checks.creator_leaf_authority != payload.creator_leaf_authority
            || checks.group_info_bytes != unit.group_info_bytes()
            || checks.ratchet_tree_bytes != unit.ratchet_tree_bytes()
        {
            return Err(WireError::Protocol(
                "creator accepted artifact differs from its private/public winning epoch".into(),
            ));
        }
        Ok(())
    }
    pub fn accepted_artifact_ref(&self) -> &EventId {
        &self.accepted_artifact_ref
    }
}

/// Local terminal receipt; its position names the atomic vault commit that
/// publishes both this receipt and the send-gate index. It has no wire weight.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapReadyReceipt {
    pub(super) owner_actor_id: ActorId,
    pub(super) effective_scope: ScopeRef,
    pub(super) operation: MlsCreatorBootstrapOperation,
    pub(super) accepted_genesis_event_id: EventId,
    pub(super) accepted_genesis_digest: arkret_wire::Hash,
    pub(super) immutable_genesis_binding: MlsGovernanceBindingPayload,
    pub(super) accepted_artifact_ref: EventId,
    pub(super) ready_commit_position: u64,
}
