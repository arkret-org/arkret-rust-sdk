//! Client-local creator intent constrained by the normative bootstrap registry.
//! This record is never a wire request or a shared current-state value.

use arkret_models_crypto::MlsGovernanceBindingPayload;
use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_models_kernel::events_payloads::mls::MlsGenesisBindingProposalCarrier;
use arkret_wire::{ActorId, DeviceId, DidUrl, Event, EventId, EventKind, MlsGroupId, ScopeRef};
use serde::{Deserialize, Serialize};

use crate::internal_prelude::{Result, WireError};
use crate::sync_frames::account_subscribe::RealmDetailBaseline;
use crate::sync_frames::current_states::AccountStateView;

mod endpoint_authority;
pub use endpoint_authority::{
    MlsCreatorBootstrapAgentAuthority, MlsCreatorBootstrapEndpointAuthority,
};

arkret_canonical::string_marker!(MlsCreatorBootstrapOperation, MlsGenesis, "mls_genesis");

/// The whole closed creation intent. Hosts atomically persist it before any
/// create submission or selector-dependent MLS randomness, and retain it
/// unchanged after Realm acceptance. The signer is not part of its logical key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapIntent {
    owner_actor_id: ActorId,
    effective_scope: ScopeRef,
    operation: MlsCreatorBootstrapOperation,
    creator_device_id: DeviceId,
    creator_signer_method: DidUrl,
    creator_endpoint: arkret_wire::EndpointId,
    mls_group_id: MlsGroupId,
    proposed_group_genesis_binding: MlsGenesisBindingProposalCarrier,
    signed_scope_create_unit: SelfAuthoritySubmitRequestBody,
    scope_create_event_id: EventId,
}

impl MlsCreatorBootstrapIntent {
    pub fn new(
        owner_actor_id: ActorId,
        effective_scope: ScopeRef,
        creator_device_id: DeviceId,
        creator_signer_method: DidUrl,
        proposed_group_genesis_binding: MlsGovernanceBindingPayload,
        signed_scope_create_unit: SelfAuthoritySubmitRequestBody,
    ) -> Result<Self> {
        let endpoint = arkret_wire::EndpointId::Device {
            device_id: creator_device_id.clone(),
        };
        Self::new_with_endpoint(
            owner_actor_id,
            effective_scope,
            creator_device_id,
            creator_signer_method,
            endpoint,
            proposed_group_genesis_binding,
            signed_scope_create_unit,
        )
    }

    /// Preserve the explicit endpoint slot for human, Agent or service authoring.
    /// The authoring device remains immutable vault metadata, not the Actor class.
    pub fn new_with_endpoint(
        owner_actor_id: ActorId,
        effective_scope: ScopeRef,
        creator_device_id: DeviceId,
        creator_signer_method: DidUrl,
        creator_endpoint: arkret_wire::EndpointId,
        proposed_group_genesis_binding: MlsGovernanceBindingPayload,
        signed_scope_create_unit: SelfAuthoritySubmitRequestBody,
    ) -> Result<Self> {
        let create = scope_create_event(&signed_scope_create_unit)?;
        let value = Self {
            owner_actor_id: owner_actor_id.clone(),
            effective_scope: effective_scope.clone(),
            operation: MlsCreatorBootstrapOperation::MlsGenesis,
            creator_device_id,
            creator_signer_method,
            creator_endpoint,
            mls_group_id: effective_scope.canonical_mls_group_id()?,
            proposed_group_genesis_binding: MlsGenesisBindingProposalCarrier::new(
                owner_actor_id,
                effective_scope,
                proposed_group_genesis_binding,
            ),
            scope_create_event_id: create.event_id.clone(),
            signed_scope_create_unit,
        };
        value.validate()?;
        Ok(value)
    }

    /// Check local consistency, not producer signatures or current authority.
    /// Evidence verification and the durable CAS remain mandatory host duties.
    pub fn validate(&self) -> Result<()> {
        self.signed_scope_create_unit.validate()?;
        let create = scope_create_event(&self.signed_scope_create_unit)?;
        let proof = create.producer_proof.as_ref().ok_or_else(|| {
            WireError::Protocol("creator intent requires the exact signed create unit".into())
        })?;
        let device_producer = create.account_device_producer()?;
        let endpoint_matches = match &self.creator_endpoint {
            arkret_wire::EndpointId::Device { device_id } => {
                device_id == &self.creator_device_id && device_producer.is_some()
            }
            arkret_wire::EndpointId::AgentRuntime {
                verification_method,
            } => verification_method == &self.creator_signer_method && device_producer.is_none(),
        };
        if proof.verification_method != self.creator_signer_method
            || !endpoint_matches
            || device_producer.is_some_and(|producer| {
                producer.device_id != self.creator_device_id
                    || self
                        .owner_actor_id
                        .as_account_id()
                        .is_some_and(|owner| owner != &producer.account_id)
            })
        {
            return Err(WireError::Protocol(
                "creator intent changed its authoring device or signer".into(),
            ));
        }
        let proposal = &self.proposed_group_genesis_binding;
        let binding = proposal.proposed_group_genesis_binding();
        binding.validate()?;
        if create.actor_id != self.owner_actor_id
            || create.event_id != self.scope_create_event_id
            || proposal.sender_actor_id() != &self.owner_actor_id
            || proposal.target_scope() != &self.effective_scope
            || proposal.event_kind() != &EventKind::MlsGenesis
            || proposal.proposal_kind() != MlsGenesisBindingProposalCarrier::PROPOSAL_KIND
            || binding.effective_scope() != &self.effective_scope
            || binding.base_group_state_ref().is_some()
            || binding.previous_epoch() != 0
            || binding.next_epoch() != 0
            || binding.key_access_revision() != 0
            || binding.mls_group_id()? != self.mls_group_id
        {
            return Err(WireError::Protocol(
                "creator intent changed its closed proposal or create identity".into(),
            ));
        }
        match &self.effective_scope {
            ScopeRef::Realm { realm_id }
                if create.kind == EventKind::RealmCreate
                    && create.realm_id().as_ref() == Some(realm_id)
                    && *realm_id == arkret_wire::RealmId::from_event_id(&create.event_id) => {}
            _ => {
                return Err(WireError::Protocol(
                    "creator intent requires its own exact Realm create; Sidecar is excluded"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    pub fn owner_actor_id(&self) -> &ActorId {
        &self.owner_actor_id
    }
    pub fn effective_scope(&self) -> &ScopeRef {
        &self.effective_scope
    }
    pub fn creator_device_id(&self) -> &DeviceId {
        &self.creator_device_id
    }
    pub fn creator_signer_method(&self) -> &DidUrl {
        &self.creator_signer_method
    }
    pub fn creator_endpoint(&self) -> &arkret_wire::EndpointId {
        &self.creator_endpoint
    }
    pub fn mls_group_id(&self) -> &MlsGroupId {
        &self.mls_group_id
    }
    pub fn proposal(&self) -> &MlsGenesisBindingProposalCarrier {
        &self.proposed_group_genesis_binding
    }
    pub fn signed_scope_create_unit(&self) -> &SelfAuthoritySubmitRequestBody {
        &self.signed_scope_create_unit
    }
    pub fn scope_create_event_id(&self) -> &EventId {
        &self.scope_create_event_id
    }
}

/// A complete authorized current cut retained with pinned creator evidence.
/// These existing carriers provide coverage and current values together;
/// neither a missing projection nor an empty incomplete result proves absence.
/// Signature, authority-chain and source authentication remain host duties.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapCurrentCut {
    baseline: RealmDetailBaseline,
    current: AccountStateView,
}

impl MlsCreatorBootstrapCurrentCut {
    pub fn new(baseline: RealmDetailBaseline, current: AccountStateView) -> Self {
        Self { baseline, current }
    }

    /// Check byte-local coverage and exact-scope absence against the independently
    /// verified authority coordinates of this cut. This is not authentication.
    pub fn validate_absence_binding(
        &self,
        scope: &ScopeRef,
        governance_generation: u64,
        realm_head: &arkret_wire::CommitStreamHead,
    ) -> Result<()> {
        use arkret_wire::{CurrentSelector, StreamRef};

        let stream = match scope {
            ScopeRef::Realm { .. } => StreamRef::from_scope(scope, None)?,
            _ => {
                return Err(WireError::Protocol(
                    "creator current cut requires a Realm scope".into(),
                ));
            }
        };
        self.baseline.validate()?;
        self.current.validate()?;
        let coverage = &self.baseline.coverage;
        if !self.baseline.complete
            || !coverage.complete_for_authorized_streams
            || Some(&coverage.realm_id) != stream.realm_id()
            || self.current.realm_id != coverage.realm_id
            || self.current.governance_generation != governance_generation
            || realm_head.stream_ref
                != (StreamRef::Realm {
                    realm_id: coverage.realm_id.clone(),
                })
            || !coverage.stream_heads.contains(realm_head)
            || !coverage
                .stream_heads
                .iter()
                .any(|head| head.stream_ref == stream)
            || coverage.stream_heads.len() != self.current.stream_heads.len()
            || coverage.stream_heads.iter().any(|head| {
                head.stream_ref.realm_id() != Some(&coverage.realm_id)
                    || !self.current.stream_heads.contains(head)
            })
            || self
                .current
                .entry(&CurrentSelector::MlsGroup {
                    scope_ref: scope.clone(),
                })
                .is_some()
        {
            return Err(WireError::Protocol(
                "creator current cut does not bind complete exact-scope Genesis absence".into(),
            ));
        }
        Ok(())
    }

    pub fn baseline(&self) -> &RealmDetailBaseline {
        &self.baseline
    }

    pub fn current(&self) -> &AccountStateView {
        &self.current
    }
}

/// Client-local role evidence. Own-Station originals are retained only after
/// the host consumes a live authenticated bound response. They do not claim
/// independent Station/auditor authority verification and are never wire data.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum MlsCreatorBootstrapAuthority {
    NativeAudit(arkret_wire::RealmAuthorityBundle),
    OwnStation(MlsCreatorBootstrapOwnStationCut),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapOwnStationCut {
    #[serde(with = "arkret_wire::stored_snapshot")]
    snapshot: arkret_wire::RealmStateSnapshot,
    realm_genesis: arkret_models_kernel::events_payloads::realm::RealmGenesis,
    account_id: arkret_wire::AccountId,
    session_grant_ref: arkret_wire::SessionGrantRef,
    session_epoch: u64,
    request_sequence: u64,
}

impl PartialEq for MlsCreatorBootstrapOwnStationCut {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
            && self.account_id == other.account_id
            && self.session_grant_ref == other.session_grant_ref
            && self.session_epoch == other.session_epoch
            && self.request_sequence == other.request_sequence
            && match (
                arkret_canonical::canonical_json_bytes(&self.realm_genesis),
                arkret_canonical::canonical_json_bytes(&other.realm_genesis),
            ) {
                (Ok(left), Ok(right)) => left == right,
                _ => false,
            }
    }
}

fn validate_creator_own_snapshot(snapshot: &arkret_wire::RealmStateSnapshot) -> Result<()> {
    if snapshot.visible_stream_heads.is_empty()
        || !snapshot
            .visible_stream_heads
            .windows(2)
            .all(|p| p[0].stream_ref < p[1].stream_ref)
    {
        return Err(WireError::Protocol(
            "creator own-Station snapshot has invalid independent stream shape".into(),
        ));
    }
    let mut floors = std::collections::BTreeMap::new();
    for floor in &snapshot.retention_and_history_floor.stream_floors {
        if floor.stream_ref.realm_id() != Some(&snapshot.realm_id)
            || floors
                .insert(&floor.stream_ref, floor.oldest_position)
                .is_some()
        {
            return Err(WireError::Protocol(
                "creator snapshot has foreign or duplicate floors".into(),
            ));
        }
    }
    if floors.len() != snapshot.visible_stream_heads.len()
        || snapshot.visible_stream_heads.iter().any(|h| {
            h.stream_ref.realm_id() != Some(&snapshot.realm_id)
                || floors
                    .get(&h.stream_ref)
                    .is_none_or(|p| *p > h.stream_position)
        })
    {
        return Err(WireError::Protocol(
            "creator snapshot floors do not cover the exact visible heads".into(),
        ));
    }
    let mut subjects = std::collections::BTreeSet::new();
    for row in &snapshot.current_state_entries {
        let arkret_wire::CurrentState::Value {
            selector, revision, ..
        } = row;
        if !snapshot.visible_stream_heads.iter().any(|h| {
            revision.stream_position < h.stream_position
                || (revision.stream_position == h.stream_position
                    && revision.commit_id == h.commit_id)
        }) || !subjects.insert(arkret_canonical::canonical_json_bytes(selector)?)
        {
            return Err(WireError::Protocol(
                "creator snapshot current has no exact covering head or repeats a selector".into(),
            ));
        }
    }
    let mut body = serde_json::to_value(snapshot)?;
    let object = body
        .as_object_mut()
        .ok_or_else(|| WireError::Protocol("creator snapshot is not an object".into()))?;
    object.remove("snapshot_id");
    object.remove("signature");
    let digest = arkret_canonical::sha256_bytes(&arkret_canonical::canonical_json_bytes(&body)?);
    if snapshot.snapshot_id != arkret_wire::RealmSnapshotId::from_digest(digest) {
        return Err(WireError::Protocol(
            "creator own-Station snapshot content address changed".into(),
        ));
    }
    Ok(())
}

impl From<arkret_wire::RealmAuthorityBundle> for MlsCreatorBootstrapAuthority {
    fn from(bundle: arkret_wire::RealmAuthorityBundle) -> Self {
        Self::NativeAudit(bundle)
    }
}
impl MlsCreatorBootstrapAuthority {
    /// The host must check the original Bound response immediately before and
    /// after construction; these local coordinates cannot mint source trust.
    pub fn own_station(
        snapshot: arkret_wire::RealmStateSnapshot,
        realm_genesis: arkret_models_kernel::events_payloads::realm::RealmGenesis,
        account_id: arkret_wire::AccountId,
        session_grant_ref: arkret_wire::SessionGrantRef,
        session_epoch: u64,
        request_sequence: u64,
    ) -> Result<Self> {
        let value = Self::OwnStation(MlsCreatorBootstrapOwnStationCut {
            snapshot,
            realm_genesis,
            account_id,
            session_grant_ref,
            session_epoch,
            request_sequence,
        });
        value.validate_shape()?;
        Ok(value)
    }
    fn validate_shape(&self) -> Result<()> {
        match self {
            Self::NativeAudit(bundle) => bundle.validate_shape(),
            Self::OwnStation(cut) => {
                cut.realm_genesis.validate()?;
                validate_creator_own_snapshot(&cut.snapshot)?;
                let realm_stream = arkret_wire::StreamRef::Realm {
                    realm_id: cut.snapshot.realm_id.clone(),
                };
                let distinct: std::collections::BTreeSet<_> = cut
                    .snapshot
                    .visible_stream_heads
                    .iter()
                    .map(|h| &h.stream_ref)
                    .collect();
                let genesis = cut
                    .snapshot
                    .current_state_entries
                    .iter()
                    .filter_map(|row| match row {
                        arkret_wire::CurrentState::Value {
                            selector: arkret_wire::CurrentSelector::RealmGenesis,
                            value,
                            revision,
                        } => Some((value, revision)),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                if cut.request_sequence == 0
                    || distinct.len() != cut.snapshot.visible_stream_heads.len()
                    || !cut
                        .snapshot
                        .visible_stream_heads
                        .iter()
                        .any(|h| h.stream_ref == realm_stream)
                    || cut
                        .snapshot
                        .visible_stream_heads
                        .iter()
                        .any(|h| h.stream_ref.realm_id() != Some(&cut.snapshot.realm_id))
                    || genesis.len() != 1
                    || genesis[0].1.stream_position != 0
                    || genesis[0].0 != &serde_json::to_value(&cut.realm_genesis)?
                {
                    return Err(WireError::Protocol(
                        "creator own-Station cut is not the exact complete typed Realm origin"
                            .into(),
                    ));
                }
                Ok(())
            }
        }
    }
    pub fn native_bundle(&self) -> Result<&arkret_wire::RealmAuthorityBundle> {
        match self {
            Self::NativeAudit(bundle) => Ok(bundle),
            Self::OwnStation(_) => Err(WireError::Protocol(
                "ordinary creator evidence is not a native audit Bundle".into(),
            )),
        }
    }
    #[cfg(test)]
    fn native_bundle_mut(&mut self) -> &mut arkret_wire::RealmAuthorityBundle {
        match self {
            Self::NativeAudit(bundle) => bundle,
            Self::OwnStation(_) => panic!("native audit fixture required"),
        }
    }
    fn realm_id(&self) -> &arkret_wire::RealmId {
        match self {
            Self::NativeAudit(b) => &b.realm_id,
            Self::OwnStation(c) => &c.snapshot.realm_id,
        }
    }
    fn generation(&self) -> u64 {
        match self {
            Self::NativeAudit(b) => b.current_assertion.current_generation,
            Self::OwnStation(c) => c.snapshot.governance_generation,
        }
    }
    fn realm_head(&self) -> Result<&arkret_wire::CommitStreamHead> {
        match self {
            Self::NativeAudit(b) => Ok(&b.current_assertion.realm_stream_head),
            Self::OwnStation(c) => c
                .snapshot
                .visible_stream_heads
                .iter()
                .find(|h| matches!(&h.stream_ref, arkret_wire::StreamRef::Realm { .. }))
                .ok_or_else(|| WireError::Protocol("own-Station cut lacks Realm head".into())),
        }
    }
    fn validate_accepted_commit(&self, commit: &arkret_wire::StreamCommit) -> Result<()> {
        if let Self::OwnStation(cut) = self {
            let head = cut
                .snapshot
                .visible_stream_heads
                .iter()
                .find(|h| h.stream_ref == commit.stream_ref);
            if commit.realm_id() != Some(&cut.snapshot.realm_id)
                || commit.governance_generation > cut.snapshot.governance_generation
                || head.is_none_or(|h| {
                    h.stream_position < commit.stream_position
                        || (h.stream_position == commit.stream_position
                            && h.commit_id != commit.commit_id)
                })
            {
                return Err(WireError::Protocol(
                    "creator accepted original is not covered by its exact own-Station current cut"
                        .into(),
                ));
            }
        }
        Ok(())
    }
    fn validate_holder(&self, intent: &MlsCreatorBootstrapIntent) -> Result<()> {
        if let Self::OwnStation(cut) = self
            && intent.owner_actor_id().as_account_id() != Some(&cut.account_id)
        {
            return Err(WireError::Protocol(
                "creator own-Station consumer is not the complete holder Account".into(),
            ));
        }
        Ok(())
    }
    fn validate_fresh_at(&self, at: arkret_canonical::Timestamp) -> Result<()> {
        let valid = match self {
            Self::NativeAudit(b) => {
                at >= b.current_assertion.signature.created_at
                    && at < b.current_assertion.expires_at
            }
            Self::OwnStation(c) => at >= c.snapshot.created_at,
        };
        if !valid {
            return Err(WireError::Protocol(
                "creator cut is not fresh at the device evidence observation".into(),
            ));
        }
        Ok(())
    }
    fn same_read(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::NativeAudit(a), Self::NativeAudit(b)) => {
                a.current_assertion.nonce == b.current_assertion.nonce
            }
            (Self::OwnStation(a), Self::OwnStation(b)) => {
                a.account_id == b.account_id
                    && a.session_grant_ref == b.session_grant_ref
                    && a.session_epoch == b.session_epoch
                    && a.request_sequence == b.request_sequence
            }
            _ => false,
        }
    }
}

impl MlsCreatorBootstrapRecord {
    pub fn new(intent: MlsCreatorBootstrapIntent) -> Result<Self> {
        intent.validate()?;
        Ok(Self::GenesisIntentPersisted {
            intent: Box::new(intent),
            closed_attempts: Vec::new(),
        })
    }

    pub fn intent(&self) -> &MlsCreatorBootstrapIntent {
        match self {
            Self::GenesisIntentPersisted { intent, .. }
            | Self::RealmAccepted { intent, .. }
            | Self::GovernanceResultPinned { intent, .. }
            | Self::Epoch0StatePersisted { intent, .. }
            | Self::GenesisQueued { intent, .. }
            | Self::GenesisAccepted { intent, .. }
            | Self::ArtifactsConverged { intent, .. }
            | Self::Ready { intent, .. }
            | Self::Rejected { intent, .. }
            | Self::Superseded { intent, .. }
            | Self::Quarantined { intent, .. } => intent,
        }
    }

    pub fn state(&self) -> arkret_wire::MlsCreatorBootstrapState {
        match self {
            Self::GenesisIntentPersisted { .. } => {
                arkret_wire::MlsCreatorBootstrapState::GenesisIntentPersisted
            }
            Self::RealmAccepted { .. } => arkret_wire::MlsCreatorBootstrapState::RealmAccepted,
            Self::GovernanceResultPinned { .. } => {
                arkret_wire::MlsCreatorBootstrapState::GovernanceResultPinned
            }
            Self::Epoch0StatePersisted { .. } => {
                arkret_wire::MlsCreatorBootstrapState::Epoch0StatePersisted
            }
            Self::GenesisQueued { .. } => arkret_wire::MlsCreatorBootstrapState::GenesisQueued,
            Self::GenesisAccepted { .. } => arkret_wire::MlsCreatorBootstrapState::GenesisAccepted,
            Self::ArtifactsConverged { .. } => {
                arkret_wire::MlsCreatorBootstrapState::ArtifactsConverged
            }
            Self::Ready { .. } => arkret_wire::MlsCreatorBootstrapState::Ready,
            Self::Rejected { .. } => arkret_wire::MlsCreatorBootstrapState::Rejected,
            Self::Superseded { .. } => arkret_wire::MlsCreatorBootstrapState::Superseded,
            Self::Quarantined { .. } => arkret_wire::MlsCreatorBootstrapState::Quarantined,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.intent().validate()?;
        if let Self::Quarantined { diagnostic, .. } = self {
            return diagnostic.validate_binding(self.intent());
        }
        if self.state() == arkret_wire::MlsCreatorBootstrapState::GenesisIntentPersisted
            && !self.closed_attempts().is_empty()
        {
            return Err(WireError::Protocol(
                "a closed creator attempt cannot reopen at intent persistence".into(),
            ));
        }
        let mut closed_ids = std::collections::BTreeSet::new();
        for closed in self.closed_attempts() {
            closed.validate_tombstone(self.intent())?;
            if !closed_ids.insert(closed.event_id()) {
                return Err(WireError::Protocol(
                    "creator attempt tombstone was duplicated".into(),
                ));
            }
        }
        if self
            .diagnostic_queued_genesis()
            .is_some_and(|queued| closed_ids.contains(queued.signed_genesis().event_id()))
        {
            return Err(WireError::Protocol(
                "creator cannot reopen rejected signed bytes".into(),
            ));
        }
        if let Self::Rejected {
            intent,
            rejection,
            rejected_record,
        } = self
        {
            rejected_record.validate()?;
            if intent.as_ref() != rejected_record.intent()
                || rejected_record.state() != arkret_wire::MlsCreatorBootstrapState::GenesisQueued
                || !rejected_record
                    .state()
                    .allowed_exits()
                    .contains(&arkret_wire::MlsCreatorBootstrapState::Rejected)
            {
                return Err(WireError::Protocol(
                    "creator rejection changed the original attempt".into(),
                ));
            }
            rejection.validate_original(rejected_record)?;
            return Ok(());
        }
        if let Self::Superseded {
            intent,
            winner,
            loser_genesis,
            loser_record,
        } = self
        {
            loser_record.validate()?;
            if intent.as_ref() != loser_record.intent()
                || !loser_record
                    .state()
                    .allowed_exits()
                    .contains(&arkret_wire::MlsCreatorBootstrapState::Superseded)
                || *loser_genesis
                    != loser_record.diagnostic_queued_genesis().map(|queued| {
                        (
                            queued.signed_genesis().event_id().clone(),
                            queued.canonical_bytes_digest.clone(),
                        )
                    })
            {
                return Err(WireError::Protocol(
                    "superseded creator changed its immutable loser or terminal diagnostics".into(),
                ));
            }
            winner.validate_binding(loser_record)?;
            return Ok(());
        }
        if let Self::RealmAccepted {
            intent,
            accepted_create,
            genesis_absence,
            ..
        }
        | Self::GovernanceResultPinned {
            intent,
            accepted_create,
            genesis_absence,
            ..
        }
        | Self::Epoch0StatePersisted {
            intent,
            accepted_create,
            genesis_absence,
            ..
        }
        | Self::GenesisQueued {
            intent,
            accepted_create,
            genesis_absence,
            ..
        }
        | Self::GenesisAccepted {
            intent,
            accepted_create,
            genesis_absence,
            ..
        }
        | Self::ArtifactsConverged {
            intent,
            accepted_create,
            genesis_absence,
            ..
        }
        | Self::Ready {
            intent,
            accepted_create,
            genesis_absence,
            ..
        } = self
        {
            accepted_create.validate_binding(intent)?;
            validate_creator_genesis_absence_snapshot(intent, accepted_create, genesis_absence)?;
        }
        if let Some(evidence) = self.governance_evidence() {
            evidence.validate_binding(self.intent())?;
        }
        if let Some(epoch_zero) = self.epoch_zero() {
            epoch_zero.validate_binding(
                self.intent(),
                self.governance_evidence()
                    .ok_or_else(|| WireError::Protocol("creator epoch zero lost its pin".into()))?,
            )?;
        }
        if let Some(queued) = self.queued_genesis() {
            queued.validate_binding(
                self.intent(),
                self.epoch_zero()
                    .ok_or_else(|| WireError::Protocol("creator queue lost epoch zero".into()))?,
            )?;
        }
        if let Some(accepted) = self.accepted_genesis() {
            accepted.validate_binding(
                self.intent(),
                self.queued_genesis().ok_or_else(|| {
                    WireError::Protocol("accepted Genesis lost its signed original".into())
                })?,
            )?;
        }
        if let Some(artifacts) = self.artifacts() {
            artifacts.validate_binding(self)?;
        }
        if let Some(receipt) = self.ready_receipt() {
            receipt.validate_binding(self)?;
        }
        Ok(())
    }
}

/// Bind an independently authenticated complete snapshot to exact Genesis
/// absence. A signed current snapshot is an existing complete current carrier;
/// no fabricated Account baseline or empty projection is used as evidence.
pub fn validate_creator_genesis_absence_snapshot(
    intent: &MlsCreatorBootstrapIntent,
    accepted: &MlsCreatorBootstrapAcceptedCreate,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> Result<()> {
    use arkret_wire::{CurrentSelector, CurrentState, StreamRef};
    let stream = StreamRef::from_scope(intent.effective_scope(), None)?;
    accepted.validate_binding(intent)?;
    let root = &accepted.authority_root;
    if let MlsCreatorBootstrapAuthority::OwnStation(cut) = root
        && &cut.snapshot != snapshot
    {
        return Err(WireError::Protocol(
            "creator absence changed the original own-Station current result".into(),
        ));
    }
    let create = accepted.covering_commit();
    let scope_head = snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream);
    let create_head = snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == create.stream_ref);
    let distinct: std::collections::BTreeSet<_> = snapshot
        .visible_stream_heads
        .iter()
        .map(|head| &head.stream_ref)
        .collect();
    if Some(&snapshot.realm_id) != Some(root.realm_id())
        || snapshot.governance_generation != root.generation()
        || distinct.len() != snapshot.visible_stream_heads.len()
        || snapshot
            .visible_stream_heads
            .iter()
            .any(|head| head.stream_ref.realm_id() != Some(root.realm_id()))
        || scope_head.is_none()
        || create_head.is_none_or(|head| {
            head.stream_position < create.stream_position
                || (head.stream_position == create.stream_position
                    && head.commit_id != create.commit_id)
        })
        || !snapshot.visible_stream_heads.contains(root.realm_head()?)
        || snapshot.current_state_entries.iter().any(|entry| {
            let selector = match entry {
                CurrentState::Value { selector, .. } => selector,
            };
            selector
                == &CurrentSelector::MlsGroup {
                    scope_ref: intent.effective_scope().clone(),
                }
        })
    {
        return Err(WireError::Protocol("creator snapshot does not prove complete exact-scope Genesis absence at the accepted authority cut".into()));
    }
    Ok(())
}

impl MlsCreatorBootstrapAcceptedCreate {
    pub fn new(
        intent: &MlsCreatorBootstrapIntent,
        accepted_event: Event,
        covering_commit: arkret_wire::StreamCommit,
        digest_suite: arkret_canonical::DigestSuite,
        authority_root: impl Into<MlsCreatorBootstrapAuthority>,
    ) -> Result<Self> {
        let authority_root = authority_root.into();
        let bytes = arkret_canonical::canonical_json_bytes(&accepted_event)?;
        let value = Self {
            accepted_event,
            covering_commit,
            digest_suite,
            accepted_bytes_digest: arkret_wire::Hash::new(arkret_canonical::canonical::digest(
                digest_suite,
                &bytes,
            ))?,
            authority_root,
        };
        value.validate_binding(intent)?;
        Ok(value)
    }

    /// Require the unchanged signed creation, covering independent-stream
    /// Commit and the exact authority root. The host verifies all signatures
    /// and complete accepted history before advancing the transaction.
    pub fn validate_binding(&self, intent: &MlsCreatorBootstrapIntent) -> Result<()> {
        intent.validate()?;
        self.covering_commit.validate_shape()?;
        self.authority_root.validate_shape()?;
        self.authority_root
            .validate_accepted_commit(&self.covering_commit)?;
        self.authority_root.validate_holder(intent)?;
        self.accepted_event
            .verify_event_id_matches_content_with_digest_suite(self.digest_suite)?;
        self.accepted_event
            .validate_proof_bindings_with_digest_suite(self.digest_suite)?;
        self.authority_root.validate_holder(intent)?;
        if let MlsCreatorBootstrapAuthority::NativeAudit(bundle) = &self.authority_root {
            bundle
                .genesis_event
                .verify_event_id_matches_content_with_digest_suite(self.digest_suite)?;
        }
        let original = scope_create_event(intent.signed_scope_create_unit())?;
        let expected_stream =
            arkret_wire::StreamRef::from_scope(&original.scope_ref, original.realm_id())?;
        let bytes = arkret_canonical::canonical_json_bytes(&self.accepted_event)?;
        if &self.accepted_event != original
            || self.accepted_bytes_digest.as_str()
                != arkret_canonical::canonical::digest(self.digest_suite, &bytes)
            || self.covering_commit.event_ref != original.event_id
            || self.covering_commit.stream_ref != expected_stream
            || Some(self.authority_root.realm_id()) != original.realm_id().as_ref()
            || self.covering_commit.governance_generation > self.authority_root.generation()
            || (original.kind == EventKind::RealmCreate
                && match &self.authority_root {
                    MlsCreatorBootstrapAuthority::NativeAudit(bundle) => {
                        bundle.genesis_event != self.accepted_event
                            || bundle.genesis_commit != self.covering_commit
                    }
                    MlsCreatorBootstrapAuthority::OwnStation(cut) => {
                        let payload: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
                            serde_json::from_value(serde_json::to_value(
                                &self.accepted_event.payload,
                            )?)?;
                        payload.object.validate()?;
                        arkret_canonical::canonical_json_bytes(&payload.object)?
                            != arkret_canonical::canonical_json_bytes(&cut.realm_genesis)?
                            || arkret_wire::RealmId::from_event_id(&self.accepted_event.event_id)
                                != cut.snapshot.realm_id
                    }
                })
        {
            return Err(WireError::Protocol(
                "accepted creator evidence changed the exact creation, digest, stream, or root"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn accepted_event(&self) -> &Event {
        &self.accepted_event
    }

    pub fn covering_commit(&self) -> &arkret_wire::StreamCommit {
        &self.covering_commit
    }

    pub fn digest_suite(&self) -> arkret_canonical::DigestSuite {
        self.digest_suite
    }

    pub fn accepted_bytes_digest(&self) -> &arkret_wire::Hash {
        &self.accepted_bytes_digest
    }

    pub fn authority_root(&self) -> Result<&arkret_wire::RealmAuthorityBundle> {
        self.authority_root.native_bundle()
    }
    pub fn authority_evidence(&self) -> &MlsCreatorBootstrapAuthority {
        &self.authority_root
    }
}

fn scope_create_event(request: &SelfAuthoritySubmitRequestBody) -> Result<&Event> {
    match request {
        SelfAuthoritySubmitRequestBody::Event(submission) => Ok(&submission.event),
        SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => unit
            .events
            .first()
            .map(|submission| &submission.event)
            .ok_or_else(|| WireError::Protocol("creator intent has no signed create unit".into())),
        SelfAuthoritySubmitRequestBody::DirectConversationFounding(unit) => {
            Ok(&unit.events[0].event)
        }
        _ => Err(WireError::Protocol(
            "creator intent is not a scope creation unit".into(),
        )),
    }
}

#[cfg(test)]
mod tests;

mod attempts;
mod transitions;

mod genesis;
pub use genesis::*;
mod receipts;
pub use receipts::*;
