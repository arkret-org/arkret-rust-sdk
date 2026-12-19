//! Endpoint-specific authority-commit carriers.
//!
//! `/_arkret/self/events` and `/_arkret/peer/events` deliberately have
//! different closed unions.  The ordinary Event/MLS shapes remain owned by
//! `arkret-wire`; this module adds the registered aggregate and replication
//! branches without inventing a generic federation envelope.

mod compensation;
pub use compensation::*;
mod organization_genesis;
use arkret_canonical::Timestamp;
use arkret_models_identity::{
    AgentProducerEvidence, ForwardAccountDeviceSignerEvidence, ResolvedSignerKey,
};
use arkret_schema::{
    RealmBootstrapPresence, RealmBootstrapProfile, realm_bootstrap_profile_descriptor,
};
use arkret_wire::{
    AccountDeviceProducer, ActorId, CommitStreamHead, DidCoreId, DidUrl, ErrorCode, Event,
    EventAdmissionSubmission, EventId, EventKind, Hash, MembershipCompensationDelegationRef,
    MlsCommitSubmission, MlsWelcomeDelivery, RealmAuthorityBundle, RealmAuthorityHandoff, RealmId,
    RealmStateSnapshot, Result, StreamCommit, StreamCommitId, StreamRef, UuidV7, WireError,
    detached_signature_service_id,
};
pub use organization_genesis::*;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Account delivery and ordinary Station replication have distinct selectors.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PeerStreamScanRequestBody {
    Replication(arkret_wire::StreamScanRequestBody),
    OwnedAgent(Box<OwnedAgentStreamScanRequestBody>),
    HeadFreshness(ProjectHeadQuery),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedAgentStreamScanRequestBody {
    pub request_id: arkret_wire::RequestId,
    pub member_account_id: arkret_wire::AccountId,
    pub membership_commit_id: StreamCommitId,
    pub content_intent: crate::governance::realm_join_intake::OwnedAgentContentIntent,
    pub session_grant_id: arkret_wire::SessionGrantId,
    pub scan: arkret_wire::StreamScanRequestBody,
}

impl OwnedAgentStreamScanRequestBody {
    pub fn validate_binding(&self) -> Result<()> {
        use crate::governance::realm_join_intake::OwnedAgentContentAction::*;
        self.scan.validate()?;
        let intent = &self.content_intent;
        if !matches!(
            intent.action,
            EventRead
                | ObjectRead
                | ObjectReadContent
                | ObjectReadHistory
                | ObjectReadMetadata
                | StrandRead
        ) || !matches!(intent.effective_scope, arkret_wire::ScopeRef::Realm { .. })
            || intent.effective_scope != self.scan.stream_ref.scope_ref()
            || intent.controller_account_id.station_id != self.member_account_id.station_id
            || intent.controller_account_id == self.member_account_id
        {
            return Err(WireError::Protocol(
                "invalid owned Agent delivery binding".into(),
            ));
        }
        Ok(())
    }
}

crate::string_marker!(
    AuthorityForwardBranch,
    AuthorityForward,
    "authority_forward"
);
crate::string_marker!(
    CommittedReplicationBranch,
    CommittedReplication,
    "committed_replication"
);
crate::string_marker!(
    RegisteredAtomicUnitBranch,
    RegisteredAtomicUnit,
    "registered_atomic_unit"
);
crate::string_marker!(
    DependencyMissingProblemType,
    DependencyMissing,
    "https://arkret.org/problems/dependency_missing"
);
crate::string_marker!(
    DependencyMissingProblemTitle,
    DependencyMissing,
    "Dependency missing"
);

pub use arkret_wire::{
    MembershipCompensationDelegation, MembershipCompensationDelegationCore, ProtocolSignature,
};

fn deserialize_signing_account_actor<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<ActorId, D::Error> {
    let actor = ActorId::deserialize(deserializer)?;
    if actor.as_account_id().is_none() {
        return Err(serde::de::Error::custom(
            "Account Device signer fact requires a complete Account actor",
        ));
    }
    Ok(actor)
}

impl AccountDeviceHistoricalSignerFact {
    pub fn digest(&self) -> Result<Hash> {
        self.key.validate()?;
        if self.actor.as_account_id().is_none() {
            return Err(WireError::Protocol(
                "Account Device signer fact requires an Account actor".into(),
            ));
        }
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }

    /// Byte-local source binding. This does not establish admission or Event Ed verification.
    pub fn validate_event_binding(
        &self,
        event: &Event,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.key.validate()?;
        event.verify_producer_proof_self_consistency(suite)?;
        let producer = event.account_device_producer()?.ok_or_else(|| {
            WireError::Protocol(
                "Account Device signer fact is forbidden for non-device producers".into(),
            )
        })?;
        let proof = event.producer_proof.as_ref().ok_or_else(|| {
            WireError::Protocol("Account Device Event lacks producer proof".into())
        })?;
        if self.event_id != event.event_id
            || self.actor != *event.actual_signer()
            || self.actor.as_account_id() != Some(&producer.account_id)
            || self.device_id != producer.device_id
            || self.verification_method != proof.verification_method
        {
            return Err(WireError::Protocol(
                "Account Device signer fact does not bind the exact Event producer".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_commit_binding(
        &self,
        full: &arkret_wire::CommittedEventFullView,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        full.validate_shape()?;
        full.commit.validate_content_address()?;
        self.validate_event_binding(&full.event, suite)?;
        if full.commit.producer_signer_fact_digest.as_ref() != Some(&self.digest()?) {
            return Err(WireError::Protocol(
                "original governance Commit does not bind this exact Account Device signer fact"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Minimal Service installation and signing key frozen at acceptance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceHistoricalSignerFact {
    pub event_id: EventId,
    pub actor: ActorId,
    pub verification_method: DidUrl,
    pub key: arkret_models_identity::ServiceHistoricalSigningKey,
    #[serde(with = "arkret_wire::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
}

impl ServiceHistoricalSignerFact {
    pub fn digest(&self) -> Result<Hash> {
        self.key.validate()?;
        if !matches!(&self.actor, ActorId::Service { .. }) {
            return Err(WireError::Protocol(
                "Service fact requires a Service actor".into(),
            ));
        }
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }
    pub fn validate_event_binding(
        &self,
        event: &Event,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.digest()?;
        event.verify_producer_proof_self_consistency(suite)?;
        if self.event_id != event.event_id
            || &self.actor != event.actual_signer()
            || event.applet_id.as_ref() != Some(&self.key.applet_id)
            || event
                .authorization_ref
                .as_ref()
                .map(|reference| reference.as_str())
                != Some(
                    arkret_wire::GrantId::from_event_id(&self.key.authorization_ref.event_id)
                        .as_str(),
                )
            || if event.kind == EventKind::RealmGhostCreate {
                let payload: crate::events_payloads::realm::RealmGhostCreatePayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)?)?;
                payload.validate()?;
                event.executed_by.is_some()
                    || payload.applet_id != self.key.applet_id
                    || event.authorization_ref.as_deref()
                        != Some(payload.authorization_ref.as_str())
                    || event.scope_ref
                        != (arkret_wire::ScopeRef::RealmControl {
                            realm_id: event.require_realm_id()?,
                        })
                    || self.key.effective_scope
                        != arkret_wire::ScopeRef::realm(event.require_realm_id()?)
            } else if event.kind == EventKind::RealmActorCreate {
                event.scope_ref
                    != (arkret_wire::ScopeRef::RealmControl {
                        realm_id: event.require_realm_id()?,
                    })
                    || event.payload.get("creation_scope")
                        != Some(&serde_json::to_value(&self.key.effective_scope)?)
                    || self.key.effective_scope.realm_id() != event.realm_id().as_ref()
            } else if matches!(
                event.kind,
                EventKind::CapabilityGrant | EventKind::CapabilityRevoke
            ) && event.executed_by.is_none()
            {
                self.validate_finite_service_governance_shape(event)?;
                event.scope_ref != arkret_wire::ScopeRef::realm(event.require_realm_id()?)
                    || !matches!(
                        self.key.effective_scope,
                        arkret_wire::ScopeRef::Realm { .. }
                    )
                    || self.key.effective_scope.realm_id() != event.realm_id().as_ref()
            } else {
                event.scope_ref != self.key.effective_scope
            }
            || event
                .producer_proof
                .as_ref()
                .map(|p| &p.verification_method)
                != Some(&self.verification_method)
        {
            return Err(WireError::Protocol(
                "Service fact does not bind the exact Event producer and installation".into(),
            ));
        }
        Ok(())
    }
    /// Byte-local shape only. Accepted parent/child provenance, installation
    /// instance and the original issuer cleanup role remain native admission
    /// checks; this does not grant the Service a general governance action.
    fn validate_finite_service_governance_shape(&self, event: &Event) -> Result<()> {
        match event.kind {
            EventKind::CapabilityGrant => {
                let payload: crate::events_payloads::capability::CapabilityGrantPayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)?)?;
                payload.validate_identifiers()?;
                if payload.grant.issuer_id != self.actor
                    || payload
                        .grant
                        .realm_id
                        .as_ref()
                        .is_some_and(|realm| Some(realm) != event.realm_id().as_ref())
                    || !matches!(
                        &payload.grant.subject,
                        crate::governance::grant_constraint::CapabilitySubject::Actor(
                            ActorId::Realm { realm_actor_id }
                        ) if Some(&realm_actor_id.realm_id) == event.scope_ref.realm_id()
                    )
                {
                    return Err(WireError::Protocol(
                        "Service governance Grant must retain its exact issuer and Realm actor subject"
                            .into(),
                    ));
                }
            }
            EventKind::CapabilityRevoke => {
                let _: crate::events_payloads::capability::CapabilityRevokePayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            }
            _ => {
                unreachable!("only the two finite Service governance kinds enter this shape check")
            }
        }
        Ok(())
    }

    pub fn validate_commit_binding(
        &self,
        full: &arkret_wire::CommittedEventFullView,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        full.validate_shape()?;
        full.commit.validate_content_address()?;
        self.validate_event_binding(&full.event, suite)?;
        if full.commit.producer_signer_fact_digest.as_ref() != Some(&self.digest()?)
            || self.accepted_at != full.commit.committed_at
        {
            return Err(WireError::Protocol(
                "original governance Commit does not bind this Service fact".into(),
            ));
        }
        for reference in [&self.key.registration_ref, &self.key.authorization_ref] {
            if reference.stream_ref.realm_id() != full.commit.realm_id() {
                return Err(WireError::Protocol(
                    "Service installation source belongs to another Realm".into(),
                ));
            }
            if reference.stream_ref == full.commit.stream_ref
                && reference.stream_position >= full.commit.stream_position
            {
                return Err(WireError::Protocol(
                    "Service installation source is not prior to its Event".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallServiceHistoricalSignerFactKind {
    CallService,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallServiceHistoricalSignerFact {
    pub kind: CallServiceHistoricalSignerFactKind,
    pub event_id: EventId,
    pub actor: ActorId,
    pub verification_method: DidUrl,
    pub key: arkret_models_identity::CallServiceHistoricalSigningKey,
    #[serde(with = "arkret_wire::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
}

impl CallServiceHistoricalSignerFact {
    pub fn digest(&self) -> Result<Hash> {
        if !matches!(self.actor, ActorId::Service { .. }) {
            return Err(WireError::Protocol(
                "Call signer fact requires the actual Service actor".into(),
            ));
        }
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }

    pub fn validate_event_binding(
        &self,
        event: &Event,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct CallStateServiceRoleProbe {
            #[expect(dead_code)]
            call_id: arkret_wire::CallId,
            #[serde(default)]
            state_transition: Option<CallStateTimeoutTransitionProbe>,
            #[serde(default)]
            focus: Option<serde_json::Value>,
            #[serde(default)]
            recording_transition: Option<CallCaptureTransitionProbe>,
            #[serde(default)]
            transcript_transition: Option<CallCaptureTransitionProbe>,
            #[serde(default)]
            roster_delta: Option<serde_json::Value>,
            #[serde(default)]
            moderation_delta: Option<serde_json::Value>,
        }
        #[derive(Deserialize)]
        struct CallStateTimeoutTransitionProbe {
            #[serde(default)]
            timeout_basis: Option<CallTimeoutBasisProbe>,
        }
        #[derive(Deserialize)]
        struct CallCaptureTransitionProbe {
            to: String,
            #[serde(default)]
            timeout_basis: Option<CallTimeoutBasisProbe>,
            #[serde(default)]
            capture_metadata: Option<CallCaptureMetadataProbe>,
        }
        #[derive(Deserialize)]
        struct CallCaptureMetadataProbe {
            #[serde(default)]
            failure_reason_code: Option<String>,
        }
        #[derive(Deserialize)]
        struct CallTimeoutBasisProbe {
            #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
            governance_generation: u64,
        }

        self.digest()?;
        self.key.validate_for_stream(&event.stream_ref()?)?;
        event.verify_producer_proof_self_consistency(suite)?;
        if event.kind != EventKind::CallState
            || self.event_id != event.event_id
            || &self.actor != event.actual_signer()
            || event.applet_id.is_some()
            || event
                .producer_proof
                .as_ref()
                .is_none_or(|proof| proof.verification_method != self.verification_method)
        {
            return Err(WireError::Protocol(
                "Call signer fact differs from its original producer or Event".into(),
            ));
        }
        let payload: CallStateServiceRoleProbe =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        let assigned = self.key.media_assignment_ref.is_some();
        let has_any = payload.state_transition.is_some()
            || payload.focus.is_some()
            || payload.recording_transition.is_some()
            || payload.transcript_transition.is_some()
            || payload.roster_delta.is_some()
            || payload.moderation_delta.is_some();
        if !has_any {
            return Err(WireError::Protocol(
                ErrorCode::SchemaViolation.as_str().to_owned(),
            ));
        }
        let matches_role = if payload.focus.is_some()
            || payload.roster_delta.is_some()
            || payload.moderation_delta.is_some()
        {
            false
        } else if let Some(state) = &payload.state_transition {
            !assigned
                && state.timeout_basis.as_ref().is_some_and(|basis| {
                    basis.governance_generation == self.key.governance_generation
                })
        } else {
            let permitted = |transition: &CallCaptureTransitionProbe| {
                let stopped = transition.to == "stopped";
                let timeout = transition.timeout_basis.as_ref();
                let reason = transition
                    .capture_metadata
                    .as_ref()
                    .and_then(|meta| meta.failure_reason_code.as_deref());
                if assigned {
                    !stopped && timeout.is_none()
                } else if let Some(basis) = timeout {
                    basis.governance_generation == self.key.governance_generation
                } else {
                    stopped || reason == Some(arkret_wire::ReasonCode::POLICY_REVOKED)
                }
            };
            payload.recording_transition.as_ref().is_none_or(permitted)
                && payload.transcript_transition.as_ref().is_none_or(permitted)
        };
        if (!assigned && event.executed_by.is_some()) || !matches_role {
            return Err(WireError::Protocol(
                "Call signer fact has the wrong native or assigned producer role".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_commit_binding(
        &self,
        full: &arkret_wire::CommittedEventFullView,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        full.validate_shape()?;
        full.commit.validate_content_address()?;
        self.validate_event_binding(&full.event, suite)?;
        if full.commit.committed_at != self.accepted_at
            || full.commit.governance_generation != self.key.governance_generation
            || full.commit.producer_signer_fact_digest.as_ref() != Some(&self.digest()?)
        {
            return Err(WireError::Protocol(
                "Call historical signer fact is not bound by its original Commit".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HistoricalProducerSignerFact {
    AccountDevice(AccountDeviceHistoricalSignerFact),
    Service(ServiceHistoricalSignerFact),
    CallService(CallServiceHistoricalSignerFact),
    RealmDevice(RealmDeviceHistoricalSignerFact),
    RealmControl(RealmControlHistoricalSignerFact),
    RealmRecoveryService(RealmRecoveryServiceHistoricalSignerFact),
    AgentRuntime(AgentRuntimeHistoricalSignerFact),
    OrganizationGenesis(OrganizationGenesisSignerFact),
    MembershipCompensation(MembershipCompensationSignerFact),
}
impl From<AccountDeviceHistoricalSignerFact> for HistoricalProducerSignerFact {
    fn from(fact: AccountDeviceHistoricalSignerFact) -> Self {
        Self::AccountDevice(fact)
    }
}
impl From<ServiceHistoricalSignerFact> for HistoricalProducerSignerFact {
    fn from(fact: ServiceHistoricalSignerFact) -> Self {
        Self::Service(fact)
    }
}
impl From<OrganizationGenesisSignerFact> for HistoricalProducerSignerFact {
    fn from(fact: OrganizationGenesisSignerFact) -> Self {
        Self::OrganizationGenesis(fact)
    }
}
impl HistoricalProducerSignerFact {
    pub fn event_id(&self) -> &EventId {
        match self {
            Self::AccountDevice(f) => &f.event_id,
            Self::Service(f) => &f.event_id,
            Self::CallService(f) => &f.event_id,
            Self::RealmDevice(f) => &f.event_id,
            Self::RealmControl(f) => &f.event_id,
            Self::RealmRecoveryService(f) => &f.event_id,
            Self::AgentRuntime(f) => &f.event_ref,
            Self::OrganizationGenesis(f) => &f.event_id,
            Self::MembershipCompensation(f) => f.event_id(),
        }
    }
    pub fn as_account_device(&self) -> Option<&AccountDeviceHistoricalSignerFact> {
        if let Self::AccountDevice(f) = self {
            Some(f)
        } else {
            None
        }
    }
    pub fn as_account_device_mut(&mut self) -> Option<&mut AccountDeviceHistoricalSignerFact> {
        match self {
            Self::AccountDevice(fact) => Some(fact),
            Self::Service(_)
            | Self::CallService(_)
            | Self::RealmDevice(_)
            | Self::RealmControl(_)
            | Self::RealmRecoveryService(_)
            | Self::AgentRuntime(_)
            | Self::OrganizationGenesis(_)
            | Self::MembershipCompensation(_) => None,
        }
    }
    pub fn digest(&self) -> Result<Hash> {
        match self {
            Self::AccountDevice(f) => f.digest(),
            Self::Service(f) => f.digest(),
            Self::CallService(f) => f.digest(),
            Self::RealmDevice(f) => f.digest(),
            Self::RealmControl(f) => f.digest(),
            Self::RealmRecoveryService(f) => f.digest(),
            Self::AgentRuntime(f) => f.digest(),
            Self::OrganizationGenesis(f) => f.digest(),
            Self::MembershipCompensation(f) => f.digest(),
        }
    }
    pub fn validate_event_binding(
        &self,
        event: &Event,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        match self {
            Self::AccountDevice(f) => f.validate_event_binding(event, suite),
            Self::Service(f) => f.validate_event_binding(event, suite),
            Self::CallService(f) => f.validate_event_binding(event, suite),
            Self::RealmDevice(f) => f.validate_event_binding(event, suite),
            Self::RealmControl(f) => f.validate_event_binding(event, suite),
            Self::RealmRecoveryService(f) => f.validate_event_binding(event, suite),
            Self::AgentRuntime(f) => f.validate_event_binding(event, suite),
            Self::OrganizationGenesis(f) => f.validate_event_binding(event, suite),
            Self::MembershipCompensation(f) => f.validate_event_binding(event, suite),
        }
    }
    pub fn validate_commit_binding(
        &self,
        full: &arkret_wire::CommittedEventFullView,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        if uses_compensation_delegation(&full.event)
            != matches!(self, Self::MembershipCompensation(_))
        {
            return Err(WireError::Protocol(
                "source compensation requires its original wrapped fact".into(),
            ));
        }
        match self {
            Self::AccountDevice(f) => f.validate_commit_binding(full, suite),
            Self::Service(f) => f.validate_commit_binding(full, suite),
            Self::CallService(f) => f.validate_commit_binding(full, suite),
            Self::RealmDevice(f) => f.validate_commit_binding(full, suite),
            Self::RealmControl(f) => f.validate_commit_binding(full, suite),
            Self::RealmRecoveryService(f) => f.validate_commit_binding(full, suite),
            Self::AgentRuntime(f) => f.validate_commit_binding(full, suite),
            Self::OrganizationGenesis(f) => f.validate_commit_binding(full, suite),
            Self::MembershipCompensation(f) => f.validate_commit_binding(full, suite),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalProducerSignerFactEntry {
    pub target: arkret_wire::CommittedEventRef,
    pub producer_signer_fact: HistoricalProducerSignerFact,
}

impl HistoricalProducerSignerFactEntry {
    pub fn validate_target(&self, full: &arkret_wire::CommittedEventFullView) -> Result<()> {
        if self.target.event_id != full.commit.event_ref
            || self.target.commit_id != full.commit.commit_id
            || self.target.stream_ref != full.commit.stream_ref
            || self.target.stream_position != full.commit.stream_position
        {
            return Err(WireError::Protocol(
                "Account Device signer inventory names another exact Commit".into(),
            ));
        }
        let suite = arkret_canonical::canonical::digest_suite(
            full.event.event_id.digest_suite_code().as_str(),
        )?;
        self.producer_signer_fact
            .validate_commit_binding(full, suite)
    }
}

impl AgentRuntimeHistoricalSignerFact {
    pub fn digest(&self) -> Result<Hash> {
        arkret_models_crypto::ContentEndpoint {
            actor_id: self.actor_id.clone(),
            endpoint: arkret_wire::EndpointId::AgentRuntime {
                verification_method: self.verification_method.clone(),
            },
            authorization_event_ref: self.authorization_event_ref.clone(),
            signature_key_base64url: self.public_key_base64url.clone(),
        }
        .validate()?;
        if self.actor_id.as_account_id().is_none() {
            return Err(WireError::Protocol(
                "Agent fact requires its complete Account".to_owned(),
            ));
        }
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }

    pub fn validate_event_binding(
        &self,
        event: &Event,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.digest()?;
        event.verify_producer_proof_self_consistency(suite)?;
        let proof = event
            .producer_proof
            .as_ref()
            .ok_or_else(|| WireError::Protocol("Agent Event lacks producer proof".to_owned()))?;
        if self.event_ref != event.event_id
            || self.actor_id != event.actor_id
            || self.actor_id != *event.actual_signer()
            || event.account_device_producer()?.is_some()
            || self.verification_method != proof.verification_method
        {
            return Err(WireError::Protocol(
                "Agent fact differs from its original native endpoint".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn validate_commit_binding(
        &self,
        full: &arkret_wire::CommittedEventFullView,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        full.validate_shape()?;
        full.commit.validate_content_address()?;
        self.validate_event_binding(&full.event, suite)?;
        if full.commit.producer_signer_fact_digest.as_ref() != Some(&self.digest()?)
            || full.commit.committed_at != self.accepted_at
        {
            return Err(WireError::Protocol(
                "Agent fact differs from its exact original Commit".to_owned(),
            ));
        }
        Ok(())
    }
}

impl PeerStreamScanResponseBody {
    pub fn validate_for_request(&self, request: &arkret_wire::StreamScanRequestBody) -> Result<()> {
        arkret_wire::StreamScanResponseBody {
            endpoint_auth_bundles: self.endpoint_auth_bundles.clone(),
            committed_events: self.committed_events.clone(),
            readable_floor: self.readable_floor.clone(),
            truncated: self.truncated,
        }
        .validate_for_request(request)?;
        if self.producer_signer_facts.len() > 1000 {
            return Err(WireError::Protocol(
                "peer scan signer fact limit exceeded".into(),
            ));
        }
        let mut facts = self.producer_signer_facts.iter();
        for row in &self.committed_events {
            if let arkret_wire::CommittedEventView::Full(full) = row
                && full.commit.producer_signer_fact_digest.is_some()
            {
                let suite = arkret_canonical::canonical::digest_suite(
                    full.event.event_id.digest_suite_code().as_str(),
                )?;
                facts
                    .next()
                    .ok_or_else(|| {
                        WireError::Protocol(
                            "peer Full row lacks original Account Device signer fact".into(),
                        )
                    })?
                    .validate_commit_binding(full, suite)?;
            }
        }
        if facts.next().is_some() {
            return Err(WireError::Protocol(
                "peer scan contains extra or unordered Account Device signer facts".into(),
            ));
        }
        Ok(())
    }
}

impl CommittedEventSubmission {
    /// Build a member-Station replica from an accepted source submission.
    /// Approval evidence stays in the governance Station's private audit;
    /// the exact canonical Event and source Commit are the replica proof.
    #[must_use]
    pub fn from_source_submission(
        source: &EventAdmissionSubmission,
        source_commit: StreamCommit,
        producer_signer_fact: Option<HistoricalProducerSignerFact>,
        genesis_event_ref: Option<EventId>,
        welcomes: Option<Vec<MlsWelcomeDelivery>>,
    ) -> Self {
        Self {
            event_submission: EventAdmissionSubmission::new(source.event.clone()),
            source_commit,
            join_admission_receipt_digest: None,
            producer_signer_fact,
            genesis_event_ref,
            welcomes,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.event_submission.recovery_policy_approval.is_some() {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "committed replication cannot carry a private recovery-policy approval"
                    .into(),
            });
        }
        if self.event_submission.mls_group_state_material.is_some() {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "committed replication cannot carry inline MLS material".into(),
            });
        }
        let event = &self.event_submission.event;
        if event.is_sidecar_genesis() {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "personal Sidecar material cannot be replicated".into(),
            });
        }
        self.event_submission.validate()?;
        if self.event_submission.approval_signatures.is_some()
            || self.event_submission.mls_join_admission_receipt.is_some()
            || self
                .event_submission
                .membership_compensation_delegation
                .is_some()
        {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "committed replication must omit private approval_signatures".to_owned(),
            });
        }
        if self.join_admission_receipt_digest.is_some()
            && !(event.kind == EventKind::MemberState
                && event.payload.get("membership").and_then(|v| v.as_str()) == Some("join")
                || matches!(
                    event.kind,
                    EventKind::InviteAccept | EventKind::RealmInviteLinkAccept
                ))
        {
            return Err(WireError::Protocol(
                "winning receipt digest requires a membership admission".into(),
            ));
        }
        if uses_compensation_delegation(event)
            != matches!(
                self.producer_signer_fact,
                Some(HistoricalProducerSignerFact::MembershipCompensation(_))
            )
        {
            return Err(WireError::Protocol(
                "delegated reduction and its original compensation fact must appear together"
                    .into(),
            ));
        }
        self.source_commit.validate_shape()?;
        match (
            &self.source_commit.producer_signer_fact_digest,
            &self.producer_signer_fact,
        ) {
            (Some(_), Some(fact)) => {
                let full = arkret_wire::CommittedEventFullView {
                    event: self.event_submission.event.clone(),
                    commit: self.source_commit.clone(),
                };
                let suite = arkret_canonical::canonical::digest_suite(
                    full.event.event_id.digest_suite_code().as_str(),
                )?;
                fact.validate_commit_binding(&full, suite)?;
            }
            (None, None) => {}
            _ => {
                return Err(WireError::Protocol(
                    "replication signer fact and original Commit digest must be present together"
                        .into(),
                ));
            }
        }
        let event = &self.event_submission.event;
        if (event.kind == EventKind::MlsCommit) != self.genesis_event_ref.is_some() {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message:
                    "committed replication genesis_event_ref is required only for ak.mls.commit"
                        .to_owned(),
            });
        }
        if let Some(welcomes) = &self.welcomes {
            if event.kind != EventKind::MlsCommit {
                return Err(WireError::ProtocolCode {
                    code: ErrorCode::SchemaViolation,
                    message: "committed replication welcomes are allowed only for ak.mls.commit"
                        .to_owned(),
                });
            }
            if welcomes.is_empty() {
                return Err(WireError::ProtocolCode {
                    code: ErrorCode::SchemaViolation,
                    message: "committed replication welcomes must be omitted rather than empty"
                        .to_owned(),
                });
            }
            if !welcomes
                .windows(2)
                .all(|pair| pair[0].welcome_id < pair[1].welcome_id)
            {
                return Err(WireError::Protocol(
                    "replicated MLS Welcome deliveries must keep submission order and be unique"
                        .to_owned(),
                ));
            }
            for welcome in welcomes {
                welcome.validate_shape()?;
                if welcome.effective_scope != event.scope_ref
                    || welcome.commit_event_ref != event.event_id
                {
                    return Err(WireError::Protocol(
                        "replicated MLS Welcome delivery must bind the exact replicated commit Event"
                            .to_owned(),
                    ));
                }
            }
        }
        let expected_stream = event.stream_ref()?;
        if self.source_commit.event_ref != event.event_id
            || self.source_commit.stream_ref != expected_stream
        {
            return Err(WireError::Protocol(
                "committed_event_submission source_commit must bind the exact submitted Event"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrdinaryRealmBootstrapUnitKind {
    #[serde(rename = "ordinary_realm_bootstrap")]
    OrdinaryRealmBootstrap,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryRealmBootstrapJournalEntry {
    pub unit_kind: OrdinaryRealmBootstrapUnitKind,
    pub idempotency_key: UuidV7,
    pub events: Vec<EventAdmissionSubmission>,
}

/// Frozen local operation, including the idempotency identity. Use the HTTP projection for
/// transport.
pub type OrdinaryRealmBootstrapUnitSubmission = OrdinaryRealmBootstrapJournalEntry;

// The journal retains request identity independently of the canonical HTTP
// entity. Never serialize a journal entry as the entity or accept its header
// inside the entity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryRealmBootstrapHttpBody {
    pub unit_kind: OrdinaryRealmBootstrapUnitKind,
    pub events: Vec<EventAdmissionSubmission>,
}
impl OrdinaryRealmBootstrapUnitSubmission {
    pub fn http_body(&self) -> OrdinaryRealmBootstrapHttpBody {
        OrdinaryRealmBootstrapHttpBody {
            unit_kind: self.unit_kind,
            events: self.events.clone(),
        }
    }
}
impl OrdinaryRealmBootstrapHttpBody {
    pub fn into_submission(
        self,
        key: Option<UuidV7>,
    ) -> Result<OrdinaryRealmBootstrapUnitSubmission> {
        Ok(OrdinaryRealmBootstrapUnitSubmission {
            unit_kind: self.unit_kind,
            events: self.events,
            idempotency_key: key
                .ok_or_else(|| WireError::Protocol("missing Idempotency-Key".into()))?,
        })
    }
}

impl OrdinaryRealmBootstrapUnitSubmission {
    pub fn validate(&self) -> Result<()> {
        let slots =
            realm_bootstrap_profile_descriptor(RealmBootstrapProfile::OrdinaryCollaboration)
                .ordered_slots;
        let mut events = self.events.iter().peekable();
        let first = self.events.first().ok_or_else(|| {
            WireError::Protocol(
                "ordinary Realm bootstrap requires the complete registered unit".to_owned(),
            )
        })?;
        if first.event.scope_ref != arkret_wire::ScopeRef::RealmGenesis {
            return Err(WireError::Protocol(
                "ordinary Realm bootstrap Realm ID must derive from its genesis Event".to_owned(),
            ));
        }
        for slot in slots {
            if events
                .peek()
                .is_some_and(|event| event.event.kind.as_str() == slot.event_kind)
            {
                events.next();
            } else if slot.presence == RealmBootstrapPresence::Required {
                return Err(WireError::Protocol(
                    "ordinary Realm bootstrap Events must follow the registered required slot order"
                        .to_owned(),
                ));
            }
        }
        if events.next().is_some() {
            return Err(WireError::Protocol(
                "ordinary Realm bootstrap contains an unregistered or out-of-order Event"
                    .to_owned(),
            ));
        }
        for event in &self.events {
            event.validate()?;
            if event.event.stream_ref()? != first.event.stream_ref()?
                || event.event.actor_id != first.event.actor_id
            {
                return Err(WireError::Protocol(
                    "ordinary Realm bootstrap Events must bind one Realm and one initiating actor"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectConversationFoundingJournalEntry {
    pub unit_kind: DirectConversationFoundingUnitKind,
    pub idempotency_key: UuidV7,
    pub events: [EventAdmissionSubmission; 4],
}

/// Frozen local operation, including the idempotency identity. Use the HTTP projection for
/// transport.
pub type DirectConversationFoundingUnitSubmission = DirectConversationFoundingJournalEntry;

// The journal retains request identity independently of the canonical HTTP
// entity. Never serialize a journal entry as the entity or accept its header
// inside the entity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectConversationFoundingHttpBody {
    pub unit_kind: DirectConversationFoundingUnitKind,
    pub events: [EventAdmissionSubmission; 4],
}
impl DirectConversationFoundingUnitSubmission {
    pub fn http_body(&self) -> DirectConversationFoundingHttpBody {
        DirectConversationFoundingHttpBody {
            unit_kind: self.unit_kind,
            events: self.events.clone(),
        }
    }
}
impl DirectConversationFoundingHttpBody {
    pub fn into_submission(
        self,
        key: Option<UuidV7>,
    ) -> Result<DirectConversationFoundingUnitSubmission> {
        Ok(DirectConversationFoundingUnitSubmission {
            unit_kind: self.unit_kind,
            events: self.events,
            idempotency_key: key
                .ok_or_else(|| WireError::Protocol("missing Idempotency-Key".into()))?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirectConversationFoundingUnitKind {
    #[serde(rename = "direct_conversation_founding")]
    DirectConversationFounding,
}

impl DirectConversationFoundingUnitSubmission {
    pub fn validate(&self) -> Result<()> {
        validate_direct_conversation_event_order(&self.events)
    }
}

pub fn validate_direct_conversation_event_order(
    events: &[EventAdmissionSubmission; 4],
) -> Result<()> {
    let expected = [
        EventKind::RealmCreate,
        EventKind::MemberState,
        EventKind::MemberState,
        EventKind::StrandCreate,
    ];
    for (submission, kind) in events.iter().zip(expected) {
        submission.validate()?;
        if submission.event.kind != kind {
            return Err(WireError::Protocol(
                "Direct Conversation founding Events must be realm.create, member.state, member.state, strand.create"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembershipCompensationTerminalStatus {
    #[serde(rename = "join_terminal_failed")]
    JoinTerminalFailed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationTerminalCertificate {
    pub admission_id: Uuid,
    pub delegation_id: MembershipCompensationDelegationRef,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "join_commit_id")]
    pub join_commit_ref: Option<StreamCommitId>,
    pub status: MembershipCompensationTerminalStatus,
    #[serde(with = "arkret_wire::serde_helpers::canonical_timestamp")]
    pub certified_at: Timestamp,
    pub issuer_id: DidCoreId,
    pub proof: ProtocolSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationSingleUseBinding {
    pub admission_id: Uuid,
    pub delegation_id: MembershipCompensationDelegationRef,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationEvidence {
    pub delegation: MembershipCompensationDelegation,
    pub terminal_certificate: MembershipCompensationTerminalCertificate,
    pub single_use_binding: MembershipCompensationSingleUseBinding,
}

impl MembershipCompensationEvidence {
    pub fn validate(&self) -> Result<()> {
        self.delegation.validate_content_address()?;
        let admission_id = self.delegation.core.admission_id;
        let delegation_id = &self.delegation.delegation_id;
        if self.delegation.core.reservation_digest.is_some()
            && self.terminal_certificate.join_commit_ref.is_none()
            || self
                .delegation
                .core
                .join_commit_ref
                .as_ref()
                .zip(self.terminal_certificate.join_commit_ref.as_ref())
                .is_some_and(|(a, b)| a != b)
            || self.terminal_certificate.admission_id != admission_id
            || &self.terminal_certificate.delegation_id != delegation_id
            || self.single_use_binding.admission_id != admission_id
            || &self.single_use_binding.delegation_id != delegation_id
        {
            return Err(WireError::Protocol(
                "membership compensation evidence bindings disagree".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationUnitSubmission {
    pub unit_kind: MembershipCompensationUnitKind,
    pub event_submission: EventAdmissionSubmission,
    pub membership_compensation_evidence: MembershipCompensationEvidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembershipCompensationUnitKind {
    #[serde(rename = "membership_compensation")]
    MembershipCompensation,
}

impl MembershipCompensationUnitSubmission {
    pub fn validate(&self) -> Result<()> {
        self.event_submission.validate()?;
        self.membership_compensation_evidence.validate()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAuthorityForwardCompensationRequestBody {
    #[serde(rename = "submission_kind")]
    pub branch: AuthorityForwardBranch,
    pub atomic_submission: MembershipCompensationUnitSubmission,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub content_backup_sources: Option<Vec<crate::content_history::ContentBackupSource>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_absence::deserialize_non_null_optional"
    )]
    pub producer_device_evidence: Option<ForwardAccountDeviceSignerEvidence>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_service_resolutions"
    )]
    pub service_resolutions: Vec<arkret_models_identity::AuthenticatedServiceResolution>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}

impl PeerAuthorityForwardCompensationRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.atomic_submission.validate()?;
        if self
            .content_backup_sources
            .as_ref()
            .is_some_and(|sources| !sources.is_empty())
        {
            return Err(WireError::Protocol(
                "membership compensation has no epoch-content backup sources".into(),
            ));
        }
        validate_resolution_order(
            &[],
            self.producer_device_evidence.as_ref(),
            &self.service_resolutions,
        )?;
        let evidence = &self.atomic_submission.membership_compensation_evidence;
        let core = &evidence.delegation.core;
        let event = &self.atomic_submission.event_submission.event;
        let expected_action = if event.actor_id == core.subject_id {
            arkret_wire::MembershipCompensationAction::Leave
        } else {
            arkret_wire::MembershipCompensationAction::Remove
        };
        if expected_action != core.action
            || core.reservation_digest.is_none()
            || event.kind != EventKind::MemberState
            || event.executed_by.as_ref() != Some(&core.executor_id)
            || event.authorization_ref.as_ref().map(|r| r.as_str())
                != Some(evidence.delegation.delegation_id.as_str())
            || event
                .producer_proof
                .as_ref()
                .is_none_or(|p| p.verification_method != core.verification_method)
            || event.scope_ref.as_realm_scope() != Some(&core.resource_realm_id)
            || event.payload.get("member_actor_id")
                != Some(&serde_json::to_value(&core.subject_id)?)
            || event
                .payload
                .get("membership")
                .and_then(|value| value.as_str())
                != Some("leave")
        {
            return Err(WireError::Protocol(
                "compensation must execute the activated author delegation".into(),
            ));
        }
        let actual_device = validate_producer_device_evidence_presence(
            event,
            self.producer_device_evidence.as_ref(),
        )?;
        arkret_wire::validate_endpoint_auth_dictionary(
            &self.endpoint_auth_bundles,
            self.producer_device_evidence.iter().filter_map(|source| {
                source
                    .device_projection_attestation
                    .attestation
                    .endpoint_auth_bundle_id
                    .as_ref()
            }),
        )?;
        match &core.executor_id {
            ActorId::Account { account_id }
                if actual_device.is_some() && account_id.station_id == core.executor_service_id => {
            }
            ActorId::Service { service_id } if service_id == &core.executor_service_id => {}
            _ => {
                return Err(WireError::Protocol(
                    "compensation requires its designated native executor".into(),
                ));
            }
        }
        if let Some(device) = &self.producer_device_evidence {
            let source = &device
                .device_projection_attestation
                .attestation
                .event_authorization;
            if source.event_id != event.event_id
                || source.forward_body_digest != authority_forward_body_digest(self)?
            {
                return Err(WireError::Protocol(
                    "executor evidence differs from the signed unit".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationFederationSubmission {
    pub unit_kind: MembershipCompensationUnitKind,
    pub committed_event: CommittedEventSubmission,
}

impl MembershipCompensationFederationSubmission {
    pub fn validate(&self) -> Result<()> {
        self.committed_event.validate()?;
        if !uses_compensation_delegation(&self.committed_event.event_submission.event) {
            return Err(WireError::Protocol(
                "compensation replication requires the original delegated reduction".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum SelfAuthoritySubmitRequestBody {
    Event(EventAdmissionSubmission),
    MlsCommit(MlsCommitSubmission),
    OrdinaryRealmBootstrap(OrdinaryRealmBootstrapUnitSubmission),
    DirectConversationFounding(DirectConversationFoundingUnitSubmission),
    MembershipCompensation(MembershipCompensationUnitSubmission),
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SelfAuthoritySubmitHttpBody {
    Event(Box<EventAdmissionSubmission>),
    MlsCommit(Box<arkret_wire::MlsCommitHttpBody>),
    OrdinaryRealmBootstrap(Box<OrdinaryRealmBootstrapHttpBody>),
    DirectConversationFounding(Box<DirectConversationFoundingHttpBody>),
    MembershipCompensation(Box<MembershipCompensationUnitSubmission>),
}
impl SelfAuthoritySubmitRequestBody {
    pub fn http_idempotency_key(&self) -> Option<UuidV7> {
        match self {
            Self::MlsCommit(v) => Some(v.idempotency_key),
            Self::OrdinaryRealmBootstrap(v) => Some(v.idempotency_key),
            Self::DirectConversationFounding(v) => Some(v.idempotency_key),
            _ => None,
        }
    }
    pub fn http_body(&self) -> SelfAuthoritySubmitHttpBody {
        match self {
            Self::Event(v) => SelfAuthoritySubmitHttpBody::Event(Box::new(v.clone())),
            Self::MlsCommit(v) => SelfAuthoritySubmitHttpBody::MlsCommit(Box::new(v.http_body())),
            Self::OrdinaryRealmBootstrap(v) => {
                SelfAuthoritySubmitHttpBody::OrdinaryRealmBootstrap(Box::new(v.http_body()))
            }
            Self::DirectConversationFounding(v) => {
                SelfAuthoritySubmitHttpBody::DirectConversationFounding(Box::new(v.http_body()))
            }
            Self::MembershipCompensation(v) => {
                SelfAuthoritySubmitHttpBody::MembershipCompensation(Box::new(v.clone()))
            }
        }
    }
}
impl SelfAuthoritySubmitHttpBody {
    pub fn into_submission(self, key: Option<UuidV7>) -> Result<SelfAuthoritySubmitRequestBody> {
        let request = match self {
            Self::Event(v) if key.is_none() => SelfAuthoritySubmitRequestBody::Event(*v),
            Self::MlsCommit(v) => {
                SelfAuthoritySubmitRequestBody::MlsCommit(v.into_submission(key)?)
            }
            Self::OrdinaryRealmBootstrap(v) => {
                SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(v.into_submission(key)?)
            }
            Self::DirectConversationFounding(v) => {
                SelfAuthoritySubmitRequestBody::DirectConversationFounding(v.into_submission(key)?)
            }
            Self::MembershipCompensation(v) if key.is_none() => {
                SelfAuthoritySubmitRequestBody::MembershipCompensation(*v)
            }
            _ => return Err(WireError::Protocol("unexpected Idempotency-Key".into())),
        };
        request.validate()?;
        Ok(request)
    }
}

impl SelfAuthoritySubmitRequestBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Event(value) => {
                value.validate()?;
                if value.event.kind == EventKind::MlsGenesis
                    && value.mls_group_state_material.is_none()
                {
                    return Err(WireError::ProtocolCode {
                        code: ErrorCode::SchemaViolation,
                        message: "MLS Genesis requires inline public material".into(),
                    });
                }
                if value.event.kind == EventKind::MlsCommit {
                    return Err(WireError::ProtocolCode {
                        code: ErrorCode::SchemaViolation,
                        message: "first MLS admission requires the complete MlsCommitSubmission"
                            .to_owned(),
                    });
                }
                Ok(())
            }
            Self::MlsCommit(value) => {
                value
                    .mls_group_state_material
                    .as_ref()
                    .ok_or_else(|| WireError::ProtocolCode {
                        code: ErrorCode::SchemaViolation,
                        message: "MLS Commit requires inline public material".into(),
                    })?
                    .validate()?;
                value.validate()
            }
            Self::OrdinaryRealmBootstrap(value) => value.validate(),
            Self::DirectConversationFounding(value) => value.validate(),
            Self::MembershipCompensation(value) => value.validate(),
        }
    }
}

/// Enforce the Event-determined presence of `producer_device_evidence`.
///
/// The member is not optional in the protocol sense: it MUST be present
/// exactly when the Event's actual signer has the Account Device shape
/// ([`Event::account_device_producer`]) and MUST be absent otherwise. A missing
/// or superfluous member is a `schema_violation`. Returns the Account Device
/// producer that the carried evidence has to be verified against.
pub fn validate_producer_device_evidence_presence(
    event: &Event,
    producer_device_evidence: Option<&ForwardAccountDeviceSignerEvidence>,
) -> Result<Option<AccountDeviceProducer>> {
    let producer = event.account_device_producer()?;
    match (&producer, producer_device_evidence) {
        (Some(_), Some(_)) | (None, None) => Ok(producer),
        (Some(_), None) => Err(WireError::ProtocolCode {
            code: ErrorCode::SchemaViolation,
            message:
                "authority_forward of an Account Device producer requires producer_device_evidence"
                    .to_owned(),
        }),
        (None, Some(_)) => Err(WireError::ProtocolCode {
            code: ErrorCode::SchemaViolation,
            message:
                "producer_device_evidence is forbidden unless the producer is an Account Device"
                    .to_owned(),
        }),
    }
}

/// Account producers with a non-device method require the independently
/// verified Agent sibling; an unknown account method is never a service fallback.
pub fn validate_producer_agent_evidence_presence(
    event: &Event,
    evidence: Option<&AgentProducerEvidence>,
) -> Result<()> {
    let producer = event.executed_by.as_ref().unwrap_or(&event.actor_id);
    let required = producer.as_account_id().is_some() && event.account_device_producer()?.is_none();
    if required != evidence.is_some() {
        return Err(WireError::ProtocolCode {
            code: ErrorCode::SchemaViolation,
            message: "producer_agent_evidence is required exactly for an Agent runtime producer"
                .into(),
        });
    }
    Ok(())
}

pub use arkret_wire::{MLS_GROUP_STATE_MATERIAL_MAX_BLOB_BYTES, MlsGroupStateMaterial};

// Field order is byte-for-byte the authority_forward branch order of
// authority-commit-operations.schema.json#/$defs/peer_submit_request_body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAuthorityForwardEventRequestBody {
    #[serde(rename = "submission_kind")]
    pub branch: AuthorityForwardBranch,
    pub event_submission: EventAdmissionSubmission,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mls_group_state_material: Option<MlsGroupStateMaterial>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub content_backup_sources: Option<Vec<crate::content_history::ContentBackupSource>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_device_evidence: Option<ForwardAccountDeviceSignerEvidence>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_service_resolutions"
    )]
    pub service_resolutions: Vec<arkret_models_identity::AuthenticatedServiceResolution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_agent_evidence: Option<AgentProducerEvidence>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub successor_device_evidence: Option<arkret_models_identity::AccountDeviceSignerEvidence>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}

impl PeerAuthorityForwardEventRequestBody {
    /// Structural candidate only. Admission must independently establish the
    /// actual accepted inception/purpose and execute the registered native unit.
    pub fn is_native_pcr_candidate(&self) -> bool {
        self.producer_device_evidence.is_none()
            && self.producer_agent_evidence.is_none()
            && self.successor_device_evidence.is_none()
            && self.event_submission.event.kind != EventKind::RealmCreate
            && arkret_wire::requirements_for(arkret_wire::ProfileId::PRINCIPAL_CONTROL_REALM_V1)
                .and_then(|profile| profile.realm_event_kind_allowlist)
                .is_some_and(|kinds| kinds.contains(&self.event_submission.event.kind.as_str()))
    }
    /// Structural Organization bootstrap candidate, never proof of its source.
    /// Admission must verify the independent Organization authority and complete
    /// native Account/PCR unit. Actual producer evidence keeps its normal rules.
    pub fn is_organization_pcr_genesis_candidate(&self) -> bool {
        let event = &self.event_submission.event;
        let producer = match self.account_device_producer() {
            Ok(Some(_)) => true,
            Ok(None) => matches!(event.actual_signer(), ActorId::Service { .. }),
            Err(_) => false,
        };
        event.kind == EventKind::RealmCreate
            && event.actor_id.as_account_id().is_some()
            && event
                .payload
                .get("object")
                .and_then(|object| object.get("purpose"))
                .and_then(serde_json::Value::as_str)
                == Some("principal_control")
            && event.executed_by.is_some()
            && event.authorization_ref.is_some()
            && event
                .payload
                .get("object")
                .is_some_and(|object| object.get("founding_device_descriptor").is_none())
            && self.mls_group_state_material.is_none()
            && self.content_backup_sources.is_none()
            && self.successor_device_evidence.is_none()
            && self.producer_agent_evidence.is_none()
            && producer
    }

    pub fn new_agent(
        event_submission: EventAdmissionSubmission,
        mls_group_state_material: Option<MlsGroupStateMaterial>,
        content_backup_sources: Option<Vec<crate::content_history::ContentBackupSource>>,
        producer_agent_evidence: AgentProducerEvidence,
        service_resolutions: Vec<arkret_models_identity::AuthenticatedServiceResolution>,
    ) -> Result<Self> {
        let request = Self {
            endpoint_auth_bundles: Vec::new(),
            service_resolutions,
            branch: AuthorityForwardBranch::AuthorityForward,
            event_submission,
            mls_group_state_material,
            content_backup_sources,
            producer_device_evidence: None,
            producer_agent_evidence: Some(producer_agent_evidence),
            successor_device_evidence: None,
        };
        request.validate()?;
        Ok(request)
    }
    /// Build a validated forward. `mls_group_state_material` carries the two
    /// referenced Blobs of an `ak.mls.genesis` and is `None` for every other
    /// kind; `producer_device_evidence` is the freshly signed evidence for a
    /// Account Device producer and `None` otherwise.
    pub fn new(
        event_submission: EventAdmissionSubmission,
        mls_group_state_material: Option<MlsGroupStateMaterial>,
        content_backup_sources: Option<Vec<crate::content_history::ContentBackupSource>>,
        producer_device_evidence: Option<ForwardAccountDeviceSignerEvidence>,
        service_resolutions: Vec<arkret_models_identity::AuthenticatedServiceResolution>,
    ) -> Result<Self> {
        let request = Self {
            endpoint_auth_bundles: Vec::new(),
            service_resolutions,
            branch: AuthorityForwardBranch::AuthorityForward,
            event_submission,
            mls_group_state_material,
            content_backup_sources,
            producer_device_evidence,
            producer_agent_evidence: None,
            successor_device_evidence: None,
        };
        request.validate()?;
        Ok(request)
    }

    pub fn new_owner_transfer(
        event_submission: EventAdmissionSubmission,
        producer_device_evidence: ForwardAccountDeviceSignerEvidence,
        successor_device_evidence: arkret_models_identity::AccountDeviceSignerEvidence,
        service_resolutions: Vec<arkret_models_identity::AuthenticatedServiceResolution>,
    ) -> Result<Self> {
        let request = Self {
            endpoint_auth_bundles: Vec::new(),
            service_resolutions,
            branch: AuthorityForwardBranch::AuthorityForward,
            event_submission,
            mls_group_state_material: None,
            content_backup_sources: None,
            producer_device_evidence: Some(producer_device_evidence),
            producer_agent_evidence: None,
            successor_device_evidence: Some(successor_device_evidence),
        };
        request.validate()?;
        Ok(request)
    }

    pub fn validate(&self) -> Result<()> {
        if self.event_submission.recovery_policy_approval.is_some() {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "peer forwarding cannot carry a private recovery-policy approval".into(),
            });
        }
        if self.event_submission.mls_group_state_material.is_some() {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "nested peer material is forbidden".into(),
            });
        }
        if self.event_submission.event.is_sidecar_genesis() {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "personal Sidecar material cannot be forwarded".into(),
            });
        }
        self.event_submission.validate()?;
        if self.event_submission.event.kind == EventKind::MlsCommit {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "first MLS admission requires the complete MlsCommitSubmission".to_owned(),
            });
        }
        match (
            &self.event_submission.event.kind,
            &self.successor_device_evidence,
        ) {
            (EventKind::RealmOwnerTransfer, Some(evidence)) => {
                let event = &self.event_submission.event;
                let payload: crate::events_payloads::realm::RealmOwnerTransferPayload =
                    serde_json::from_value(serde_json::Value::Object(
                        event.payload.clone().into_iter().collect(),
                    ))?;
                evidence.validate_owner_transfer_binding(
                    &payload.acceptance_intent(&event.scope_ref, &event.actor_id)?,
                    &payload.successor_acceptance,
                )?;
            }
            (EventKind::RealmOwnerTransfer, None) | (_, Some(_)) => {
                return Err(WireError::Protocol(
                    "successor Device evidence is required only for owner transfer".into(),
                ));
            }
            _ => {}
        }
        crate::content_history::validate_backup_source_candidates(
            &[&self.event_submission.event],
            self.content_backup_sources.as_deref(),
            &self.service_resolutions,
        )?;
        validate_resolution_order(
            self.content_backup_sources.as_deref().unwrap_or_default(),
            self.producer_device_evidence.as_ref(),
            &self.service_resolutions,
        )?;
        let genesis = self.event_submission.event.kind == EventKind::MlsGenesis;
        match (&self.mls_group_state_material, genesis) {
            (Some(material), true) => material.validate()?,
            (None, false) => {}
            (None, true) => {
                return Err(WireError::ProtocolCode {
                    code: ErrorCode::SchemaViolation,
                    message:
                        "authority_forward of ak.mls.genesis requires mls_group_state_material"
                            .to_owned(),
                });
            }
            (Some(_), false) => {
                return Err(WireError::ProtocolCode {
                    code: ErrorCode::SchemaViolation,
                    message:
                        "mls_group_state_material is forbidden unless the Event is ak.mls.genesis"
                            .to_owned(),
                });
            }
        }
        if self.is_native_pcr_candidate() {
            return Ok(());
        }
        validate_producer_agent_evidence_presence(
            &self.event_submission.event,
            self.producer_agent_evidence.as_ref(),
        )?;
        self.account_device_producer().map(drop)
    }

    /// Account Device producer of the forwarded Event, after enforcing the
    /// presence rule for `producer_device_evidence`.
    pub fn account_device_producer(&self) -> Result<Option<AccountDeviceProducer>> {
        validate_producer_device_evidence_presence(
            &self.event_submission.event,
            self.producer_device_evidence.as_ref(),
        )
    }
}

/// Original H evidence for one Add. No batch or sibling claims are disclosed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsAddClaimSource {
    pub claim_attestation: arkret_wire::KeyPackageClaimAttestation,
    pub claim_issuer_resolution: arkret_models_identity::AuthenticatedServiceResolution,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub leaf_allocation: Option<Box<arkret_wire::MlsLeafAllocation>>,
}

// Field order is byte-for-byte the authority_forward branch order of
// authority-commit-operations.schema.json#/$defs/peer_submit_request_body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAuthorityForwardMlsRequestBody {
    #[serde(rename = "submission_kind")]
    pub branch: AuthorityForwardBranch,
    pub mls_submission: crate::content_history::PeerMlsCommitSubmission,
    pub mls_group_state_material: MlsGroupStateMaterial,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub mls_add_claim_sources: Option<Vec<MlsAddClaimSource>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub content_backup_sources: Option<Vec<crate::content_history::ContentBackupSource>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_device_evidence: Option<ForwardAccountDeviceSignerEvidence>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_service_resolutions"
    )]
    pub service_resolutions: Vec<arkret_models_identity::AuthenticatedServiceResolution>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_agent_evidence: Option<AgentProducerEvidence>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}
// The journal retains request identity independently of the canonical HTTP
// entity. Never serialize a journal entry as the entity or accept its header
// inside the entity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAuthorityForwardMlsHttpBody {
    #[serde(rename = "submission_kind")]
    pub branch: AuthorityForwardBranch,
    pub mls_submission:
        arkret_wire::MlsCommitHttpBody<crate::content_history::ContentRecoverySource>,
    pub mls_group_state_material: MlsGroupStateMaterial,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub mls_add_claim_sources: Option<Vec<MlsAddClaimSource>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub content_backup_sources: Option<Vec<crate::content_history::ContentBackupSource>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_device_evidence: Option<ForwardAccountDeviceSignerEvidence>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_service_resolutions"
    )]
    pub service_resolutions: Vec<arkret_models_identity::AuthenticatedServiceResolution>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_agent_evidence: Option<AgentProducerEvidence>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}
impl PeerAuthorityForwardMlsRequestBody {
    pub fn http_body(&self) -> PeerAuthorityForwardMlsHttpBody {
        PeerAuthorityForwardMlsHttpBody {
            endpoint_auth_bundles: self.endpoint_auth_bundles.clone(),
            branch: self.branch,
            mls_submission: self.mls_submission.http_body(),
            mls_group_state_material: self.mls_group_state_material.clone(),
            mls_add_claim_sources: self.mls_add_claim_sources.clone(),
            content_backup_sources: self.content_backup_sources.clone(),
            producer_device_evidence: self.producer_device_evidence.clone(),
            service_resolutions: self.service_resolutions.clone(),
            producer_agent_evidence: self.producer_agent_evidence.clone(),
        }
    }
}
impl PeerAuthorityForwardMlsHttpBody {
    pub fn into_submission(
        self,
        key: Option<UuidV7>,
    ) -> Result<PeerAuthorityForwardMlsRequestBody> {
        Ok(PeerAuthorityForwardMlsRequestBody {
            endpoint_auth_bundles: self.endpoint_auth_bundles,
            branch: self.branch,
            mls_submission: self.mls_submission.into_submission(key)?,
            mls_group_state_material: self.mls_group_state_material,
            mls_add_claim_sources: self.mls_add_claim_sources,
            content_backup_sources: self.content_backup_sources,
            producer_device_evidence: self.producer_device_evidence,
            service_resolutions: self.service_resolutions,
            producer_agent_evidence: self.producer_agent_evidence,
        })
    }
}

impl PeerAuthorityForwardMlsRequestBody {
    pub fn new_agent(
        mls_submission: crate::content_history::PeerMlsCommitSubmission,
        mls_group_state_material: MlsGroupStateMaterial,
        content_backup_sources: Option<Vec<crate::content_history::ContentBackupSource>>,
        producer_agent_evidence: AgentProducerEvidence,
        service_resolutions: Vec<arkret_models_identity::AuthenticatedServiceResolution>,
    ) -> Result<Self> {
        let request = Self {
            endpoint_auth_bundles: Vec::new(),
            service_resolutions,
            branch: AuthorityForwardBranch::AuthorityForward,
            mls_submission,
            mls_group_state_material,
            mls_add_claim_sources: None,
            content_backup_sources,
            producer_device_evidence: None,
            producer_agent_evidence: Some(producer_agent_evidence),
        };
        request.validate()?;
        Ok(request)
    }
    /// Build a validated MLS forward. The Commit Event's producer decides
    /// whether `producer_device_evidence` is required or forbidden.
    pub fn new(
        mls_submission: crate::content_history::PeerMlsCommitSubmission,
        mls_group_state_material: MlsGroupStateMaterial,
        content_backup_sources: Option<Vec<crate::content_history::ContentBackupSource>>,
        producer_device_evidence: Option<ForwardAccountDeviceSignerEvidence>,
        service_resolutions: Vec<arkret_models_identity::AuthenticatedServiceResolution>,
    ) -> Result<Self> {
        let request = Self {
            endpoint_auth_bundles: Vec::new(),
            service_resolutions,
            branch: AuthorityForwardBranch::AuthorityForward,
            mls_submission,
            mls_group_state_material,
            mls_add_claim_sources: None,
            content_backup_sources,
            producer_device_evidence,
            producer_agent_evidence: None,
        };
        request.validate()?;
        Ok(request)
    }

    /// Validate immutable carrier shape without first-admission producer evidence.
    pub fn validate_replay_shape(&self) -> Result<()> {
        if self.mls_submission.mls_group_state_material.is_some() {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "nested peer material is forbidden".into(),
            });
        }
        if self.mls_submission.commit_event.is_sidecar_genesis() {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "personal Sidecar material cannot be forwarded".into(),
            });
        }
        self.mls_submission.validate()?;
        if let Some(sources) = &self.mls_add_claim_sources {
            if sources.is_empty() || sources.len() > self.mls_submission.welcomes.len() {
                return Err(WireError::ProtocolCode {
                    code: ErrorCode::SchemaViolation,
                    message:
                        "an MLS claim source list must cover a non-empty subset of the Welcomes"
                            .into(),
                });
            }
            let mut originals = std::collections::BTreeSet::new();
            for source in sources {
                if !originals.insert(arkret_canonical::canonical_json_bytes(source)?) {
                    return Err(WireError::ProtocolCode {
                        code: ErrorCode::SchemaViolation,
                        message: "identical MLS claim sources occur more than once".into(),
                    });
                }
            }
        }
        crate::content_history::validate_backup_source_candidates(
            &[&self.mls_submission.commit_event],
            self.content_backup_sources.as_deref(),
            &self.service_resolutions,
        )?;
        validate_resolution_order(
            self.content_backup_sources.as_deref().unwrap_or_default(),
            self.producer_device_evidence.as_ref(),
            &self.service_resolutions,
        )?;
        self.mls_group_state_material.validate()?;
        if self
            .mls_submission
            .commit_event
            .payload
            .contains_key("recovery_binding")
            != self.mls_submission.recovery_source.is_some()
        {
            return Err(WireError::Protocol(
                "peer recovery submission requires exactly its owning-Station source".into(),
            ));
        }
        if let Some(source) = &self.mls_submission.recovery_source {
            source.validate_submission_binding(&self.mls_submission.commit_event)?;
        }
        Ok(())
    }

    /// Absence of both dynamic proofs is result-only for an ordinary Account unit.
    /// A receiver must never admit a new Event from this request on a miss.
    pub fn is_original_result_probe(&self) -> bool {
        self.mls_submission.recovery_source.is_none()
            && self
                .mls_submission
                .commit_event
                .actual_signer()
                .as_account_id()
                .is_some()
            && self.producer_device_evidence.is_none()
            && self.producer_agent_evidence.is_none()
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_replay_shape()?;
        validate_producer_agent_evidence_presence(
            &self.mls_submission.commit_event,
            self.producer_agent_evidence.as_ref(),
        )?;
        self.account_device_producer().map(drop)
    }

    /// Account Device producer of the Commit Event, after enforcing the
    /// presence rule for `producer_device_evidence`.
    pub fn account_device_producer(&self) -> Result<Option<AccountDeviceProducer>> {
        validate_producer_device_evidence_presence(
            &self.mls_submission.commit_event,
            self.producer_device_evidence.as_ref(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerCommittedReplicationRequestBody {
    #[serde(rename = "submission_kind")]
    pub branch: CommittedReplicationBranch,
    pub replications: Vec<CommittedEventSubmission>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateAcceptanceStatus {
    Committed,
    Duplicate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryRealmBootstrapAcceptanceOutcome {
    pub unit_kind: OrdinaryRealmBootstrapUnitKind,
    pub status: AggregateAcceptanceStatus,
    pub commits: Vec<StreamCommit>,
}

impl OrdinaryRealmBootstrapAcceptanceOutcome {
    pub fn validate(&self) -> Result<()> {
        if !(7..=9).contains(&self.commits.len()) {
            return Err(WireError::Protocol(
                "ordinary Realm bootstrap outcome requires 7..=9 StreamCommits".to_owned(),
            ));
        }
        let first = &self.commits[0];
        if first.stream_position != 0 || !matches!(&first.stream_ref, StreamRef::Realm { .. }) {
            return Err(WireError::Protocol(
                "ordinary Realm bootstrap must begin at position zero in its Realm stream"
                    .to_owned(),
            ));
        }
        for commit in &self.commits {
            commit.validate_shape()?;
            if commit.stream_ref != first.stream_ref {
                return Err(WireError::Protocol(
                    "ordinary Realm bootstrap StreamCommits must share one Realm stream".to_owned(),
                ));
            }
        }
        if !self.commits.windows(2).all(|pair| {
            pair[1].stream_position == pair[0].stream_position.saturating_add(1)
                && pair[1].previous_commit_ref == Some(pair[0].commit_id.clone())
        }) {
            return Err(WireError::Protocol(
                "ordinary Realm bootstrap StreamCommits must be consecutive".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectConversationFoundingAcceptanceOutcome {
    pub unit_kind: DirectConversationFoundingUnitKind,
    pub status: AggregateAcceptanceStatus,
    pub commits: [StreamCommit; 4],
}

impl DirectConversationFoundingAcceptanceOutcome {
    pub fn validate(&self) -> Result<()> {
        for commit in &self.commits {
            commit.validate_shape()?;
        }
        let first = &self.commits[0];
        if first.stream_position != 0
            || first.previous_commit_ref.is_some()
            || !matches!(first.stream_ref, StreamRef::Realm { .. })
            || self
                .commits
                .iter()
                .any(|commit| commit.stream_ref != first.stream_ref)
        {
            return Err(WireError::Protocol(
                "Direct Conversation founding must begin at zero in one Realm stream".to_owned(),
            ));
        }
        if !self.commits.windows(2).all(|pair| {
            pair[1].stream_position == pair[0].stream_position.saturating_add(1)
                && pair[1].previous_commit_ref == Some(pair[0].commit_id.clone())
        }) {
            return Err(WireError::Protocol(
                "Direct Conversation outcome commits must be one consecutive chain".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationAcceptanceOutcome {
    pub unit_kind: MembershipCompensationUnitKind,
    pub status: AggregateAcceptanceStatus,
    pub commit: StreamCommit,
}

impl MembershipCompensationAcceptanceOutcome {
    pub fn validate(&self) -> Result<()> {
        self.commit.validate_shape()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum SelfAuthoritySubmitResponseBody {
    Ordinary(arkret_wire::AuthoritySubmitResponseBody),
    OrdinaryRealmBootstrap(OrdinaryRealmBootstrapAcceptanceOutcome),
    DirectConversationFounding(DirectConversationFoundingAcceptanceOutcome),
    MembershipCompensation(MembershipCompensationAcceptanceOutcome),
}

impl SelfAuthoritySubmitResponseBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Ordinary(value) => value.validate_shape(),
            Self::OrdinaryRealmBootstrap(value) => value.validate(),
            Self::DirectConversationFounding(value) => value.validate(),
            Self::MembershipCompensation(value) => value.validate(),
        }
    }

    pub fn validate_for_request(&self, request: &SelfAuthoritySubmitRequestBody) -> Result<()> {
        request.validate()?;
        self.validate()?;
        let branch_matches = matches!(
            (request, self),
            (
                SelfAuthoritySubmitRequestBody::Event(_)
                    | SelfAuthoritySubmitRequestBody::MlsCommit(_),
                Self::Ordinary(_)
            ) | (
                SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(_),
                Self::OrdinaryRealmBootstrap(_)
            ) | (
                SelfAuthoritySubmitRequestBody::DirectConversationFounding(_),
                Self::DirectConversationFounding(_)
            ) | (
                SelfAuthoritySubmitRequestBody::MembershipCompensation(_),
                Self::MembershipCompensation(_)
            )
        );

        if branch_matches {
            if let (
                SelfAuthoritySubmitRequestBody::DirectConversationFounding(request),
                Self::DirectConversationFounding(outcome),
            ) = (request, self)
            {
                for (submission, commit) in request.events.iter().zip(&outcome.commits) {
                    arkret_wire::CommittedEventFullView {
                        event: submission.event.clone(),
                        commit: commit.clone(),
                    }
                    .validate_shape()?;
                }
            }
            if let (
                SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(request),
                Self::OrdinaryRealmBootstrap(outcome),
            ) = (request, self)
                && (request.events.len() != outcome.commits.len()
                    || !request
                        .events
                        .iter()
                        .zip(&outcome.commits)
                        .all(|(event, commit)| event.event.event_id == commit.event_ref))
            {
                return Err(WireError::Protocol(
                    "ordinary Realm bootstrap outcome must commit each submitted Event in order"
                        .to_owned(),
                ));
            }
            Ok(())
        } else {
            Err(WireError::Protocol(
                "self submit response branch does not match request branch".to_owned(),
            ))
        }
    }
}

/// One same-order row of `replication_outcomes[]`; its array position is the
/// only link to the request replication, so no index or coordinates are echoed.
/// `Stored {}` / `Duplicate {}` are braced on purpose: serde ignores extra
/// members on internally tagged unit variants, so only struct variants keep
/// `deny_unknown_fields` closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum CommittedEventReplicationOutcome {
    Stored {},
    Duplicate {},
    Rejected { reason_code: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAuthorityForwardResponseBody {
    #[serde(rename = "submission_kind")]
    pub branch: AuthorityForwardBranch,
    pub response_body: ForwardedAuthorityResponseBody,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerCommittedReplicationResponseBody {
    #[serde(rename = "submission_kind")]
    pub branch: CommittedReplicationBranch,
    pub replication_outcomes: Vec<CommittedEventReplicationOutcome>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredAtomicUnitRejection {
    pub unit_kind: RegisteredAtomicUnitKind,
    pub status: RegisteredAtomicUnitRejectionStatus,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub details: Option<DirectConversationFoundingMissingDependencyList>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegisteredAtomicUnitKind {
    DirectConversationFounding,
    MembershipCompensation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegisteredAtomicUnitRejectionStatus {
    #[serde(rename = "rejected")]
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DirectConversationFoundingMissingDependency {
    CommittedEvent { event_id: EventId },
    StreamCommit { commit_id: StreamCommitId },
    ContactRoundEvidence { source_event_ref: EventId },
    AgentProvisionRef { source_event_ref: EventId },
    ServiceVerificationMethod { verification_method: DidUrl },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectConversationFoundingMissingDependencyList {
    pub missing_dependencies: Vec<DirectConversationFoundingMissingDependency>,
}

impl DirectConversationFoundingMissingDependencyList {
    pub fn validate(&self) -> Result<()> {
        if self.missing_dependencies.is_empty()
            || self.missing_dependencies.len() > 16
            || !self
                .missing_dependencies
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        {
            return Err(WireError::Protocol(
                "missing_dependencies must contain 1..=16 canonical sorted unique entries"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectConversationFoundingDependencyMissingProblem {
    #[serde(rename = "type")]
    pub problem_type: DependencyMissingProblemType,
    pub title: DependencyMissingProblemTitle,
    pub status: u16,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub instance: Option<String>,
    pub details: DirectConversationFoundingMissingDependencyList,
}

impl DirectConversationFoundingDependencyMissingProblem {
    pub fn validate(&self) -> Result<()> {
        if self.status != 409 || self.detail.is_empty() || self.detail.len() > 4096 {
            return Err(WireError::Protocol(
                "dependency_missing problem requires status 409 and a bounded non-empty detail"
                    .to_owned(),
            ));
        }
        if self
            .instance
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > 512)
        {
            return Err(WireError::Protocol(
                "dependency_missing problem instance is outside its bounds".to_owned(),
            ));
        }
        self.details.validate()
    }
}

pub fn validate_reason_code(value: &str) -> Result<()> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if valid {
        Ok(())
    } else {
        Err(WireError::Protocol(
            "reason_code must match ^[a-z][a-z0-9_]{0,63}$".to_owned(),
        ))
    }
}

impl AuthorityRealmAuthorityHandoffRequestBody {
    pub fn validate_shape(&self) -> Result<()> {
        self.handoff.validate_shape()?;
        self.private_state.validate_handoff(&self.handoff)?;
        if self.handoff.private_state_digest
            != arkret_canonical::canonical_sha256(&self.private_state)?
        {
            return Err(WireError::Protocol(
                "handoff private_state manifest does not match signed private_state_digest".into(),
            ));
        }
        let unsigned_snapshot = arkret_canonical::canonical::unsigned_value(
            &self.snapshot,
            &["snapshot_id", "signature"],
        )?;
        if self.snapshot.snapshot_id
            != arkret_wire::RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
                &arkret_canonical::canonical_json_bytes(&unsigned_snapshot)?,
            ))
        {
            return Err(WireError::Protocol(
                "handoff snapshot content address mismatch".into(),
            ));
        }
        self.authority_bundle.validate_shape()?;
        let genesis: crate::events_payloads::realm::RealmCreatePayload = serde_json::from_value(
            serde_json::to_value(&self.authority_bundle.genesis_event.payload)?,
        )?;
        if genesis.object.purpose == crate::events_payloads::realm::RealmPurpose::Sidecar {
            return Err(WireError::Protocol(
                "a private Sidecar cannot enter a handoff".into(),
            ));
        }
        if self.final_stream_heads.is_empty()
            || !self
                .final_stream_heads
                .windows(2)
                .all(|pair| pair[0].stream_ref < pair[1].stream_ref)
            || self
                .final_stream_heads
                .iter()
                .any(|head| head.stream_ref.realm_id() != Some(&self.handoff.realm_id))
        {
            return Err(WireError::Protocol(
                "authority handoff final stream heads must be non-empty, sorted, unique, and same-Realm"
                    .to_owned(),
            ));
        }
        let heads_digest = Hash::new(arkret_canonical::canonical_sha256(
            &self.final_stream_heads,
        )?)?;
        let realm_stream_ref = StreamRef::Realm {
            realm_id: self.handoff.realm_id.clone(),
        };
        let final_realm_head = self
            .final_stream_heads
            .iter()
            .find(|head| head.stream_ref == realm_stream_ref)
            .ok_or_else(|| {
                WireError::Protocol(
                    "authority handoff manifest must include the Realm stream head".to_owned(),
                )
            })?;
        if heads_digest != self.handoff.final_stream_heads_digest
            || final_realm_head.commit_id != self.handoff.change_commit_id
            || self.snapshot.snapshot_id != self.handoff.snapshot_ref
            || &self.snapshot.realm_id != &self.handoff.realm_id
            || self.snapshot.governance_generation != self.handoff.from_generation
            || self.snapshot.visible_stream_heads != self.final_stream_heads
            || detached_signature_service_id(&self.snapshot.signature)?
                != self.handoff.from_service_id
            || self.authority_bundle.realm_id != self.handoff.realm_id
            || self.authority_bundle.current_assertion.current_generation
                != self.handoff.to_generation
            || self.authority_bundle.current_assertion.current_service_id
                != self.handoff.to_service_id
            || self.authority_bundle.current_assertion.realm_stream_head != *final_realm_head
            || self
                .authority_bundle
                .authority_transitions
                .last()
                .map(|transition| &transition.handoff)
                != Some(&self.handoff)
            || self.authority_bundle.current_assertion.last_handoff_ref
                != Some(self.handoff.handoff_id.clone())
        {
            return Err(WireError::Protocol(
                "authority handoff manifest, snapshot, and current bundle binding mismatch"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

impl PrivateHandoffManifest {
    pub fn validate(&self) -> Result<()> {
        if !(22..=128).contains(&self.nonce.len())
            || !self
                .nonce
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            || !self.state_digest.as_str().starts_with("sha256:")
            || !self
                .final_stream_heads_digest
                .as_str()
                .starts_with("sha256:")
        {
            return Err(WireError::Protocol(
                "private handoff nonce or digest is invalid".into(),
            ));
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<Hash> {
        self.validate()?;
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }

    pub fn validate_handoff(&self, handoff: &RealmAuthorityHandoff) -> Result<()> {
        self.validate()?;
        if self.realm_id != handoff.realm_id
            || self.governance_generation != handoff.from_generation
            || self.final_stream_heads_digest != handoff.final_stream_heads_digest
            || handoff.private_state_digest != self.digest()?.as_str()
        {
            return Err(WireError::Protocol(
                "private handoff manifest differs from the signed frozen cut".into(),
            ));
        }
        Ok(())
    }
}

impl From<ManagementPrivateHandoffManifest> for PrivateHandoffManifest {
    fn from(value: ManagementPrivateHandoffManifest) -> Self {
        Self {
            realm_id: value.realm_id,
            governance_generation: value.governance_generation,
            final_stream_heads_digest: value.final_stream_heads_digest,
            nonce: value.nonce,
            state_digest: value.state_digest,
        }
    }
}

impl ManagementPrivateHandoffManifest {
    pub fn validate(&self) -> Result<()> {
        if !(22..=64).contains(&self.nonce.len())
            || !self
                .nonce
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            || !self.state_digest.as_str().starts_with("sha256:")
            || !self
                .final_stream_heads_digest
                .as_str()
                .starts_with("sha256:")
        {
            return Err(WireError::Protocol(
                "management private handoff nonce or digest is invalid".into(),
            ));
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<Hash> {
        self.validate()?;
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }

    pub fn validate_handoff(&self, handoff: &RealmAuthorityHandoff) -> Result<()> {
        self.validate()?;
        if self.realm_id != handoff.realm_id
            || self.governance_generation != handoff.from_generation
            || self.final_stream_heads_digest != handoff.final_stream_heads_digest
            || handoff.private_state_digest != self.digest()?.as_str()
        {
            return Err(WireError::Protocol(
                "private handoff manifest differs from the signed frozen cut".into(),
            ));
        }
        Ok(())
    }
}

/// Fixed-SHA256 inventory digest. Callers must independently prove the exact imported target set.
pub fn historical_signer_facts_digest(
    entries: &[HistoricalProducerSignerFactEntry],
) -> Result<Hash> {
    let sort_key = |entry: &HistoricalProducerSignerFactEntry| -> Result<_> {
        Ok((
            arkret_canonical::canonical_json_bytes(&entry.target.stream_ref)?,
            entry.target.stream_position,
            entry.target.event_id.as_str().as_bytes().to_vec(),
            entry.target.commit_id.as_str().as_bytes().to_vec(),
        ))
    };
    let mut previous = None;
    for entry in entries {
        entry.producer_signer_fact.digest()?;
        if &entry.target.event_id != entry.producer_signer_fact.event_id() {
            return Err(WireError::Protocol(
                "handoff signer inventory Event binding mismatch".into(),
            ));
        }
        let next = sort_key(entry)?;
        if previous.as_ref().is_some_and(|previous| previous >= &next) {
            return Err(WireError::Protocol(
                "handoff signer inventory must use canonical unique target order".into(),
            ));
        }
        previous = Some(next);
    }
    Ok(Hash::new(arkret_canonical::canonical_sha256(&entries)?)?)
}

impl AuthorityRealmAuthorityHandoffRequestBody {
    /// Compare the inventory against all imported digest-bearing Full originals, not a member
    /// floor.
    pub fn validate_imported_signer_facts(
        &self,
        entries: &[HistoricalProducerSignerFactEntry],
        imported: &[arkret_wire::CommittedEventFullView],
    ) -> Result<()> {
        self.validate_shape()?;
        for full in imported {
            full.validate_shape()?;
            let head = self
                .final_stream_heads
                .iter()
                .find(|head| head.stream_ref == full.commit.stream_ref)
                .ok_or_else(|| {
                    WireError::Protocol(
                        "imported original is outside the frozen handoff streams".into(),
                    )
                })?;
            if full.commit.realm_id() != Some(&self.handoff.realm_id)
                || full.commit.governance_generation > self.handoff.from_generation
                || full.commit.stream_position > head.stream_position
                || (full.commit.stream_position == head.stream_position
                    && full.commit.commit_id != head.commit_id)
            {
                return Err(WireError::Protocol(
                    "imported original is outside the exact frozen handoff cut".into(),
                ));
            }
        }
        validate_historical_signer_fact_inventory(entries, imported)
    }
}

/// The canonical peer body excludes only the evidence that signs this digest.
pub fn authority_forward_body_digest<T: Serialize>(body: &T) -> Result<Hash> {
    Ok(Hash::new(arkret_canonical::sha256_digest(
        authority_forward_business_bytes(body)?,
    ))?)
}

/// Business bytes signed by the forwarding producer evidence.
pub fn authority_forward_business_bytes<T: Serialize>(body: &T) -> Result<Vec<u8>> {
    forward_business_bytes(body, false)
}

/// Frozen transport identity. On an ordinary MLS retry either producer evidence
/// family can be refreshed or omitted in an authenticated original-result probe.
pub fn authority_forward_retry_bytes<T: Serialize>(body: &T) -> Result<Vec<u8>> {
    forward_business_bytes(body, true)
}

fn forward_business_bytes<T: Serialize>(body: &T, for_retry: bool) -> Result<Vec<u8>> {
    let value = forward_business_value(body, for_retry)?;
    Ok(arkret_canonical::canonical_json_bytes(&value)?)
}

fn deserialize_service_resolutions<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Vec<arkret_models_identity::AuthenticatedServiceResolution>, D::Error> {
    let rows = Vec::deserialize(de)?;
    if !(1..=3).contains(&rows.len()) {
        return Err(serde::de::Error::custom(
            "invalid service resolution table length",
        ));
    }
    Ok(rows)
}

/// Bind a single authenticated service table to the evidence in first-use order.
pub fn validate_resolution_order(
    sources: &[crate::content_history::ContentBackupSource],
    device: Option<&ForwardAccountDeviceSignerEvidence>,
    rows: &[arkret_models_identity::AuthenticatedServiceResolution],
) -> Result<()> {
    if sources.len() > 2 {
        return Err(WireError::Protocol("too many backup sources".into()));
    }
    validate_forward_resolution_order(
        sources
            .iter()
            .map(|source| source.service_resolution_index)
            .chain(device.map(|e| e.service_resolution_index)),
        rows,
    )
}

/// Verify a request-level dictionary against its exact sequence of first uses.
pub fn validate_forward_resolution_order(
    indices: impl IntoIterator<Item = u32>,
    rows: &[arkret_models_identity::AuthenticatedServiceResolution],
) -> Result<()> {
    let mut next = 0;
    for index in indices {
        if index > next || index as usize >= rows.len() {
            return Err(WireError::Protocol(
                "invalid service resolution first-use order".into(),
            ));
        }
        if index == next {
            next += 1;
        }
    }
    // A method-native verifier authenticates each boundary before acceptance.
    // Distinct carriers cannot occupy two rows for the same claimed version.
    for row in rows {
        row.method_history_evidence.validate_shape()?;
    }
    if rows.len() != next as usize
        || rows.iter().enumerate().any(|(i, row)| {
            rows[..i].iter().any(|previous| {
                previous.service_id == row.service_id
                    && previous.method_history_evidence.boundary().to_version_id
                        == row.method_history_evidence.boundary().to_version_id
            })
        })
    {
        return Err(WireError::Protocol(
            "unused or duplicate service resolution".into(),
        ));
    }
    Ok(())
}

fn forward_business_value<T: Serialize>(body: &T, for_retry: bool) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(body)?;
    let fields = value
        .as_object_mut()
        .ok_or_else(|| WireError::Protocol("authority forward body must be an object".into()))?;
    if let Some(forward) = fields.get_mut("direct_conversation_founding_forward") {
        let carrier = forward
            .as_object_mut()
            .ok_or_else(|| WireError::Protocol("invalid direct founding carrier".into()))?;
        // The transport key belongs only to the local journal. Retry identity
        // covers the complete HTTP entity, including all four attestations.
        if let Some(unit) = carrier
            .get_mut("unit")
            .and_then(serde_json::Value::as_object_mut)
        {
            unit.remove("idempotency_key");
        }
        if !for_retry {
            carrier.remove("producer_device_evidences");
        }
        return Ok(value);
    }
    if let Some(submission) = fields
        .get_mut("mls_submission")
        .and_then(serde_json::Value::as_object_mut)
    {
        submission.remove("idempotency_key");
    }
    if let Some(table) = fields.remove("service_resolutions") {
        let rows = table
            .as_array()
            .ok_or_else(|| WireError::Protocol("expected service resolutions".into()))?;
        if let Some(sources) = fields
            .get_mut("content_backup_sources")
            .and_then(serde_json::Value::as_array_mut)
        {
            for source in sources {
                let index = source
                    .get("service_resolution_index")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| WireError::Protocol("missing backup resolution index".into()))?;
                let resolution = rows.get(index).ok_or_else(|| {
                    WireError::Protocol("out-of-range backup resolution index".into())
                })?;
                let fields = source
                    .as_object_mut()
                    .ok_or_else(|| WireError::Protocol("invalid backup source".into()))?;
                fields.remove("service_resolution_index");
                fields.insert("origin_resolution".into(), resolution.clone());
            }
        }
    }
    fields.remove("producer_device_evidence");
    fields.remove("successor_device_evidence");
    if for_retry && fields.contains_key("mls_submission") {
        fields.remove("producer_agent_evidence");
    }
    Ok(value)
}

fn omit_approval_attempt(value: &mut serde_json::Value) -> Result<()> {
    let fields = value
        .as_object_mut()
        .ok_or_else(|| WireError::Protocol("MLS submission must be an object".into()))?;
    fields.remove("idempotency_key");
    fields.remove("approval_signatures");
    Ok(())
}

/// Compared only after the governing station has verified a lack of quorum.
pub fn mls_approval_comparison_digest(submission: &MlsCommitSubmission) -> Result<String> {
    let mut value = serde_json::to_value(submission)?;
    omit_approval_attempt(&mut value)?;
    Ok(arkret_canonical::canonical_sha256(&value)?)
}

impl PeerAuthorityForwardMlsRequestBody {
    /// All frozen peer material remains bound across approval supplements.
    pub fn approval_comparison_digest(&self) -> Result<String> {
        let mut value = forward_business_value(self, true)?;
        omit_approval_attempt(&mut value["mls_submission"])?;
        Ok(arkret_canonical::canonical_sha256(&value)?)
    }
}

/// New admission is distinct from decoding an exact legacy accepted original.
pub fn validate_new_account_device_admission_fact(
    event: &Event,
    fact: Option<&AccountDeviceHistoricalSignerFact>,
    suite: arkret_canonical::DigestSuite,
) -> Result<()> {
    let source = fact
        .cloned()
        .map(HistoricalProducerSignerFact::AccountDevice);
    validate_new_producer_admission_fact(event, source.as_ref(), suite)
}

pub fn validate_new_producer_admission_fact(
    event: &Event,
    fact: Option<&HistoricalProducerSignerFact>,
    suite: arkret_canonical::DigestSuite,
) -> Result<()> {
    if event.actor_id.as_realm_actor_id().is_some() || event.actor_id.as_realm_ghost_id().is_some()
    {
        return match fact {
            Some(
                fact @ (HistoricalProducerSignerFact::RealmDevice(_)
                | HistoricalProducerSignerFact::RealmControl(_)),
            ) => fact.validate_event_binding(event, suite),
            _ => Err(WireError::Protocol(
                "Realm actor requires its original Realm producer signer fact".into(),
            )),
        };
    }
    if matches!(
        event.kind,
        EventKind::RealmActorRecoveryBegin | EventKind::RealmActorControlReset
    ) || (event.kind == EventKind::KeyBackupActiveSeries
        && event
            .payload
            .get("actor_id")
            .and_then(|v| v.get("kind"))
            .and_then(serde_json::Value::as_str)
            == Some("realm"))
    {
        return match fact {
            Some(HistoricalProducerSignerFact::RealmRecoveryService(f)) => {
                f.validate_event_binding(event, suite)
            }
            _ => Err(WireError::Protocol(
                "recovery Service requires its private original signer fact".into(),
            )),
        };
    }
    match (event.account_device_producer()?, fact) {
        (Some(_), Some(HistoricalProducerSignerFact::AccountDevice(fact))) => {
            fact.validate_event_binding(event, suite)
        }
        (None, Some(HistoricalProducerSignerFact::Service(fact))) => {
            fact.validate_event_binding(event, suite)
        }
        (None, Some(HistoricalProducerSignerFact::CallService(fact))) => {
            fact.validate_event_binding(event, suite)
        }
        (None, None) if event.applet_id.is_none() || !matches!(event.actual_signer(), ActorId::Service { .. }) => Ok(()),
        _ => Err(WireError::Protocol(
            "new ordinary admission requires the immutable fact of its actual Account Device or Applet Service producer"
                .into(),
        )),
    }
}

/// Complete equality against all imported digest-bearing Full originals.
pub fn validate_historical_signer_fact_inventory(
    entries: &[HistoricalProducerSignerFactEntry],
    imported: &[arkret_wire::CommittedEventFullView],
) -> Result<()> {
    historical_signer_facts_digest(entries)?;
    let mut expected = imported
        .iter()
        .filter(|full| full.commit.producer_signer_fact_digest.is_some())
        .collect::<Vec<_>>();
    let mut keyed = expected
        .drain(..)
        .map(|full| {
            Ok((
                (
                    arkret_canonical::canonical_json_bytes(&full.commit.stream_ref)?,
                    full.commit.stream_position,
                    full.event.event_id.to_string(),
                    full.commit.commit_id.to_string(),
                ),
                full,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    expected = keyed.into_iter().map(|(_, full)| full).collect();
    if expected.len() != entries.len() {
        return Err(WireError::Protocol(
            "handoff signer inventory is not the complete imported Full target set".into(),
        ));
    }
    for (entry, full) in entries.iter().zip(expected) {
        entry.validate_target(full)?;
    }
    Ok(())
}

/// Native control Realms retain their own admission proof family even when a controller device
/// signs.
pub fn validate_new_account_device_admission_fact_for_purpose(
    event: &Event,
    purpose: crate::events_payloads::realm::RealmPurpose,
    fact: Option<&HistoricalProducerSignerFact>,
    suite: arkret_canonical::DigestSuite,
) -> Result<()> {
    match purpose {
        crate::events_payloads::realm::RealmPurpose::Sidecar
        | crate::events_payloads::realm::RealmPurpose::Collaboration
        | crate::events_payloads::realm::RealmPurpose::DirectConversation => {
            validate_new_producer_admission_fact(event, fact, suite)
        }
        crate::events_payloads::realm::RealmPurpose::PrincipalControl
            if event.kind == EventKind::MlsCommit
                && event.payload.contains_key("recovery_binding") =>
        {
            // Byte binding only. Native acceptance independently proves the
            // current holder, the completed recovery unit and prepared inventory.
            let payload: arkret_models_crypto::MlsCommitPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            payload.validate()?;
            let replacement = &payload
                .recovery_binding()
                .ok_or_else(|| WireError::Protocol("missing recovery binding".into()))?
                .replacement;
            let Some(HistoricalProducerSignerFact::AccountDevice(device)) = fact else {
                return Err(WireError::Protocol(
                    "PCR recovery requires its original Human Device fact".into(),
                ));
            };
            if event.executed_by.is_some()
                || event.actor_id != replacement.actor_id
                || event.scope_ref != arkret_wire::ScopeRef::realm(event.require_realm_id()?)
                || replacement.endpoint
                    != (arkret_wire::EndpointId::Device {
                        device_id: device.device_id.clone(),
                    })
                || replacement.authorization_event_ref != device.key.authorization_ref.event_id
                || device.key.authorization_ref.stream_ref
                    != (StreamRef::Realm {
                        realm_id: event.require_realm_id()?,
                    })
            {
                return Err(WireError::Protocol(
                    "PCR recovery differs from its native replacement".into(),
                ));
            }
            device.validate_event_binding(event, suite)
        }
        crate::events_payloads::realm::RealmPurpose::PrincipalControl
        | crate::events_payloads::realm::RealmPurpose::AgentControl => {
            if fact.is_some() {
                return Err(WireError::Protocol(
                    "native control Realm admission must not use ordinary Account Device signer facts"
                        .into(),
                ));
            }
            Ok(())
        }
    }
}

include!("generated/authority_commit_contracts.rs");

impl RealmRecoveryServiceHistoricalSignerFact {
    pub fn digest(&self) -> Result<Hash> {
        self.actor_id.validate()?;
        validate_realm_signer_fact_key(&self.target_actor_id, &self.public_key_base64url)?;
        if !matches!(self.actor_id, ActorId::Service { .. }) {
            return Err(WireError::Protocol(
                "recovery signer must be a Service".into(),
            ));
        }
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }

    pub fn validate_event_binding(
        &self,
        event: &Event,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.digest()?;
        event.verify_producer_proof_self_consistency(suite)?;
        let control_stream = StreamRef::RealmControl {
            realm_id: event.require_realm_id()?,
        };
        let invalid = || {
            WireError::Protocol(
                "recovery Service fact differs from its original Event or authority sources".into(),
            )
        };
        if self.event_id != event.event_id
            || self.actor_id != event.actor_id
            || event.executed_by.is_some()
            || event.authorization_ref.is_some()
            || event.applet_id.as_ref() != Some(&self.applet_id)
            || self
                .target_actor_id
                .as_realm_actor_id()
                .is_none_or(|a| Some(&a.realm_id) != event.scope_ref.realm_id())
            || event.scope_ref
                != (arkret_wire::ScopeRef::RealmControl {
                    realm_id: event.require_realm_id()?,
                })
            || event
                .producer_proof
                .as_ref()
                .map(|p| &p.verification_method)
                != Some(&self.verification_method)
            || self.manager_ref.stream_ref != control_stream
            || self.recovery_ref.stream_ref != control_stream
            || event
                .payload
                .get(if event.kind == EventKind::KeyBackupActiveSeries {
                    "actor_id"
                } else {
                    "target_actor_id"
                })
                != Some(&serde_json::to_value(&self.target_actor_id)?)
        {
            return Err(invalid());
        }
        match event.kind {
            EventKind::KeyBackupActiveSeries => {
                let record: crate::events_payloads::key_backup::KeyBackupActiveSeries =
                    serde_json::from_value(serde_json::to_value(&event.payload)?)?;
                crate::events_payloads::key_backup::validate_key_backup_active_series_record(
                    &record,
                )
                .map_err(|_| invalid())?;
                if record.actor_id.as_realm_actor_id().is_none()
                    || record.manager_ref.as_ref() != Some(&self.manager_ref)
                    || record.recovery_ref.as_ref() != Some(&self.recovery_ref)
                {
                    return Err(invalid());
                }
            }
            EventKind::RealmActorRecoveryBegin => {
                if event.payload.get("manager_ref")
                    != Some(&serde_json::to_value(&self.manager_ref)?)
                    || event.payload.get("recovery_ref")
                        != Some(&serde_json::to_value(&self.recovery_ref)?)
                {
                    return Err(invalid());
                }
            }
            EventKind::RealmActorControlReset => {
                if event.payload.get("recovery_begin_ref")
                    != Some(&serde_json::to_value(&self.recovery_ref)?)
                {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }

    pub fn validate_commit_binding(
        &self,
        full: &arkret_wire::CommittedEventFullView,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        full.validate_shape()?;
        self.validate_event_binding(&full.event, suite)?;
        if full.commit.producer_signer_fact_digest.as_ref() != Some(&self.digest()?)
            || full.commit.committed_at != self.accepted_at
            || self.manager_ref.stream_position >= full.commit.stream_position
            || self.recovery_ref.stream_position >= full.commit.stream_position
        {
            return Err(WireError::Protocol(
                "recovery Service fact is not bound to an original later Commit".into(),
            ));
        }
        Ok(())
    }
}

fn validate_realm_signer_fact_key(
    actor: &ActorId,
    public_key: &arkret_wire::Base64UrlString,
) -> Result<()> {
    actor.validate()?;
    if actor.as_realm_actor_id().is_none()
        || arkret_canonical::base64url_decode(public_key.as_str())?.len() != 32
    {
        return Err(WireError::Protocol(
            "Realm signer fact requires a full Realm actor and Ed25519 key".into(),
        ));
    }
    Ok(())
}
macro_rules! realm_fact_binding {
    ($ty:ty) => {
        impl $ty {
            pub fn digest(&self) -> Result<Hash> {
                validate_realm_signer_fact_key(&self.actor_id, &self.public_key_base64url)?;
                Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
            }
            pub fn validate_commit_binding(
                &self,
                full: &arkret_wire::CommittedEventFullView,
                suite: arkret_canonical::DigestSuite,
            ) -> Result<()> {
                full.validate_shape()?;
                self.validate_event_binding(&full.event, suite)?;
                if full.commit.producer_signer_fact_digest.as_ref() != Some(&self.digest()?)
                    || full.commit.committed_at != self.accepted_at
                {
                    return Err(WireError::Protocol(
                        "Realm producer fact is not bound by the original Commit".into(),
                    ));
                }
                Ok(())
            }
        }
    };
}
realm_fact_binding!(RealmDeviceHistoricalSignerFact);
realm_fact_binding!(RealmControlHistoricalSignerFact);
impl RealmDeviceHistoricalSignerFact {
    pub fn validate_managed_binding(&self, event: &Event) -> Result<()> {
        let invalid =
            || WireError::Protocol("managed historical evidence differs from Event".into());
        if self.applet_admission.as_ref().map(|a| &a.applet_id) != event.applet_id.as_ref()
            || self.ghost_binding.as_ref().map(|g| &g.realm_ghost_id)
                != event.actor_id.as_realm_ghost_id()
        {
            return Err(invalid());
        }
        let Some(a) = &self.applet_admission else {
            return if self.ghost_binding.is_none() {
                Ok(())
            } else {
                Err(invalid())
            };
        };
        let realm_id = event.require_realm_id()?;
        let public = arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let control = arkret_wire::StreamRef::RealmControl {
            realm_id: realm_id.clone(),
        };
        let terminal = a
            .child_grant_commit_ref
            .as_ref()
            .unwrap_or(&a.parent_grant_commit_ref);
        if a.registration_commit_ref.stream_ref != public
            || a.parent_grant_commit_ref.stream_ref != public
            || terminal.stream_ref != public
            || a.child_grant_commit_ref.as_ref().is_some_and(|child| {
                child.stream_position <= a.parent_grant_commit_ref.stream_position
            })
            || event.authorization_ref.as_ref().map(|r| r.as_str())
                != Some(arkret_wire::GrantId::from_event_id(&terminal.event_id).as_str())
            || a.device_authorize_commit_ref.event_id != self.authorization_event_id
            || [
                &a.actor_create_commit_ref,
                &a.manager_commit_ref,
                &a.actor_status_commit_ref,
                &a.device_authorize_commit_ref,
            ]
            .iter()
            .any(|r| {
                r.stream_ref != control
                    || r.stream_position < a.actor_create_commit_ref.stream_position
            })
        {
            return Err(invalid());
        }
        if let Some(g) = &self.ghost_binding {
            let origin = event.external_ref.as_ref().ok_or_else(invalid)?;
            if !a.unique_scope_gateway
                || a.child_grant_commit_ref.is_none()
                || g.ghost_create_commit_ref.stream_ref != control
                || g.ghost_status_commit_ref.stream_ref != control
                || g.ghost_status_commit_ref.stream_position
                    < g.ghost_create_commit_ref.stream_position
                || g.realm_ghost_id
                    != arkret_wire::RealmGhostId::from_creation(
                        realm_id,
                        &g.ghost_create_commit_ref.event_id,
                    )
                || origin.get("protocol").and_then(|v| v.as_str()) != Some(g.protocol.as_str())
                || origin.get("instance_id").and_then(|v| v.as_str())
                    != Some(g.instance_id.as_str())
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    pub fn validate_event_binding(
        &self,
        event: &Event,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.digest()?;
        self.validate_managed_binding(event)?;
        event.verify_producer_proof_self_consistency(suite)?;
        if self.event_id != event.event_id
            || &self.actor_id != event.actual_signer()
            || (event.executed_by.is_some() && event.ghost_gateway().is_none())
            || self
                .actor_id
                .as_realm_actor_id()
                .is_none_or(|actor| Some(&actor.realm_id) != event.scope_ref.realm_id())
            || self.authorized_device_generation == 0
            || self
                .verification_method
                .as_str()
                .rsplit_once('#')
                .map(|(_, fragment)| fragment)
                != Some(self.device_id.as_str())
            || event
                .producer_proof
                .as_ref()
                .map(|proof| &proof.verification_method)
                != Some(&self.verification_method)
            || !matches!(event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
        {
            return Err(WireError::Protocol(
                "Realm Device historical fact differs from the exact Event".into(),
            ));
        }
        Ok(())
    }
}
impl RealmControlHistoricalSignerFact {
    pub fn validate_event_binding(
        &self,
        event: &Event,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.digest()?;
        event.verify_producer_proof_self_consistency(suite)?;
        if self.event_id != event.event_id
            || self.actor_id != event.actor_id
            || event.executed_by.is_some()
            || event.authorization_ref.is_some()
            || event
                .actor_id
                .as_realm_actor_id()
                .is_none_or(|actor| Some(&actor.realm_id) != event.scope_ref.realm_id())
            || event
                .producer_proof
                .as_ref()
                .map(|proof| &proof.verification_method)
                != Some(&self.verification_method)
            || event.scope_ref
                != (arkret_wire::ScopeRef::RealmControl {
                    realm_id: event.require_realm_id()?,
                })
            || self.control_event_ref.stream_ref
                != (StreamRef::RealmControl {
                    realm_id: event.require_realm_id()?,
                })
        {
            return Err(WireError::Protocol(
                "Realm control historical fact differs from the exact Event".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ForwardedAuthorityResponseBody {
    DirectConversationFounding(Box<DirectConversationFoundingAcceptanceOutcome>),
    Ordinary(arkret_wire::AuthoritySubmitResponseBody),

    MembershipCompensation(MembershipCompensationAcceptanceOutcome),
}

impl ForwardedAuthorityResponseBody {
    pub fn validate_shape(&self) -> Result<()> {
        match self {
            Self::Ordinary(value) => value.validate_shape(),
            Self::DirectConversationFounding(value) => value.validate(),
            Self::MembershipCompensation(value) => value.validate(),
        }
    }
}

/// Bounded freshness query for a Station's authorized project replication feeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectHeadBranch {
    HeadFreshness,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectHeadQuery {
    #[serde(rename = "query_kind")]
    pub branch: ProjectHeadBranch,
    pub request_nonce: String,
    pub realm_ids: Vec<RealmId>,
}

impl ProjectHeadQuery {
    pub fn validate(&self) -> Result<()> {
        if !(1..=256).contains(&self.realm_ids.len())
            || self
                .realm_ids
                .windows(2)
                .any(|ids| ids[0].as_str() >= ids[1].as_str())
            || self.request_nonce.len() != 22
            || arkret_canonical::base64url_decode(&self.request_nonce).map_or(true, |raw| {
                raw.len() != 16 || arkret_canonical::base64url_encode(raw) != self.request_nonce
            })
            || arkret_canonical::canonical_json_bytes(self)?.len() > 16384
        {
            return Err(WireError::Protocol("invalid project head query".into()));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectHeadStatus {
    Restricted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum ProjectHead {
    Visible {
        realm_id: RealmId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        governance_generation: u64,
        stream_position: u64,
        commit_id: StreamCommitId,
    },
    Restricted {
        realm_id: RealmId,
        status: ProjectHeadStatus,
    },
}
impl ProjectHead {
    pub fn realm_id(&self) -> &RealmId {
        match self {
            Self::Visible { realm_id, .. } | Self::Restricted { realm_id, .. } => realm_id,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectHeadFreshness {
    #[serde(rename = "query_kind")]
    pub branch: ProjectHeadBranch,
    pub request_nonce: String,
    pub destination_station_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub evaluated_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub heads: Vec<ProjectHead>,
    pub signature: arkret_wire::DetachedObjectSignature,
}

impl ProjectHeadFreshness {
    /// Use this body with the ordinary detached-object verifier and the original Station key.
    pub fn unsigned_body(&self) -> ProjectHeadFreshnessUnsigned {
        ProjectHeadFreshnessUnsigned {
            branch: self.branch,
            request_nonce: self.request_nonce.clone(),
            destination_station_id: self.destination_station_id.clone(),
            evaluated_at: self.evaluated_at,
            expires_at: self.expires_at,
            heads: self.heads.clone(),
        }
    }

    /// Structural binding only. The receiver must authenticate the original, consume
    /// its one-use nonce, account for clock uncertainty and reconcile every visible head.
    pub fn validate_for_request(
        &self,
        request: &ProjectHeadQuery,
        governance: &DidCoreId,
        destination: &DidCoreId,
        now: Timestamp,
    ) -> Result<()> {
        request.validate()?;
        if &self.destination_station_id != destination
            || self.request_nonce != request.request_nonce
            || &detached_signature_service_id(&self.signature)? != governance
            || self.evaluated_at > now
            || self.expires_at <= now
            || self.expires_at - self.evaluated_at > jiff::SignedDuration::from_secs(60)
            || self.heads.len() != request.realm_ids.len()
            || self
                .heads
                .iter()
                .zip(&request.realm_ids)
                .any(|(head, realm)| head.realm_id() != realm)
            || arkret_canonical::canonical_json_bytes(self)?.len() > 65536
        {
            return Err(WireError::Protocol(
                "project head freshness does not match the authorized query".into(),
            ));
        }
        Ok(())
    }
}

/// Signing input for project head freshness. Always supply the detached signature
/// before sending it over the peer stream scan endpoint.
#[derive(Clone, Debug, Serialize)]
pub struct ProjectHeadFreshnessUnsigned {
    pub branch: ProjectHeadBranch,
    pub request_nonce: String,
    pub destination_station_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub evaluated_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub heads: Vec<ProjectHead>,
}

impl ProjectHeadFreshnessUnsigned {
    pub fn into_signed(
        self,
        signature: arkret_wire::DetachedObjectSignature,
    ) -> ProjectHeadFreshness {
        ProjectHeadFreshness {
            branch: self.branch,
            request_nonce: self.request_nonce,
            destination_station_id: self.destination_station_id,
            evaluated_at: self.evaluated_at,
            expires_at: self.expires_at,
            heads: self.heads,
            signature,
        }
    }
}

impl HistoricalProducerSignerFact {
    pub fn user_bundle_id(&self) -> Option<&arkret_wire::EndpointAuthBundleId> {
        match self {
            Self::AccountDevice(f) => Some(&f.endpoint_auth_bundle_id),
            Self::AgentRuntime(f) => Some(&f.endpoint_auth_bundle_id),
            Self::MembershipCompensation(f) => match &f.executor_signer_fact {
                CompensationExecutorSignerFact::AccountDevice(device) => {
                    Some(&device.endpoint_auth_bundle_id)
                }
                CompensationExecutorSignerFact::Station(_) => None,
            },
            _ => None,
        }
    }
}
