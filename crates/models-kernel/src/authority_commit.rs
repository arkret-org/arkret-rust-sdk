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
use arkret_wire::runtime_contracts::{
    RealmBootstrapPresence, RealmBootstrapProfile, realm_bootstrap_profile_descriptor,
};
use arkret_wire::{
    AccountDeviceProducer, ActorId, CommitStreamHead, DidCoreId, DidUrl, ErrorCode, Event,
    EventAdmissionSubmission, EventId, EventKind, Hash, MlsCommitSubmission, MlsWelcomeDelivery,
    RealmAuthorityBundle, RealmAuthorityHandoff, RealmId, RealmStateSnapshot, Result, StreamCommit,
    StreamCommitId, StreamRef, UuidV7, WireError, detached_signature_service_id,
};
pub use organization_genesis::*;
use serde::{Deserialize, Serialize};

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

arkret_canonical::string_marker!(
    AuthorityForwardBranch,
    AuthorityForward,
    "authority_forward"
);
arkret_canonical::string_marker!(
    CommittedReplicationBranch,
    CommittedReplication,
    "committed_replication"
);
arkret_canonical::string_marker!(
    RegisteredAtomicUnitBranch,
    RegisteredAtomicUnit,
    "registered_atomic_unit"
);
arkret_canonical::string_marker!(
    DependencyMissingProblemType,
    DependencyMissing,
    "https://arkret.org/problems/dependency_missing"
);
arkret_canonical::string_marker!(
    DependencyMissingProblemTitle,
    DependencyMissing,
    "Dependency missing"
);

pub use arkret_wire::{
    MlsJoinClaimTerminalOutcome, MlsJoinClaimTerminalReceipt, MlsJoinTimeoutCompensation,
    ProtocolSignature,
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

pub use arkret_wire::{MLS_GROUP_STATE_MATERIAL_MAX_BLOB_BYTES, MlsGroupStateMaterial};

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
}

impl ForwardedAuthorityResponseBody {
    pub fn validate_shape(&self) -> Result<()> {
        match self {
            Self::Ordinary(value) => value.validate_shape(),
            Self::DirectConversationFounding(value) => value.validate(),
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
    /// Use only for a verified, request-bound response. Elapsed includes verification.
    pub fn remaining_at(
        &self,
        now: Timestamp,
        elapsed: std::time::Duration,
    ) -> Option<std::time::Duration> {
        let ms = arkret_wire::ProtocolTimeToleranceScenario::ProjectHeadFreshness.remaining_ms(
            self.evaluated_at,
            self.expires_at,
            now,
            elapsed,
        )?;
        Some(std::time::Duration::from_millis(u64::try_from(ms).ok()?))
    }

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
            || !arkret_wire::ProtocolTimeToleranceScenario::ProjectHeadFreshness.accepts_window(
                self.evaluated_at,
                self.expires_at,
                now,
            )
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
            Self::AccountDevice(f) => Some(&f.endpoint_bundle_id),
            Self::AgentRuntime(f) => Some(&f.endpoint_bundle_id),
            _ => None,
        }
    }
}

mod committed;
pub use committed::*;
mod forwarding;
pub use forwarding::*;
mod compensation_evidence;
pub use compensation_evidence::*;
mod history;
pub use history::*;

mod producer_history;
pub use producer_history::*;
