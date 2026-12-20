use super::*;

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
